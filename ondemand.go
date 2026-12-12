package certmanager

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"bytes"

	"github.com/Open-Email/go-certs-manager/internal/layout"
	"github.com/Open-Email/go-certs-manager/internal/safego"
	"github.com/Open-Email/go-certs-manager/storage"
)

// OnDemandConfig turns the manager's fixed domain whitelist into a DYNAMIC
// allow-set fetched from an external authority — the shape a multi-tenant
// platform needs, where customers add vanity hostnames continuously and no
// config file can enumerate them.
//
// The design constraint that shapes everything here: a certificate authority's
// rate limits are a SHARED, ACCOUNT-WIDE resource. One misconfigured (or
// malicious) hostname must not be able to spend it. Three mechanisms enforce
// that, and they are layered so each catches what the previous cannot:
//
//  1. The allow-set is PUSHED, never queried per handshake. An SNI outside it
//     is refused from memory with no I/O at all, so a flood of invented names
//     costs nothing — no lookup, no order, no amplification against the
//     authority that publishes the set.
//  2. A DNS PRE-FLIGHT runs before any on-demand order: the hostname must
//     actually resolve to us. A name that is allowed but not pointed here
//     (a customer who has not published the CNAME yet, or removed it) is
//     skipped without contacting the CA, so the overwhelmingly common failure
//     costs zero CA budget rather than a failed validation.
//  3. A NEW-ORDER TOKEN BUCKET bounds first issuances per hour regardless of
//     how many hostnames appear at once, so a thousand-hostname import drains
//     over hours instead of exhausting the account's new-order limit in
//     minutes and blocking RENEWALS for existing customers.
//
// Renewals are deliberately scheduled ahead of first issuances for that last
// reason: a renewal keeps a working service working, a first issuance starts
// one, and when the budget is scarce the former must win.
type OnDemandConfig struct {
	// Enumerate returns the full set of hostnames that may be served. Called on
	// the LEADER only, every Interval. An error keeps the last good set — a
	// control-plane blip must never retract certificates that are already
	// serving traffic.
	//
	// The caller is expected to make this cheap (a conditional request against
	// its own authority); the manager compares the returned set against what it
	// last published and only writes storage when it actually changed.
	Enumerate func(ctx context.Context) ([]string, error)

	// EnumeratePolicy is the leader's alternative to Enumerate when the
	// authority distinguishes serving an existing certificate from issuance.
	// When both are configured, EnumeratePolicy takes precedence. An error
	// keeps the last good policy.
	EnumeratePolicy func(ctx context.Context) (OnDemandPolicy, error)

	// Interval between enumerations (leader) and allow-set refreshes
	// (followers). Default 60s.
	Interval time.Duration

	// ExpectedTarget is the platform hostname customers CNAME at. The DNS
	// pre-flight requires an on-demand hostname to resolve to it — by CNAME
	// chain, or by sharing an address with it. Empty disables the pre-flight,
	// which is NOT recommended: it is the only thing standing between an
	// unpointed hostname and a failed CA order.
	ExpectedTarget string

	// HandshakeWait, when > 0, lets a handshake for an allowed-but-not-yet-issued
	// hostname WAIT for issuance instead of failing immediately. It exists for
	// interactive clients (an IMAP user typing their new hostname sees a
	// connection error, not a retry), and is bounded because the alternative —
	// blocking indefinitely on a slow CA — is exactly the autocert behaviour
	// this module was written to avoid. Static domains are unaffected. 0 keeps
	// the original asynchronous behaviour.
	HandshakeWait time.Duration

	// MaxNewOrdersPerHour bounds FIRST issuances per node per hour (renewals are
	// exempt: they are bounded by the certificate lifetime and must not be
	// starved by an import). Default 40 — sized so that even two believed-leaders
	// in a split-brain stay under Let's Encrypt's 300-new-orders-per-account per
	// 3 hours.
	MaxNewOrdersPerHour int

	// MaxConcurrentOrders bounds in-flight issuances. Default 4.
	MaxConcurrentOrders int

	// Resolver used for the DNS pre-flight. nil = net.DefaultResolver.
	Resolver *net.Resolver
}

// OnDemandPolicy describes the certificates the manager may serve and order.
// Configured domains are independent of this policy.
type OnDemandPolicy struct {
	Issuable  []string // may serve, issue and renew
	ServeOnly []string // may serve a valid existing certificate; wins on overlap
}

// onDemandStateKey is the published allow-set: the leader writes it, followers
// read it. Sharing it through storage rather than having every node call the
// authority keeps credentials on one node, makes the fleet's view consistent,
// and means a follower needs no network path to the control plane at all.
const onDemandStateKey = layout.OnDemandHosts

// certIndexKey maps hostname -> leaf NotAfter for every on-demand certificate
// in storage. Followers diff it once per tick and refresh only what changed,
// instead of issuing one storage read per hostname per tick — the difference
// between O(1) and O(N) steady-state load at tens of thousands of hostnames.
const certIndexKey = layout.OnDemandCertIndex

// preflightBackoff is how long a hostname that failed the DNS pre-flight is
// skipped. Long, deliberately: the failure means a human has not finished (or
// has undone) a DNS change, which is not a condition that resolves in minutes,
// and re-checking it every tick would put a needless query per unpointed
// hostname on the resolver forever.
const preflightBackoff = 24 * time.Hour

const onDemandStorageTimeout = 5 * time.Second

type onDemandState = layout.OnDemandState

// onDemand holds the runtime half of OnDemandConfig.
type onDemand struct {
	cfg      OnDemandConfig
	backend  storage.Backend
	prefix   string
	resolver *net.Resolver
	isLeader func() bool

	// allow is swapped atomically so the handshake path reads it with no lock.
	allow atomic.Pointer[map[string]bool] // value is permission to issue

	orders *tokenBucket

	// indexMu serializes the cert index's read-modify-write-put. Separate from
	// `mu` because it is held across I/O and `mu` must never be.
	indexMu sync.Mutex

	// indexDirty says the in-memory index holds something the published one
	// does not, because a write failed. Without it a single dropped PUT leaves
	// followers blind to a hostname until some unrelated issuance happens to
	// republish the map — days, on a quiet fleet.
	indexDirty atomic.Bool

	// resolveFn is the pre-flight's resolution decision, injectable for tests
	// (it returns "" when the hostname points at the target, else why not).
	resolveFn func(ctx context.Context, hostname, target string) string
	// The two DNS primitives resolveFn's default implementation is built from,
	// injectable separately so the CLASSIFICATION of a lookup error — the part
	// that decides whether a failure is "cannot tell" or "definitely not
	// pointed here" — can be tested without a resolver.
	lookupCNAME func(ctx context.Context, host string) (string, error)
	lookupHost  func(ctx context.Context, host string) ([]string, error)

	mu                sync.Mutex
	receivedAuthority bool                 // received the policy directly from the authority
	preflight         map[string]time.Time // hostname -> when its pre-flight may be retried
	index             map[string]int64     // hostname -> leaf NotAfter (unix), follower diffing
}

func newOnDemand(cfg OnDemandConfig, backend storage.Backend, prefix string) *onDemand {
	if cfg.Interval <= 0 {
		cfg.Interval = time.Minute
	}
	if cfg.MaxNewOrdersPerHour <= 0 {
		cfg.MaxNewOrdersPerHour = 40
	}
	if cfg.MaxConcurrentOrders <= 0 {
		cfg.MaxConcurrentOrders = 4
	}
	resolver := cfg.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	od := &onDemand{
		cfg:       cfg,
		backend:   backend,
		prefix:    prefix,
		resolver:  resolver,
		orders:    newTokenBucket(cfg.MaxNewOrdersPerHour, time.Hour),
		preflight: make(map[string]time.Time),
	}
	od.resolveFn = od.resolvesTo
	od.lookupCNAME = resolver.LookupCNAME
	od.lookupHost = resolver.LookupHost
	return od
}

func (o *onDemand) key(name string) string { return o.prefix + name }

// allowed reports whether serverName is in the current allow-set. Pure memory:
// this is on the handshake path.
func (o *onDemand) allows(serverName string) bool {
	set := o.allow.Load()
	if set == nil {
		return false
	}
	_, ok := (*set)[serverName]
	return ok
}

func (o *onDemand) canIssue(serverName string) bool {
	set := o.allow.Load()
	return set != nil && (*set)[serverName]
}

// hosts returns the current allow-set as a sorted slice (maintenance ordering).
func (o *onDemand) hosts() []string {
	set := o.allow.Load()
	if set == nil {
		return nil
	}
	out := make([]string, 0, len(*set))
	for h := range *set {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

func (o *onDemand) store(hosts []string, serveOnly ...string) {
	set := make(map[string]bool, len(hosts)+len(serveOnly))
	for _, h := range hosts {
		if h = normalizeDomain(h); h != "" {
			set[h] = true
		}
	}
	for _, h := range serveOnly {
		if h = normalizeDomain(h); h != "" {
			set[h] = false
		}
	}
	o.allow.Store(&set)

	// Forget bookkeeping for hostnames that have left the allow-set. Both maps
	// are keyed by a value CUSTOMERS choose, so without this a long-running node
	// accumulates an entry for every hostname ever claimed and released.
	o.mu.Lock()
	for h := range o.preflight {
		if _, ok := set[h]; !ok {
			delete(o.preflight, h)
		}
	}
	for h := range o.index {
		if _, ok := set[h]; !ok {
			delete(o.index, h)
		}
	}
	o.mu.Unlock()
}

// refreshLeader enumerates from the authority and publishes the result for the
// followers. An enumeration error is logged and the previous policy kept.
func (o *onDemand) refreshLeader(ctx context.Context, logger interface{ Warn(string, ...any) }, timeout time.Duration) {
	if o.cfg.EnumeratePolicy == nil && o.cfg.Enumerate == nil {
		return
	}

	// Snapshot the version before consulting the authority. If another leader
	// publishes while this poll is running, the older result cannot replace it.
	pollCtx, cancelPoll := context.WithTimeout(ctx, timeout)
	versionCtx, cancelVersion := context.WithTimeout(pollCtx, onDemandStorageTimeout)
	version, versionErr := o.backend.StatObject(versionCtx, o.key(onDemandStateKey))
	cancelVersion()

	var policy OnDemandPolicy
	var err error
	if o.cfg.EnumeratePolicy != nil {
		policy, err = o.cfg.EnumeratePolicy(pollCtx)
	} else {
		policy.Issuable, err = o.cfg.Enumerate(pollCtx)
	}
	if err == nil {
		err = pollCtx.Err()
	}
	cancelPoll()

	if ctx.Err() != nil || o.isLeader != nil && !o.isLeader() {
		return
	}

	// Consulting the authority can exhaust the poll deadline. Storage gets a
	// separate budget but still observes cancellation of the caller.
	storageCtx, cancelStorage := context.WithTimeout(ctx, onDemandStorageTimeout)
	defer cancelStorage()
	if err != nil {
		// "Keep the previous set" is only a promise once there IS one. A leader
		// that has just started holds nothing in memory, so an authority that
		// is unreachable in that window — a deploy during a control-plane
		// incident, a rotated credential — would leave every on-demand hostname
		// refused at the handshake until it recovers, while the followers keep
		// serving from the set this same node (or its predecessor) published.
		// That published object IS the last good set; a fresh leader reads it
		// exactly as a follower would, and re-publishes once it can enumerate.
		o.mu.Lock()
		fresh := !o.receivedAuthority
		o.mu.Unlock()
		if fresh {
			if ferr := o.refreshFollower(storageCtx); ferr == nil {
				logger.Warn("TLS: on-demand enumeration failed — serving the last PUBLISHED allow-set until the authority answers", "error", err)
				return
			}
		}
		logger.Warn("TLS: on-demand enumeration failed — keeping the previous allow-set", "error", err)
		return
	}
	policy.Issuable = normalizeDomains(policy.Issuable)
	policy.ServeOnly = normalizeDomains(policy.ServeOnly)
	sort.Strings(policy.ServeOnly)
	policy.Issuable = slices.DeleteFunc(policy.Issuable, func(host string) bool {
		_, serveOnly := slices.BinarySearch(policy.ServeOnly, host)
		return serveOnly
	})
	sort.Strings(policy.Issuable)

	publishErr := o.publishPolicy(storageCtx, policy, version, versionErr)
	if o.isLeader != nil && !o.isLeader() {
		return
	}
	var conflict *storage.ConditionalPutError
	if errors.As(publishErr, &conflict) {
		// A peer published after this poll began. Adopt the shared result,
		// including its issuance permissions, instead of applying our old walk.
		if err := o.refreshFollower(storageCtx); err != nil {
			logger.Warn("TLS: could not read the concurrent on-demand policy", "error", err)
		}
		return
	}
	if publishErr != nil {
		logger.Warn("TLS: publishing the on-demand allow-set failed", "error", publishErr)
	}
	o.store(policy.Issuable, policy.ServeOnly...)
	o.mu.Lock()
	o.receivedAuthority = true
	o.mu.Unlock()
}

func (o *onDemand) publishPolicy(ctx context.Context, policy OnDemandPolicy, version storage.ObjectInfo, versionErr error) error {
	opts := storage.PutOptions{ContentType: "application/json"}
	switch {
	case errors.Is(versionErr, os.ErrNotExist):
		opts.IfNoneMatch = "*"
	case versionErr != nil:
		return versionErr
	case version.ETag == "":
		return errors.New("on-demand policy storage did not return a version")
	default:
		opts.IfMatch = version.ETag
		// Compare to the actual shared object. A previous leader or an
		// unacknowledged write can have changed it since our last poll.
		shared, err := o.readPublishedPolicy(ctx)
		if err == nil && slices.Equal(policy.Issuable, shared.Hosts) && slices.Equal(policy.ServeOnly, shared.ServeOnly) {
			return nil
		}
	}
	body, err := json.Marshal(onDemandState{
		GeneratedAt: time.Now().Unix(),
		Revision:    rand.Text(), // each write gets its own storage ETag, even if a policy repeats in the same second
		Hosts:       policy.Issuable,
		ServeOnly:   policy.ServeOnly,
	})
	if err != nil {
		return err
	}
	if ctx.Err() != nil || o.isLeader != nil && !o.isLeader() {
		return nil
	}
	return o.backend.PutObject(ctx, o.key(onDemandStateKey), bytes.NewReader(body), int64(len(body)), opts)
}

// refreshFollower reads the allow-set the leader published. Cheap by
// construction: one conditional-ish read of one small object per tick, whatever
// the fleet's hostname count.
func (o *onDemand) refreshFollower(ctx context.Context) error {
	state, err := o.readPublishedPolicy(ctx)
	if err != nil {
		return err
	}
	o.store(state.Hosts, state.ServeOnly...)
	return nil
}

func (o *onDemand) readPublishedPolicy(ctx context.Context) (onDemandState, error) {
	body, err := readObject(ctx, o.backend, o.key(onDemandStateKey))
	if err != nil {
		return onDemandState{}, err
	}
	var state onDemandState
	err = json.Unmarshal(body, &state)
	return state, err
}

// noteIssued records a hostname's expiry in the shared index (leader side).
//
// The returned error is the publication's, not the record's: the entry is in
// the in-memory map before the write, so the next hostname to publish carries
// it along. A caller with nothing else to publish should say so rather than
// assume followers were told.
func (o *onDemand) noteIssued(ctx context.Context, hostname string, notAfter time.Time) error {
	// The write lock is held across the marshal AND the put, not just the map
	// update. With MaxConcurrentOrders issuances in flight, two goroutines that
	// snapshotted independently would race their puts, and the later-landing
	// (older) snapshot would erase the other's entry — a hostname the followers
	// would then never refresh, because their diff sees it unchanged at zero.
	// Issuance is minutes of work; serializing one small object write is free.
	o.indexMu.Lock()
	defer o.indexMu.Unlock()

	o.mu.Lock()
	if o.index == nil {
		o.index = make(map[string]int64)
	}
	o.index[strings.ToLower(hostname)] = notAfter.Unix()
	o.mu.Unlock()

	return o.publishIndex(ctx)
}

// publishIndex writes the in-memory index, recording whether the published copy
// is now behind it. Callers hold indexMu.
//
// The FULL map, never a single entry: a follower diffing an index that held
// only the last write would read every other hostname as missing and fall back
// to the per-host storage reads this exists to avoid.
func (o *onDemand) publishIndex(ctx context.Context) error {
	o.mu.Lock()
	snapshot := make(map[string]int64, len(o.index))
	for k, v := range o.index {
		snapshot[k] = v
	}
	o.mu.Unlock()

	body, err := json.Marshal(snapshot)
	if err != nil {
		o.indexDirty.Store(true)
		return err
	}
	if err := o.backend.PutObject(ctx, o.key(certIndexKey), bytes.NewReader(body),
		int64(len(body)), storage.PutOptions{ContentType: "application/json"}); err != nil {
		o.indexDirty.Store(true)
		return err
	}
	o.indexDirty.Store(false)
	return nil
}

// republishIndexIfDirty retries a publication that failed earlier. Cheap when
// nothing is owed: one atomic read.
//
// The alternative was to wait for the next hostname to publish, which on a
// fleet with no on-demand churn is not a bound at all — one dropped PUT would
// keep followers from refreshing a hostname for as long as nothing else was
// issued.
func (o *onDemand) republishIndexIfDirty(ctx context.Context) error {
	if !o.indexDirty.Load() {
		return nil
	}
	o.indexMu.Lock()
	defer o.indexMu.Unlock()
	if !o.indexDirty.Load() {
		return nil
	}
	return o.publishIndex(ctx)
}

// hydrateIndex seeds the in-memory expiry map from the published one.
//
// Without it, a leader that restarts starts with an empty map and its first
// noteIssued publishes an index containing ONE hostname — which every follower
// then reads as "everything else changed" and falls back to a full per-host
// refresh. Worse, the index would no longer describe storage, so nothing could
// be inferred from it. One read at startup keeps it truthful.
func (o *onDemand) hydrateIndex(ctx context.Context) {
	body, err := readObject(ctx, o.backend, o.key(certIndexKey))
	if err != nil {
		return
	}
	var published map[string]int64
	if err := json.Unmarshal(body, &published); err != nil {
		return
	}
	o.mu.Lock()
	o.index = published
	o.mu.Unlock()
}

// indexNotAfter reports the expiry the shared index records for a hostname.
func (o *onDemand) indexNotAfter(hostname string) (time.Time, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	ts, ok := o.index[strings.ToLower(hostname)]
	if !ok || ts == 0 {
		return time.Time{}, false
	}
	return time.Unix(ts, 0), true
}

// changedSince reads the published index and returns the hostnames whose
// expiry differs from what this node last saw — the follower's refresh list.
func (o *onDemand) changedSince(ctx context.Context, hosts []string) []string {
	body, err := readObject(ctx, o.backend, o.key(certIndexKey))
	if err != nil {
		// No index yet (or unreadable): fall back to refreshing everything, which
		// is what the pre-index behaviour did.
		return hosts
	}
	var published map[string]int64
	if err := json.Unmarshal(body, &published); err != nil {
		return hosts
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.index == nil {
		o.index = make(map[string]int64)
	}
	var changed []string
	for _, h := range hosts {
		h = strings.ToLower(h)
		if published[h] != o.index[h] {
			changed = append(changed, h)
		}
	}
	// Deliberately NOT adopted here. The caller adopts each hostname only after
	// its refresh actually succeeded (noteRefreshed): a failed storage read that
	// had already been remembered as done would never be retried, and the
	// handshake path cannot heal it either — it serves the stale-but-present
	// certificate from memory until that certificate expires.
	return changed
}

// noteRefreshed records that this node now holds what the published index says
// for `hostname`. Called only after a successful refresh.
func (o *onDemand) noteRefreshed(ctx context.Context, hostname string) {
	body, err := readObject(ctx, o.backend, o.key(certIndexKey))
	if err != nil {
		return
	}
	var published map[string]int64
	if err := json.Unmarshal(body, &published); err != nil {
		return
	}
	h := strings.ToLower(hostname)
	o.mu.Lock()
	if o.index == nil {
		o.index = make(map[string]int64)
	}
	o.index[h] = published[h]
	o.mu.Unlock()
}

// preflightOK reports whether hostname currently resolves to ExpectedTarget,
// with a long backoff on failure.
//
// This is the mechanism that makes an allow-set safe to hand to a CA. A
// hostname can be legitimately allowed and still not point here — the customer
// has not published the CNAME, or has removed it — and ordering for it burns a
// failed validation against a shared account limit every time. One DNS lookup
// per DUE issuance replaces that with nothing.
func (o *onDemand) preflightOK(ctx context.Context, hostname string) (bool, string) {
	if o.cfg.ExpectedTarget == "" {
		return true, ""
	}
	o.mu.Lock()
	until, backing := o.preflight[hostname]
	o.mu.Unlock()
	if backing && time.Now().Before(until) {
		return false, "recent DNS pre-flight failure"
	}

	target := strings.TrimSuffix(strings.ToLower(o.cfg.ExpectedTarget), ".")
	reason := o.resolveFn(ctx, hostname, target)
	if reason == "" {
		o.mu.Lock()
		delete(o.preflight, hostname)
		o.mu.Unlock()
		return true, ""
	}
	o.mu.Lock()
	o.preflight[hostname] = time.Now().Add(preflightBackoff)
	o.mu.Unlock()
	return false, reason
}

// resolvesTo returns "" when hostname resolves to target, else why not.
// Two ways to satisfy it, because DNS providers expose the same configuration
// differently: the canonical name after following CNAMEs, or a shared address
// set (a provider that flattens a CNAME at an apex, or an ALIAS record).
func (o *onDemand) resolvesTo(ctx context.Context, hostname, target string) string {
	lookupCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	cname, err := o.lookupCNAME(lookupCtx, hostname)
	if err == nil {
		if strings.TrimSuffix(strings.ToLower(cname), ".") == target {
			return ""
		}
	}
	ours, err := o.lookupHost(lookupCtx, target)
	if err != nil {
		// We cannot tell — do NOT record a failure. Failing open here is safe
		// because the CA still validates; failing closed on our own resolver
		// trouble would stop issuing for correctly configured customers.
		return ""
	}
	theirs, err := o.lookupHost(lookupCtx, hostname)
	if err != nil {
		// Two kinds of failure, and they must NOT be treated alike:
		//
		//  - The name DOES NOT EXIST (NXDOMAIN), or exists with no address at
		//    all (NODATA). That is not "we cannot tell" — it is the definite
		//    answer that nothing can connect to this hostname, so a CA order
		//    for it fails validation with certainty. It is also the most
		//    common shape of an abandoned hostname: the customer deleted the
		//    record (or the zone) and nothing on our side hears about it, so
		//    the name stays in the allow-set and comes up for renewal forever.
		//    Passing it here turned every such hostname into a permanent
		//    failed-order loop against the shared account limit.
		//  - Anything else (SERVFAIL, timeout, a broken resolver) IS "we
		//    cannot tell", and FAILS OPEN exactly as a failure on the target
		//    side does: treating it as "unpointed" locked a demonstrably
		//    working hostname out of issuance for a full backoff window over
		//    one SERVFAIL. The CA validates independently, so the cost of
		//    being wrong in this direction is one failed order, not a day of
		//    outage.
		if lookupSaysAbsent(err) {
			return "does not resolve (NXDOMAIN or no address records)"
		}
		return ""
	}
	ourSet := make(map[string]struct{}, len(ours))
	for _, a := range ours {
		ourSet[a] = struct{}{}
	}
	for _, a := range theirs {
		if _, ok := ourSet[a]; ok {
			return ""
		}
	}
	return fmt.Sprintf("resolves to %v, not to %s", theirs, target)
}

// lookupSaysAbsent reports whether a resolver error is the DEFINITE answer
// that the name has no addresses — NXDOMAIN, or NODATA for A/AAAA — as opposed
// to a failure to find out. Go's resolver folds both into IsNotFound (a
// name that exists but has no address records is "no such host" to it, and
// that is the right reading here: a hostname nobody can connect to cannot
// pass a certificate authority's validation either).
func lookupSaysAbsent(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// tokenBucket is a simple sliding-window counter: at most `max` events per
// `window`. Used for new orders, where the point is not smoothness but a hard
// ceiling below the CA's own.
type tokenBucket struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	events []time.Time
	now    func() time.Time
}

func newTokenBucket(max int, window time.Duration) *tokenBucket {
	return &tokenBucket{max: max, window: window, now: time.Now}
}

// take consumes one token, reporting whether one was available.
func (b *tokenBucket) take() bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	cutoff := b.now().Add(-b.window)
	kept := b.events[:0]
	for _, t := range b.events {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	b.events = kept
	if len(b.events) >= b.max {
		return false
	}
	b.events = append(b.events, b.now())
	return true
}

// startOnDemand runs the allow-set refresh loop. Separate from the maintenance
// loop and faster than it: the set must track the control plane closely (a
// customer who just verified a hostname should be served promptly), while
// issuance runs at the slower certificate cadence.
func (m *Manager) startOnDemand() {
	if m.onDemand == nil {
		return
	}
	safego.Go(m.logger, "tls-ondemand", func() {
		m.refreshAllowSet()
		ticker := time.NewTicker(m.onDemand.cfg.Interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				m.refreshAllowSet()
			case <-m.stopCh:
				return
			}
		}
	})
}

func (m *Manager) refreshAllowSet() {
	if m.isLeader() {
		m.onDemand.refreshLeader(context.Background(), m.logger, 30*time.Second)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), onDemandStorageTimeout)
	defer cancel()
	if err := m.onDemand.refreshFollower(ctx); err != nil {
		m.logger.Debug("TLS: on-demand allow-set not readable yet", "error", err)
	}
}

// readObject is a small helper around Backend.GetObject.
func readObject(ctx context.Context, backend storage.Backend, key string) ([]byte, error) {
	rc, err := backend.GetObject(ctx, key)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}
