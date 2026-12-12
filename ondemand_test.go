package certmanager

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Open-Email/go-certs-manager/storage"
	"golang.org/x/crypto/acme"
)

// newOnDemandManager builds a serving-path Manager with a dynamic allow-set,
// sharing one storage backend so leader/follower behaviour can be exercised.
func newOnDemandManager(t *testing.T, backend storage.Backend, leader bool, cfg OnDemandConfig) *Manager {
	t.Helper()
	ks := NewKeyStore(backend, "", KeyTypeECDSAP256, func() bool { return leader }, nil)
	m := &Manager{
		keyStore:      ks,
		certCache:     newCertCache(backend, "", ks.LoadCertKey, nil),
		challenges:    NewChallengeServer(backend, "", nil),
		logger:        slog.Default(),
		domains:       []string{"mx.example.com"},
		domainSet:     map[string]bool{"mx.example.com": true},
		defaultDomain: "mx.example.com",
		isLeaderF:     func() bool { return leader },
		stopCh:        make(chan struct{}),
		doneCh:        make(chan struct{}),
	}
	m.onDemand = newOnDemand(cfg, backend, "")
	m.onDemand.isLeader = m.isLeader
	m.tlsConfig = m.buildTLSConfig()
	return m
}

func TestOnDemand_AllowSetGatesHandshake(t *testing.T) {
	backend, err := storage.NewFilesystemBackend(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	m := newOnDemandManager(t, backend, false, OnDemandConfig{
		Enumerate: func(context.Context) ([]string, error) { return nil, nil },
	})
	get := m.tlsConfig.GetCertificate

	// An unknown SNI must be refused WITHOUT any storage access. This is the
	// property that makes an SNI flood free: no lookup, no order, no
	// amplification against the control plane.
	if _, err := get(&tls.ClientHelloInfo{ServerName: "nobody.example.org"}); !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("expected ErrHostNotAllowed, got %v", err)
	}

	m.onDemand.store([]string{"Mail.Acme.Com"})
	// Allowed but not yet issued: a different refusal, so the two cases stay
	// distinguishable in logs and in tests.
	_, err = get(&tls.ClientHelloInfo{ServerName: "mail.acme.com"})
	if !errors.Is(err, ErrCertificateUnavailable) {
		t.Fatalf("expected ErrCertificateUnavailable for an allowed host, got %v", err)
	}
	// Normalization: the authority may hand back any case, and SNI arrives in
	// any case.
	if !m.onDemand.allows("mail.acme.com") {
		t.Fatal("allow-set should be case-normalized")
	}
}

func TestOnDemand_LeaderPublishesFollowerConsumes(t *testing.T) {
	dir := t.TempDir()
	backend, err := storage.NewFilesystemBackend(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	hosts := []string{"b.acme.com", "a.acme.com"}
	leader := newOnDemandManager(t, backend, true, OnDemandConfig{
		Enumerate: func(context.Context) ([]string, error) { return hosts, nil },
	})
	follower := newOnDemandManager(t, backend, false, OnDemandConfig{})

	ctx := context.Background()
	leader.onDemand.refreshLeader(ctx, leader.logger, time.Second)
	if err := follower.onDemand.refreshFollower(ctx); err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		if !follower.onDemand.allows(h) {
			t.Fatalf("follower missing %s", h)
		}
	}
	if got := follower.onDemand.hosts(); len(got) != 2 || got[0] != "a.acme.com" {
		t.Fatalf("expected a sorted set, got %v", got)
	}

	// An enumeration FAILURE keeps the previous set: a control-plane blip must
	// never retract certificates that are serving traffic.
	leader.onDemand.cfg.Enumerate = func(context.Context) ([]string, error) {
		return nil, errors.New("control plane down")
	}
	leader.onDemand.refreshLeader(ctx, leader.logger, time.Second)
	if !leader.onDemand.allows("a.acme.com") {
		t.Fatal("a failed enumeration must not empty the allow-set")
	}

	// A shrinking set does propagate — that is how a released hostname stops
	// being served and stops being renewed.
	leader.onDemand.cfg.Enumerate = func(context.Context) ([]string, error) {
		return []string{"a.acme.com"}, nil
	}
	leader.onDemand.refreshLeader(ctx, leader.logger, time.Second)
	if err := follower.onDemand.refreshFollower(ctx); err != nil {
		t.Fatal(err)
	}
	if follower.onDemand.allows("b.acme.com") {
		t.Fatal("released hostname still allowed on the follower")
	}
}

type onDemandPolicyBackend struct {
	storage.Backend
	beforePut func()
	afterPut  error
}

func (b *onDemandPolicyBackend) PutObject(ctx context.Context, key string, body io.Reader, size int64, opts storage.PutOptions) error {
	if b.beforePut != nil {
		b.beforePut()
	}
	if err := b.Backend.PutObject(ctx, key, body, size, opts); err != nil {
		return err
	}
	return b.afterPut
}

func (b *onDemandPolicyBackend) GetObject(ctx context.Context, key string) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return b.Backend.GetObject(ctx, key)
}

func TestOnDemand_RepublishesCurrentPolicyWhenLeadershipReturns(t *testing.T) {
	ctx := context.Background()
	backend, err := storage.NewFilesystemBackend(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	const host = "mail.customer.example"
	policy := OnDemandPolicy{ServeOnly: []string{host}}
	config := OnDemandConfig{EnumeratePolicy: func(context.Context) (OnDemandPolicy, error) {
		return policy, nil
	}}
	a := newOnDemandManager(t, backend, true, config)
	b := newOnDemandManager(t, backend, false, config)
	leader := a
	a.isLeaderF = func() bool { return leader == a }
	b.isLeaderF = func() bool { return leader == b }
	a.refreshAllowSet()

	leader = b
	policy = OnDemandPolicy{Issuable: []string{host}}
	b.refreshAllowSet()
	a.refreshAllowSet() // follow B's newer publication
	if !a.canIssueName(host) {
		t.Fatal("old leader did not consume the replacement policy")
	}

	leader = a
	policy = OnDemandPolicy{ServeOnly: []string{host}}
	a.refreshAllowSet() // the authority came back to A's first result
	if err := b.onDemand.refreshFollower(ctx); err != nil {
		t.Fatal(err)
	}
	if !b.allowsName(host) || b.canIssueName(host) {
		t.Fatal("the follower still sees the previous leader's issuance permission")
	}
}

func TestOnDemand_RepublishesAfterUnacknowledgedWrite(t *testing.T) {
	ctx := context.Background()
	fs, err := storage.NewFilesystemBackend(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	backend := &onDemandPolicyBackend{Backend: fs}
	const host = "mail.customer.example"
	policy := OnDemandPolicy{ServeOnly: []string{host}}
	leader := newOnDemandManager(t, backend, true, OnDemandConfig{EnumeratePolicy: func(context.Context) (OnDemandPolicy, error) {
		return policy, nil
	}})
	follower := newOnDemandManager(t, backend, false, OnDemandConfig{})
	leader.refreshAllowSet()

	backend.afterPut = context.DeadlineExceeded // the write lands, but the response is lost
	policy = OnDemandPolicy{Issuable: []string{host}}
	leader.refreshAllowSet()
	if err := follower.onDemand.refreshFollower(ctx); err != nil {
		t.Fatal(err)
	}
	if !follower.canIssueName(host) {
		t.Fatal("the unacknowledged write did not reach shared storage")
	}

	backend.afterPut = nil
	policy = OnDemandPolicy{ServeOnly: []string{host}}
	leader.refreshAllowSet()
	if err := follower.onDemand.refreshFollower(ctx); err != nil {
		t.Fatal(err)
	}
	if !follower.allowsName(host) || follower.canIssueName(host) {
		t.Fatal("the acknowledged policy did not replace the unacknowledged write")
	}
}

func TestOnDemand_DemotedLeaderDoesNotPublish(t *testing.T) {
	ctx := context.Background()
	backend, err := storage.NewFilesystemBackend(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	const host = "mail.customer.example"
	current := newOnDemandManager(t, backend, true, OnDemandConfig{EnumeratePolicy: func(context.Context) (OnDemandPolicy, error) {
		return OnDemandPolicy{ServeOnly: []string{host}}, nil
	}})
	old := newOnDemandManager(t, backend, true, OnDemandConfig{})
	old.onDemand.cfg.EnumeratePolicy = func(context.Context) (OnDemandPolicy, error) {
		old.isLeaderF = func() bool { return false }
		current.refreshAllowSet()
		return OnDemandPolicy{Issuable: []string{host}}, nil
	}
	old.refreshAllowSet()

	state, err := current.onDemand.readPublishedPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Hosts) != 0 || len(state.ServeOnly) != 1 || state.ServeOnly[0] != host {
		t.Fatalf("demoted node overwrote the current leader's policy: %+v", state)
	}
	if old.allowsName(host) {
		t.Fatal("the demoted node installed the result of its own obsolete poll")
	}
}

func TestOnDemand_StalePutCannotOverwriteConcurrentPublication(t *testing.T) {
	fs, err := storage.NewFilesystemBackend(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	backend := &onDemandPolicyBackend{Backend: fs}
	const host = "mail.customer.example"
	peerPolicy := OnDemandPolicy{Issuable: []string{host}}
	peer := newOnDemandManager(t, fs, true, OnDemandConfig{EnumeratePolicy: func(context.Context) (OnDemandPolicy, error) {
		return peerPolicy, nil
	}})
	peer.refreshAllowSet()

	stale := newOnDemandManager(t, backend, true, OnDemandConfig{EnumeratePolicy: func(context.Context) (OnDemandPolicy, error) {
		return OnDemandPolicy{Issuable: []string{"old.customer.example"}}, nil
	}})
	backend.beforePut = func() {
		// The old publisher already passed its last leadership check and
		// is about to write. Another leader wins the write in that window.
		peerPolicy = OnDemandPolicy{ServeOnly: []string{host}}
		peer.refreshAllowSet()
	}
	stale.refreshAllowSet()
	if !stale.allowsName(host) || stale.canIssueName(host) || stale.allowsName("old.customer.example") {
		t.Fatal("the losing publisher did not adopt the newer shared policy")
	}
}

func TestOnDemand_DeadlineLeavesTimeToReadPublishedPolicy(t *testing.T) {
	ctx := context.Background()
	fs, err := storage.NewFilesystemBackend(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	backend := &onDemandPolicyBackend{Backend: fs}
	const host = "mail.customer.example"
	leader := newOnDemandManager(t, backend, true, OnDemandConfig{EnumeratePolicy: func(context.Context) (OnDemandPolicy, error) {
		return OnDemandPolicy{ServeOnly: []string{host}}, nil
	}})
	leader.refreshAllowSet()
	config := OnDemandConfig{EnumeratePolicy: func(ctx context.Context) (OnDemandPolicy, error) {
		<-ctx.Done()
		// Some authorities cannot be interrupted at the exact deadline.
		return OnDemandPolicy{}, nil
	}}
	restarted := newOnDemandManager(t, backend, true, config)
	restarted.onDemand.refreshLeader(ctx, restarted.logger, time.Millisecond)
	if !restarted.allowsName(host) || restarted.canIssueName(host) {
		t.Fatal("leader restart did not recover the published policy after its authority call timed out")
	}

	cancelled := newOnDemandManager(t, backend, true, config)
	cancelledCtx, cancel := context.WithCancel(ctx)
	cancel()
	cancelled.onDemand.refreshLeader(cancelledCtx, cancelled.logger, time.Second)
	if cancelled.allowsName(host) {
		t.Fatal("transport ignored cancellation from the caller")
	}
}

func TestOnDemand_ServeOnlyKeepsExistingCertificateWithoutOrdering(t *testing.T) {
	const existing = "mx.customer.example"
	const missing = "mx.new.example"
	const expired = "mx.expired.example"
	ctx := context.Background()
	ca := &countingCA{}
	leader, backend := newRenewalManager(t, ca)
	leader.challenges = NewChallengeServer(backend, "", nil)
	leader.tlsConfig = leader.buildTLSConfig()

	for name, expiresIn := range map[string]time.Duration{existing: 24 * time.Hour, expired: -time.Minute} {
		key, err := leader.keyStore.LoadOrCreateCertKey(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		chain, err := chainWithSerialNotAfter(key, name, 42, time.Now().Add(expiresIn))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := leader.certCache.Store(ctx, name, chain, key); err != nil {
			t.Fatal(err)
		}
	}
	policy := OnDemandPolicy{Issuable: []string{existing}}
	leader.onDemand = newOnDemand(OnDemandConfig{
		EnumeratePolicy: func(context.Context) (OnDemandPolicy, error) { return policy, nil },
		ExpectedTarget:  "smtp.platform.example",
		HandshakeWait:   20 * time.Millisecond,
	}, backend, "")
	leader.onDemand.refreshLeader(ctx, leader.logger, time.Second)
	if !leader.canIssueName(existing) {
		t.Fatal("the hostname should start eligible for renewal")
	}

	// Supply a contradictory entry as well: the stricter policy must win,
	// including for older readers of the published hosts field.
	policy.ServeOnly = []string{existing, missing, expired}
	leader.onDemand.refreshLeader(ctx, leader.logger, time.Second)
	body, err := readObject(ctx, backend, onDemandStateKey)
	if err != nil {
		t.Fatal(err)
	}
	var legacy struct{ Hosts []string }
	if err := json.Unmarshal(body, &legacy); err != nil || len(legacy.Hosts) != 0 {
		t.Fatalf("legacy followers must not see serve-only names in hosts: %s (%v)", body, err)
	}

	follower := newOnDemandManager(t, backend, false, OnDemandConfig{})
	if err := follower.onDemand.refreshFollower(ctx); err != nil {
		t.Fatal(err)
	}

	var preflights atomic.Int32
	leader.onDemand.resolveFn = func(context.Context, string, string) string {
		preflights.Add(1)
		return ""
	}
	for _, node := range []*Manager{leader, follower} {
		get := node.tlsConfig.GetCertificate
		cert, err := get(&tls.ClientHelloInfo{ServerName: existing})
		if err != nil || cert == nil || cert.Leaf.SerialNumber.Int64() != 42 {
			t.Fatalf("node leader=%v did not serve the existing certificate: %v", node.isLeader(), err)
		}
		if node.canIssueName(existing) || !node.allowsName(existing) {
			t.Fatalf("node leader=%v did not adopt the serving-only policy", node.isLeader())
		}
		for _, name := range []string{missing, expired} {
			if _, err := get(&tls.ClientHelloInfo{ServerName: name}); !errors.Is(err, ErrCertificateUnavailable) {
				t.Fatalf("node leader=%v served a missing or expired certificate for %s: %v", node.isLeader(), name, err)
			}
		}
	}
	leader.maintainOnDemand(true)
	if got := preflights.Load(); got != 0 {
		t.Fatalf("serve-only names reached the issuance pre-flight %d times", got)
	}
	if got := ca.orderedNames(); len(got) != 0 {
		t.Fatalf("a handshake or maintenance ordered for serve-only hosts: %v", got)
	}
	leader.onDemand.orders.mu.Lock()
	tokens := len(leader.onDemand.orders.events)
	leader.onDemand.orders.mu.Unlock()
	if got := tokens; got != 0 {
		t.Fatalf("serve-only handshakes spent %d new-order tokens", got)
	}
}

func TestOnDemand_ServeOnlyMissesAreThrottledAndChallengeIsRefused(t *testing.T) {
	fs, err := storage.NewFilesystemBackend(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	backend := &countingGetBackend{Backend: fs}
	leader := newOnDemandManager(t, backend, true, OnDemandConfig{})
	const name = "mx.customer.example"
	leader.onDemand.store(nil, name)

	get := leader.tlsConfig.GetCertificate
	hello := &tls.ClientHelloInfo{ServerName: name}
	for range 2 {
		if _, err := get(hello); !errors.Is(err, ErrCertificateUnavailable) {
			t.Fatalf("certificate miss: %v", err)
		}
	}
	if backend.gets != 1 {
		t.Fatalf("repeated certificate misses did %d reads, want 1", backend.gets)
	}
	hello.SupportedProtos = []string{"acme-tls/1"}
	if _, err := get(hello); !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("ACME challenge for a name that may only be served: %v", err)
	}
	if backend.gets != 1 {
		t.Fatalf("refused challenge did a storage read, total %d", backend.gets)
	}
}

func TestOnDemand_FollowerServesStagedALPNTokenBeforePolicyRefresh(t *testing.T) {
	fs, err := storage.NewFilesystemBackend(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	const name = "mx.customer.example"
	policy := OnDemandPolicy{ServeOnly: []string{name}}
	leader := newOnDemandManager(t, fs, true, OnDemandConfig{
		EnumeratePolicy: func(context.Context) (OnDemandPolicy, error) { return policy, nil },
	})
	backend := &countingGetBackend{Backend: fs}
	follower := newOnDemandManager(t, backend, false, OnDemandConfig{})
	leader.refreshAllowSet()
	follower.refreshAllowSet()

	get := follower.tlsConfig.GetCertificate
	hello := &tls.ClientHelloInfo{ServerName: name, SupportedProtos: []string{acme.ALPNProto}}
	reads := backend.gets
	if _, err := get(hello); !errors.Is(err, ErrCertificateUnavailable) {
		t.Fatalf("follower without a staged token: %v", err)
	}
	if backend.gets != reads+1 {
		t.Fatalf("ALPN for a known serving-only name did %d reads, want 1", backend.gets-reads)
	}

	// The policy and challenge become visible through separate reads. The
	// follower intentionally has not polled the new policy yet.
	policy = OnDemandPolicy{Issuable: []string{name}}
	leader.refreshAllowSet()
	if !leader.canIssueName(name) || !follower.allowsName(name) || follower.canIssueName(name) {
		t.Fatal("expected the leader to allow issuance and the follower to remain serving-only")
	}
	token := tokenCert(t, name)
	if err := leader.challenges.PutALPN(name, token); err != nil {
		t.Fatal(err)
	}
	got, err := get(hello)
	if err != nil || got == nil || len(got.Certificate) == 0 || !bytes.Equal(got.Certificate[0], token.Certificate[0]) {
		t.Fatalf("follower did not return the shared challenge after a prior miss: %v", err)
	}

	// An ordinary client offering another protocol must not see the challenge
	// certificate, even when one is present in shared storage for its name.
	if cert, err := get(&tls.ClientHelloInfo{
		ServerName: name, SupportedProtos: []string{acme.ALPNProto, "smtp"},
	}); cert != nil || !errors.Is(err, ErrCertificateUnavailable) {
		t.Fatalf("mixed ALPN protocols reached the challenge path: %v", err)
	}

	reads = backend.gets
	hello.ServerName = "unrelated.customer.example"
	if _, err := get(hello); !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("follower ALPN for an unrelated name: %v", err)
	}
	if backend.gets != reads {
		t.Fatalf("ALPN for an unrelated name did %d storage reads", backend.gets-reads)
	}
}

func TestOnDemand_TokenBucket(t *testing.T) {
	base := time.Now()
	b := newTokenBucket(2, time.Hour)
	b.now = func() time.Time { return base }
	if !b.take() || !b.take() {
		t.Fatal("first two tokens should be available")
	}
	if b.take() {
		t.Fatal("third token should be refused inside the window")
	}
	b.now = func() time.Time { return base.Add(time.Hour + time.Minute) }
	if !b.take() {
		t.Fatal("token should be available once the window has passed")
	}
	// A nil budget never throttles — the same nil-safety the issuance lease has,
	// so a hand-built Manager in a test is not silently rate-limited.
	var nilBucket *tokenBucket
	if !nilBucket.take() {
		t.Fatal("nil bucket must not throttle")
	}
}

func TestOnDemand_CertIndexDiff(t *testing.T) {
	backend, err := storage.NewFilesystemBackend(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	leader := newOnDemand(OnDemandConfig{}, backend, "")
	follower := newOnDemand(OnDemandConfig{}, backend, "")
	ctx := context.Background()

	expiry := time.Now().Add(60 * 24 * time.Hour).Truncate(time.Second)
	leader.noteIssued(ctx, "a.acme.com", expiry)
	leader.noteIssued(ctx, "b.acme.com", expiry)

	hosts := []string{"a.acme.com", "b.acme.com"}
	changed := follower.changedSince(ctx, hosts)
	if len(changed) != 2 {
		t.Fatalf("a follower with no state must refresh everything, got %v", changed)
	}
	// Adoption is the CALLER's, after each refresh actually succeeded.
	for _, h := range changed {
		follower.noteRefreshed(ctx, h)
	}
	// Second pass: nothing changed, so nothing is re-read. This is the whole
	// point — steady-state cost independent of the hostname count.
	if changed := follower.changedSince(ctx, hosts); len(changed) != 0 {
		t.Fatalf("expected no changes, got %v", changed)
	}
	// A renewal moves one expiry; only that hostname is refreshed.
	leader.noteIssued(ctx, "b.acme.com", expiry.Add(24*time.Hour))
	changed = follower.changedSince(ctx, hosts)
	if len(changed) != 1 || changed[0] != "b.acme.com" {
		t.Fatalf("expected only b.acme.com, got %v", changed)
	}
	follower.noteRefreshed(ctx, "b.acme.com")

	// The published index must always be the FULL inventory: a partial one would
	// read to a follower as "every other hostname changed".
	body, err := readObject(ctx, backend, certIndexKey)
	if err != nil {
		t.Fatal(err)
	}
	var published map[string]int64
	if err := json.Unmarshal(body, &published); err != nil {
		t.Fatal(err)
	}
	if len(published) != 2 {
		t.Fatalf("index should hold every hostname, got %v", published)
	}

	// A restarted leader hydrates from it rather than starting empty.
	restarted := newOnDemand(OnDemandConfig{}, backend, "")
	restarted.hydrateIndex(ctx)
	if _, ok := restarted.indexNotAfter("a.acme.com"); !ok {
		t.Fatal("hydrateIndex did not seed the map")
	}
}

func TestOnDemand_PreflightBlocksUnpointedHost(t *testing.T) {
	backend, err := storage.NewFilesystemBackend(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	od := newOnDemand(OnDemandConfig{ExpectedTarget: "mail.open.email"}, backend, "")
	od.resolver = nil // unused: resolvesTo is stubbed below via the fake

	// Stub the resolution decision rather than DNS itself: what matters is that a
	// hostname reported as not pointing here is refused WITHOUT contacting the
	// CA, and that the refusal is remembered so it is not re-queried every tick.
	calls := 0
	od.resolveFn = func(context.Context, string, string) string {
		calls++
		return "resolves elsewhere"
	}
	ctx := context.Background()
	if ok, _ := od.preflightOK(ctx, "mail.acme.com"); ok {
		t.Fatal("an unpointed hostname must not pass the pre-flight")
	}
	if ok, reason := od.preflightOK(ctx, "mail.acme.com"); ok || reason == "" {
		t.Fatal("the failure should be remembered with a reason")
	}
	if calls != 1 {
		t.Fatalf("backoff should suppress re-resolution, got %d lookups", calls)
	}

	// Once it points here, it passes and the backoff is cleared.
	od.resolveFn = func(context.Context, string, string) string { return "" }
	od.mu.Lock()
	od.preflight["mail.acme.com"] = time.Now().Add(-time.Second)
	od.mu.Unlock()
	if ok, reason := od.preflightOK(ctx, "mail.acme.com"); !ok {
		t.Fatalf("a correctly pointed hostname must pass, got %q", reason)
	}

	// No target configured = no pre-flight (opt-out for a deployment that has
	// another way to know).
	off := newOnDemand(OnDemandConfig{}, backend, "")
	if ok, _ := off.preflightOK(ctx, "anything.example"); !ok {
		t.Fatal("pre-flight must be inert without an expected target")
	}
}

func TestOnDemand_HandshakeWaitBounded(t *testing.T) {
	backend, err := storage.NewFilesystemBackend(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	m := newOnDemandManager(t, backend, false, OnDemandConfig{HandshakeWait: 2 * time.Second})
	m.onDemand.store([]string{"mail.acme.com"})

	// The certificate appears mid-wait (as the leader's issuance would land).
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	chain := selfSignedChainPEM(t, key, "mail.acme.com")
	cert, err := buildCertificate(chain, key)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(200 * time.Millisecond)
		m.certCache.set("mail.acme.com", cert)
	}()
	start := time.Now()
	got, err := m.tlsConfig.GetCertificate(&tls.ClientHelloInfo{ServerName: "mail.acme.com"})
	if err != nil {
		t.Fatalf("handshake should have waited for issuance: %v", err)
	}
	if got != cert {
		t.Fatal("wrong certificate returned")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("wait exceeded its bound: %s", elapsed)
	}

	// And it is BOUNDED: a certificate that never arrives fails, it does not hang.
	start = time.Now()
	if _, err := m.tlsConfig.GetCertificate(&tls.ClientHelloInfo{ServerName: "never.acme.com"}); err == nil {
		t.Fatal("expected a refusal for a host outside the allow-set")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("a disallowed host must be refused immediately, took %s", elapsed)
	}
}

func TestOnDemand_StaticDomainsUnaffected(t *testing.T) {
	backend, err := storage.NewFilesystemBackend(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	m := newOnDemandManager(t, backend, false, OnDemandConfig{HandshakeWait: time.Hour})
	// A static domain keeps the original semantics: no wait, immediate
	// "unavailable" — the platform's own names are preloaded, so a miss there
	// really does mean not-yet-issued and an MTA's own retry is the right loop.
	start := time.Now()
	_, err = m.tlsConfig.GetCertificate(&tls.ClientHelloInfo{ServerName: "mx.example.com"})
	if err == nil {
		t.Fatal("expected unavailable for an unissued static domain")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("static domains must not use HandshakeWait, took %s", elapsed)
	}
	_ = fmt.Sprint(err)
}

// A hostname's release must reach the followers. The empty set and the
// never-published state have the same string, so without an explicit
// "have we written yet" flag the emptying is skipped and every follower keeps
// serving TLS for retired hostnames from a stale object.
func TestOnDemand_PublishesAnEmptySet(t *testing.T) {
	backend, err := storage.NewFilesystemBackend(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	hosts := []string{"a.acme.com"}
	leader := newOnDemand(OnDemandConfig{
		Enumerate: func(context.Context) ([]string, error) { return hosts, nil },
	}, backend, "")
	follower := newOnDemand(OnDemandConfig{}, backend, "")
	ctx := context.Background()

	leader.refreshLeader(ctx, slog.Default(), time.Second)
	if err := follower.refreshFollower(ctx); err != nil {
		t.Fatal(err)
	}
	if !follower.allows("a.acme.com") {
		t.Fatal("follower should have the hostname")
	}

	hosts = nil
	leader.refreshLeader(ctx, slog.Default(), time.Second)
	if err := follower.refreshFollower(ctx); err != nil {
		t.Fatal(err)
	}
	if follower.allows("a.acme.com") {
		t.Fatal("a released hostname must stop being allowed on the follower")
	}
}

// A failed refresh must be retried, not remembered as done: nothing else heals
// it — the handshake path serves whatever is already in memory, stale or not.
func TestOnDemand_FailedRefreshIsRetried(t *testing.T) {
	backend, err := storage.NewFilesystemBackend(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	leader := newOnDemand(OnDemandConfig{}, backend, "")
	follower := newOnDemand(OnDemandConfig{}, backend, "")
	ctx := context.Background()
	leader.noteIssued(ctx, "a.acme.com", time.Now().Add(60*24*time.Hour))

	hosts := []string{"a.acme.com"}
	if got := follower.changedSince(ctx, hosts); len(got) != 1 {
		t.Fatalf("expected the hostname to need a refresh, got %v", got)
	}
	// The refresh "failed" — nothing adopted — so it is offered again.
	if got := follower.changedSince(ctx, hosts); len(got) != 1 {
		t.Fatalf("a failed refresh must be retried, got %v", got)
	}
	follower.noteRefreshed(ctx, "a.acme.com")
	if got := follower.changedSince(ctx, hosts); len(got) != 0 {
		t.Fatalf("a succeeded refresh must not repeat, got %v", got)
	}
}

// The allow-set is keyed by values customers choose, so bookkeeping for
// hostnames that leave it has to be forgotten or a long-running node grows an
// entry for every hostname ever claimed.
func TestOnDemand_ForgetsDepartedHostnames(t *testing.T) {
	backend, err := storage.NewFilesystemBackend(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	od := newOnDemand(OnDemandConfig{ExpectedTarget: "mail.open.email"}, backend, "")
	od.resolveFn = func(context.Context, string, string) string { return "resolves elsewhere" }
	od.store([]string{"gone.acme.com"})
	if ok, _ := od.preflightOK(context.Background(), "gone.acme.com"); ok {
		t.Fatal("expected the pre-flight to fail")
	}
	od.mu.Lock()
	_, backing := od.preflight["gone.acme.com"]
	od.mu.Unlock()
	if !backing {
		t.Fatal("expected a backoff entry")
	}

	od.store(nil)
	od.mu.Lock()
	_, still := od.preflight["gone.acme.com"]
	od.mu.Unlock()
	if still {
		t.Fatal("a departed hostname's backoff entry should be forgotten")
	}
}

// A transient resolver failure on the customer's side is "we cannot tell", not
// "they unpointed it": failing closed there locked a demonstrably-working
// hostname out of issuance for a whole backoff window over one SERVFAIL.
func TestOnDemand_PreflightFailsOpenOnResolverError(t *testing.T) {
	backend, err := storage.NewFilesystemBackend(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	od := newOnDemand(OnDemandConfig{ExpectedTarget: "mail.open.email"}, backend, "")
	// resolvesTo's own contract: "" means "points at us (or we cannot tell)".
	od.resolveFn = func(context.Context, string, string) string { return "" }
	if ok, reason := od.preflightOK(context.Background(), "mail.acme.com"); !ok {
		t.Fatalf("expected the pre-flight to pass, got %q", reason)
	}
}

// The pre-flight must tell "we could not look it up" from "it does not exist".
// The first fails open (the CA validates independently, and a SERVFAIL must
// not lock a working hostname out for a day); the second is the definite
// answer that no order can succeed — and the most common shape of an
// abandoned hostname, since a deleted record is invisible to the allow-set.
func TestOnDemand_PreflightNXDOMAINIsDefinite(t *testing.T) {
	backend, err := storage.NewFilesystemBackend(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	od := newOnDemand(OnDemandConfig{ExpectedTarget: "mail.open.email"}, backend, "")
	od.lookupCNAME = func(context.Context, string) (string, error) {
		return "", &net.DNSError{Err: "no such host", IsNotFound: true}
	}
	od.lookupHost = func(_ context.Context, host string) ([]string, error) {
		if host == "mail.open.email" {
			return []string{"192.0.2.10"}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	ctx := context.Background()
	if ok, reason := od.preflightOK(ctx, "gone.acme.com"); ok || reason == "" {
		t.Fatalf("an NXDOMAIN hostname must be refused with a reason, got ok=%v reason=%q", ok, reason)
	}
	// And remembered: the next tick must not re-query it.
	calls := 0
	od.lookupHost = func(_ context.Context, host string) ([]string, error) {
		calls++
		return []string{"192.0.2.10"}, nil
	}
	if ok, _ := od.preflightOK(ctx, "gone.acme.com"); ok || calls != 0 {
		t.Fatalf("NXDOMAIN must enter the backoff like any other definite miss (ok=%v lookups=%d)", ok, calls)
	}

	// The same lookup failing for any OTHER reason is "cannot tell": fail open.
	servfail := newOnDemand(OnDemandConfig{ExpectedTarget: "mail.open.email"}, backend, "")
	servfail.lookupCNAME = od.lookupCNAME
	servfail.lookupHost = func(_ context.Context, host string) ([]string, error) {
		if host == "mail.open.email" {
			return []string{"192.0.2.10"}, nil
		}
		return nil, &net.DNSError{Err: "server misbehaving", Name: host, IsTemporary: true}
	}
	if ok, reason := servfail.preflightOK(ctx, "flaky.acme.com"); !ok {
		t.Fatalf("a resolver failure must fail open, got %q", reason)
	}
}

// A hostname that leaves the customer's DNS does not leave the allow-set on
// its own — only an explicit check at the authority does that. So the renewal
// path, not just first issuance, must run the pre-flight: renewing blind for a
// name that no longer points here is a failed order every retry, forever,
// against the account limit the static names share.
func TestOnDemand_RenewalRunsPreflight(t *testing.T) {
	backend, err := storage.NewFilesystemBackend(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	m := newOnDemandManager(t, backend, true, OnDemandConfig{ExpectedTarget: "mail.open.email"})
	m.renewBefore = 30 * 24 * time.Hour // the seeded 24h certificate is DUE
	m.onDemand.store([]string{"stale.acme.com"})

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert, err := buildCertificate(selfSignedChainPEM(t, key, "stale.acme.com"), key)
	if err != nil {
		t.Fatal(err)
	}
	m.certCache.set("stale.acme.com", cert)

	preflights := 0
	m.onDemand.resolveFn = func(_ context.Context, host, _ string) string {
		preflights++
		return "does not resolve"
	}
	m.maintainOnDemand(true)

	if preflights != 1 {
		t.Fatalf("a due renewal must be pre-flighted exactly once, got %d", preflights)
	}
	m.onDemand.mu.Lock()
	_, backedOff := m.onDemand.preflight["stale.acme.com"]
	m.onDemand.mu.Unlock()
	if !backedOff {
		t.Fatal("a failed renewal pre-flight must enter the backoff")
	}
	// The proof that no order was attempted: issuance begins by minting the
	// certificate key, and none exists.
	if _, err := m.keyStore.LoadCertKey(context.Background(), "stale.acme.com"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no issuance may run behind a failed pre-flight (key lookup: %v)", err)
	}
	// And the new-order budget was not touched: a renewal never takes a token.
	if len(m.onDemand.orders.events) != 0 {
		t.Fatalf("a renewal must not consume the new-order budget, got %d events", len(m.onDemand.orders.events))
	}
}

// "Keep the last good set on error" only means something once a set exists.
// A leader that has just started, whose authority is down in that same
// window, must fall back to the set that was PUBLISHED — the one every
// follower is serving from — rather than refuse every on-demand hostname
// until the authority recovers.
func TestOnDemand_FreshLeaderFallsBackToPublishedSet(t *testing.T) {
	backend, err := storage.NewFilesystemBackend(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	previous := newOnDemand(OnDemandConfig{
		Enumerate: func(context.Context) ([]string, error) { return []string{"a.acme.com"}, nil },
	}, backend, "")
	previous.refreshLeader(ctx, slog.Default(), time.Second)

	down := errors.New("control plane down")
	restarted := newOnDemand(OnDemandConfig{
		Enumerate: func(context.Context) ([]string, error) { return nil, down },
	}, backend, "")
	if restarted.allows("a.acme.com") {
		t.Fatal("precondition: a fresh process holds no set")
	}
	restarted.refreshLeader(ctx, slog.Default(), time.Second)
	if !restarted.allows("a.acme.com") {
		t.Fatal("a fresh leader with an unreachable authority must serve the published set")
	}

	// Once the authority answers, the leader's own view takes over — and a
	// changed set is published for the followers, even though this process
	// never published before.
	restarted.cfg.Enumerate = func(context.Context) ([]string, error) { return []string{"b.acme.com"}, nil }
	restarted.refreshLeader(ctx, slog.Default(), time.Second)
	if restarted.allows("a.acme.com") || !restarted.allows("b.acme.com") {
		t.Fatal("a successful enumeration must replace the fallback set")
	}
	follower := newOnDemand(OnDemandConfig{}, backend, "")
	if err := follower.refreshFollower(ctx); err != nil {
		t.Fatal(err)
	}
	if !follower.allows("b.acme.com") {
		t.Fatal("the recovered leader must publish for the followers")
	}
}
