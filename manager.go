package certmanager

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Open-Email/go-certs-manager/dane"
	"github.com/Open-Email/go-certs-manager/internal/layout"
	"github.com/Open-Email/go-certs-manager/internal/safego"
	"github.com/Open-Email/go-certs-manager/storage"

	"golang.org/x/crypto/acme"
)

// Config configures the TLS certificate manager.
type Config struct {
	Enabled     bool
	Provider    string // must be "letsencrypt" — anything else returns (nil, nil)
	LetsEncrypt LetsEncryptConfig

	// DNSResolvers are the resolvers used for read-only DANE TLSA verification
	// ("ip" or "ip:port"); empty = system /etc/resolv.conf. Mirrors the global
	// [dns] config.
	DNSResolvers []string
	// DNSTimeoutSeconds bounds each TLSA verification query (0 = 5s).
	DNSTimeoutSeconds int
	// OnDANEPublishedMatch, when set, receives the per-host DANE drift signal on
	// every maintenance tick: matched is true when the TLSA records published in
	// DNS exactly match the desired set. Wire it to a metrics gauge.
	OnDANEPublishedMatch func(host string, matched bool)

	// OnDemand, when set, adds a DYNAMIC allow-set on top of the static
	// LetsEncrypt.Domains whitelist: hostnames enumerated from an external
	// authority (a multi-tenant control plane) can be served and renewed without
	// a config change or a restart. The authority may restrict a name to serving.
	//
	// The static list keeps its meaning — those are the platform's own names,
	// always allowed, never dependent on the control plane being reachable. See
	// OnDemandConfig for the rate-limit reasoning that shapes the rest.
	OnDemand *OnDemandConfig

	// OnServedExpiry, when set, receives on every maintenance pass, for every
	// name this node serves, the expiry of the certificate THIS node holds for
	// it — the zero time when it holds none. Every node reports its own, so a
	// node left behind on a stale certificate shows on its own series; a check
	// that dials the hostname through DNS may be describing another node. Wire
	// it to a gauge.
	OnServedExpiry func(domain string, notAfter time.Time)
}

// LetsEncryptConfig configures Let's Encrypt certificate provisioning. Certificates
// and their persistent keys are stored in the shared storage.Backend.
type LetsEncryptConfig struct {
	Email               string
	Domains             []string
	DefaultDomain       string
	SyncIntervalMinutes int    // renewal-check + follower refresh interval (default 5)
	Staging             bool   // use Let's Encrypt staging environment (issued certs untrusted)
	RenewBeforeDays     int    // days before expiry to renew (0 = DefaultRenewBefore, 30 days)
	MaxRetriesPerHour   int    // max failed issuance attempts per domain per hour (0 = default 3)
	KeyType             string // "ecdsa-p256" (default) or "rsa-2048"
	DANE                DANEConfig

	// RSACompanion also keeps an RSA-2048 certificate for every name in
	// Domains, next to the ECDSA one, and serves it only to a client that
	// cannot use the ECDSA certificate but can use the RSA one. Such clients
	// are old appliances (printers, scanners, UPS cards) whose TLS stack offers
	// RSA key exchange or ECDHE_RSA and nothing signed with ECDSA; every other
	// client is served the ECDSA certificate exactly as before.
	//
	// The companion is filed as "<domain>+rsa" (chain and key), has its own
	// persistent key, and is ordered and renewed by the leader's maintenance
	// loop, only while the ECDSA certificate is in hand and fresh. It shares
	// the domain's issuance lease and retry budget, because the CA counts
	// validations and duplicate certificates per hostname, not per key.
	//
	// Not for on-demand hostnames: it would halve the new-order budget for a
	// client class that reaches the platform's own names. Not DANE-pinned
	// either: DesiredTLSARecords names the ECDSA key only. A client that
	// cannot use ECDSA was refused before; one that also validates DANE is
	// still refused, at verification rather than at the handshake.
	//
	// Requires KeyType "ecdsa-p256": with an RSA primary there is nothing for
	// a companion to add.
	RSACompanion bool

	// LocalDir, when set, keeps a copy of the certificate and key this node
	// serves for each name in Domains (and each companion) in this directory
	// on its own disk, so a process that starts while storage cannot be read
	// still serves them. Storage stays the source of truth: the copy is
	// written only after storage confirmed what it holds, read only when
	// storage could not be read at startup, and replaced by storage's answer
	// on the first maintenance tick that can read it. Nothing is ordered from
	// it. Created 0700 if missing, one 0600 file per name; NewManager fails
	// if it cannot be written. Empty = no local copy.
	LocalDir string
}

// DANEConfig configures DANE TLSA record computation for inbound SMTP (port 25).
// A non-empty MXHosts enables it. The manager never writes DNS; the operator
// publishes the computed records and the manager verifies them read-only.
type DANEConfig struct {
	MXHosts    []string
	TTLSeconds int
}

// Manager orchestrates self-driven Let's Encrypt issuance with caller-owned,
// persistent per-domain keys, so every renewal reuses the same key and the leaf's
// SPKI (and its DANE digest) never changes.
type Manager struct {
	keyStore   *KeyStore
	issuer     orderer
	certCache  *certCache
	challenges *ChallengeServer
	dane       *daneController
	logger     *slog.Logger

	domains       []string
	domainSet     map[string]bool
	defaultDomain string
	email         string
	staging       bool
	renewBefore   time.Duration
	checkInterval time.Duration
	isLeaderF     func() bool
	rsaCompanion  bool // LetsEncryptConfig.RSACompanion

	onDemand *onDemand // dynamic allow-set (nil when not configured)

	local *localCopy // LetsEncryptConfig.LocalDir (nil when off)

	tlsConfig      *tls.Config
	leaser         *issueLeaser // cluster-wide issuance lease (split-brain guard)
	retries        *retryBudget // per-domain failed-attempt cap (CA rate-limit guard)
	onDANEMatch    func(host string, matched bool)
	onServedExpiry func(domain string, notAfter time.Time)

	issuerMu sync.Mutex // guards lazy issuer creation
	inflight keyedMutex // per-domain issuance dedupe
	// refreshing dedupes follower storage reads per domain. Its own mutex, not
	// inflight: an order holds inflight for its whole duration, and a handshake
	// read that queued behind it on a node demoted mid-order waited minutes.
	refreshing keyedMutex
	issuing    sync.Map // domain -> struct{}: in-flight async issuance dedupe
	stopOnce   sync.Once
	stopCh     chan struct{}
	doneCh     chan struct{}
}

// DefaultRenewBefore is how long before expiry a certificate is renewed when
// Config.LetsEncrypt.RenewBeforeDays is unset.
const DefaultRenewBefore = 30 * 24 * time.Hour

// NewManager creates a TLS manager. backend is the shared storage backend; prefix
// is the storage base prefix (e.g. cfg.Storage.S3Prefix). If isLeaderF is provided
// and non-nil, only the cluster leader mints keys and talks to the CA.
func NewManager(ctx context.Context, cfg *Config, backend storage.Backend, prefix string, logger *slog.Logger, isLeaderF ...func() bool) (*Manager, error) {
	if !cfg.Enabled || cfg.Provider != "letsencrypt" {
		return nil, nil
	}
	if backend == nil {
		return nil, fmt.Errorf("tls: storage backend is required for letsencrypt provider")
	}

	var leaderFunc func() bool
	if len(isLeaderF) > 0 && isLeaderF[0] != nil {
		leaderFunc = isLeaderF[0]
		logger.Info("TLS: cluster mode — only the leader will obtain certificates")
	} else {
		logger.Info("TLS: single-instance mode (no cluster leader election)")
	}

	le := cfg.LetsEncrypt
	keyType := le.KeyType
	if keyType == "" {
		keyType = KeyTypeECDSAP256
	}
	if le.RSACompanion && keyType != KeyTypeECDSAP256 {
		return nil, fmt.Errorf("tls: an RSA companion certificate needs an %s primary, not %s", KeyTypeECDSAP256, keyType)
	}

	// Every name under its one spelling (normalizeDomain) before anything is
	// keyed by it.
	le.Domains = normalizeDomains(le.Domains)
	le.DefaultDomain = normalizeDomain(le.DefaultDomain)
	le.DANE.MXHosts = normalizeDomains(le.DANE.MXHosts)

	// Before anything reaches storage: a directory that cannot be used is a
	// configuration error, and the copy is what the reads below fall back on.
	var local *localCopy
	if le.LocalDir != "" {
		var err error
		if local, err = newLocalCopy(le.LocalDir, logger); err != nil {
			return nil, err
		}
	}

	// The lease and the key create-once are conditional writes. A backend that
	// ignores the condition cannot serve a cluster; a single node needs no
	// lease and carries on without one.
	leaseBackend := backend
	probeCtx, cancelProbe := context.WithTimeout(ctx, storageProbeTimeout)
	supported, err := verifyConditionalWrites(probeCtx, backend, prefix)
	cancelProbe()
	switch {
	case err != nil:
		logger.Warn("TLS: could not verify that storage honours conditional writes — assuming it does", "error", err)
	case !supported && leaderFunc != nil:
		return nil, fmt.Errorf("tls: storage backend ignores If-None-Match — the issuance lease and key create-once cannot work in a cluster; use a backend that honours conditional writes")
	case !supported:
		logger.Warn("TLS: storage backend ignores If-None-Match — single node, so the issuance lease is disabled; do not add nodes on this backend")
		leaseBackend = nil
	}

	keyStore := NewKeyStore(backend, prefix, keyType, leaderFunc, logger)
	// Challenge tokens are mirrored to shared storage so any node can answer the CA
	// even though only the leader drives the order (shared/gossiped MX hostname).
	challenges := NewChallengeServer(backend, prefix, logger)
	// Refresh rebuilds a cert from the durable chain + the persistent key; the key
	// always exists by the time a chain does, so this is load-only (never mints).
	cc := newCertCache(backend, prefix, keyStore.LoadCertKey, logger)

	renewBefore := DefaultRenewBefore
	if le.RenewBeforeDays > 0 {
		renewBefore = time.Duration(le.RenewBeforeDays) * 24 * time.Hour
	}
	checkInterval := time.Duration(le.SyncIntervalMinutes) * time.Minute
	if checkInterval <= 0 {
		checkInterval = 5 * time.Minute
	}

	// Default to 3 attempts/hour: safely under Let's Encrypt's 5 failed
	// validations per hostname per hour, so a persistent failure never exhausts
	// the CA-side budget.
	maxRetries := le.MaxRetriesPerHour
	if maxRetries <= 0 {
		maxRetries = 3
	}

	defaultDomain := le.DefaultDomain
	if defaultDomain == "" && len(le.Domains) > 0 {
		defaultDomain = le.Domains[0]
	}

	domainSet := domainSetOf(le.Domains)

	var daneCtl *daneController
	if len(le.DANE.MXHosts) > 0 {
		ttl := uint32(le.DANE.TTLSeconds)
		if ttl == 0 {
			ttl = 3600
		}
		// Soak = how long the previous digest stays published after a key
		// replacement: long enough for lagging nodes (≤ renewal/refresh interval) to
		// pick up the new cert AND for DNS (TTL) to propagate, with margin.
		soak := checkInterval
		if dnsTTL := time.Duration(ttl) * time.Second; dnsTTL > soak {
			soak = dnsTTL
		}
		soak *= 2
		if soak < 10*time.Minute {
			soak = 10 * time.Minute
		}
		daneCtl = newDANEController(keyStore, backend, prefix, le.DANE.MXHosts, ttl, soak, logger)
		// Read-only verification of the published records: drift alarm each
		// maintenance tick plus the issuance/activation gates. Always on with
		// DANE — it needs no credentials and never writes DNS.
		dnsTimeout := time.Duration(cfg.DNSTimeoutSeconds) * time.Second
		daneCtl.lookup = dane.NewResolverLookup(cfg.DNSResolvers, dnsTimeout)
		logger.Info("TLS: DANE TLSA computation enabled (port 25)", "mx_hosts", le.DANE.MXHosts, "ttl", ttl, "soak", soak, "verify_published", true)
	}

	nodeID := randNodeID()
	m := &Manager{
		keyStore:       keyStore,
		certCache:      cc,
		challenges:     challenges,
		dane:           daneCtl,
		leaser:         &issueLeaser{backend: leaseBackend, prefix: prefix, nodeID: nodeID, ttl: issueLeaseTTL, logger: logger},
		retries:        newRetryBudget(maxRetries),
		onDANEMatch:    cfg.OnDANEPublishedMatch,
		onServedExpiry: cfg.OnServedExpiry,
		logger:         logger,
		domains:        le.Domains,
		domainSet:      domainSet,
		defaultDomain:  defaultDomain,
		email:          le.Email,
		staging:        le.Staging,
		renewBefore:    renewBefore,
		checkInterval:  checkInterval,
		isLeaderF:      leaderFunc,
		rsaCompanion:   le.RSACompanion,
		stopCh:         make(chan struct{}),
		doneCh:         make(chan struct{}),
	}
	if cfg.OnDemand != nil {
		m.onDemand = newOnDemand(*cfg.OnDemand, backend, prefix)
		m.onDemand.isLeader = m.isLeader
	}
	if local != nil {
		m.useLocalCopy(local)
	}
	m.tlsConfig = m.buildTLSConfig()

	// Preload any certs already in storage so we can serve immediately, then run
	// maintenance (leader: issue/renew; follower: refresh) in the background.
	m.preload(ctx)
	// The allow-set is fetched BEFORE the first maintenance pass so a restarting
	// node issues/renews its on-demand hostnames on that pass rather than idling
	// a full interval; it is also its own loop, at its own (faster) cadence.
	m.refreshAllowSetIfConfigured(ctx)
	m.startOnDemand()
	m.startMaintenance()

	logger.Info("TLS manager initialized",
		"domains", le.Domains,
		"email", le.Email,
		"default_domain", defaultDomain,
		"key_type", keyType,
		"rsa_companion", le.RSACompanion,
		"local_dir", le.LocalDir,
		"dane_mx_hosts", le.DANE.MXHosts,
		"max_retries_per_hour", maxRetries,
		"node_id", nodeID)
	return m, nil
}

func (m *Manager) isLeader() bool {
	return m.isLeaderF == nil || m.isLeaderF()
}

// refreshAllowSetIfConfigured does one synchronous allow-set fetch during
// construction, bounded so a slow or down control plane delays startup by
// seconds rather than blocking it: an empty allow-set only means on-demand
// hostnames are refused until the first loop tick, while the platform's own
// static domains are unaffected.
func (m *Manager) refreshAllowSetIfConfigured(ctx context.Context) {
	if m.onDemand == nil {
		return
	}
	loadCtx, cancel := context.WithTimeout(ctx, onDemandStorageTimeout)
	defer cancel()
	if m.isLeader() {
		m.onDemand.hydrateIndex(loadCtx)
		m.onDemand.refreshLeader(ctx, m.logger, 15*time.Second)
		return
	}
	if err := m.onDemand.refreshFollower(loadCtx); err != nil {
		m.logger.Debug("TLS: no published on-demand allow-set yet", "error", err)
	}
}

// ensureIssuer lazily builds the ACME issuer (and registers the account) the first
// time the leader needs to issue. Followers never call this.
func (m *Manager) ensureIssuer(ctx context.Context) (orderer, error) {
	m.issuerMu.Lock()
	defer m.issuerMu.Unlock()
	if m.issuer != nil {
		return m.issuer, nil
	}
	accountKey, err := m.keyStore.LoadOrCreateAccountKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("load ACME account key: %w", err)
	}
	issuer := NewIssuer(accountKey, m.email, m.staging, m.challenges, m.logger)
	issuer.journal = newOrderJournal(m.certCache.backend, m.certCache.prefix, m.logger)
	m.issuer = issuer
	return m.issuer, nil
}

// buildTLSConfig constructs the tls.Config served to SMTP listeners and the
// dedicated :443 TLS-ALPN-01 challenge server. The GetCertificate guards mirror
// the previous autocert wiring (SNI default, case-fold, IP rejection, host
// whitelist, incomplete-chain warning).
func (m *Manager) buildTLSConfig() *tls.Config {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Advertise the ACME ALPN proto so the :443 challenge server can complete
		// TLS-ALPN-01. SMTP listeners clear NextProtos in initTLS.
		NextProtos: []string{acme.ALPNProto},
	}
	cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		serverName := hello.ServerName

		serverName = strings.ToLower(serverName) // RFC 4343: DNS names are case-insensitive

		// The leader stages the TLS-ALPN-01 token in shared storage before
		// asking the CA to validate. A follower may still have the previous
		// serving-only policy when the CA arrives, so it may read the token
		// for any name it already serves. That cannot start an order. Unknown
		// names on any node and serving-only names on the leader cost no I/O.
		if isALPNChallenge(hello) {
			if !m.canIssueName(serverName) && (!m.allowsName(serverName) || m.isLeader()) {
				return nil, fmt.Errorf("%w: %s", ErrHostNotAllowed, serverName)
			}
			if cert, ok := m.challenges.GetALPN(serverName); ok {
				return cert, nil
			}
			return nil, fmt.Errorf("%w: no tls-alpn-01 challenge in progress for %s", ErrCertificateUnavailable, serverName)
		}

		// A sender that omits SNI, or puts an IP literal in it (RFC 6066 forbids IP
		// SNI, but some MTAs send it anyway), hasn't named a certificate we can serve.
		// Fall back to the default domain's cert instead of hard-failing the
		// handshake — failing breaks opportunistic inbound TLS and surfaces on the
		// sender as "Failed to init TLS". The default domain is substituted before
		// the domain whitelist check, so a bogus SNI can never trigger issuance.
		if serverName == "" || isIPAddress(serverName) {
			if m.defaultDomain == "" {
				m.logger.Debug("TLS: no usable SNI and no default domain configured", "sni", hello.ServerName)
				return nil, ErrMissingServerName
			}
			m.logger.Debug("TLS: missing or IP-literal SNI - using default domain",
				"sni", hello.ServerName, "default_domain", m.defaultDomain)
			serverName = strings.ToLower(m.defaultDomain)
		}

		// The static whitelist first, then the dynamic allow-set. BOTH are pure
		// memory: an SNI in neither is refused here without a single byte of I/O,
		// which is what makes a flood of invented server names free — no storage
		// read, no control-plane query, and above all no CA order.
		if !m.allowsName(serverName) {
			return nil, fmt.Errorf("%w: %s", ErrHostNotAllowed, serverName)
		}
		onDemandHost := !m.domainSet[serverName]

		cert, err := m.getCertificate(serverName, onDemandHost)
		if err != nil {
			m.logger.Error("TLS: failed to get certificate", "server_name", serverName, "error", err)
			return nil, fmt.Errorf("%w for %s: %v", ErrCertificateUnavailable, serverName, err)
		}
		if m.rsaCompanion && !onDemandHost {
			if companion, ok := m.companionFor(hello, serverName, cert); ok {
				cert = companion
			}
		}
		// A leaf-only chain makes strict clients (Outlook / Exchange Online) abort.
		if len(cert.Certificate) <= 1 {
			m.logger.Warn("TLS: certificate chain may be incomplete (no intermediates)", "domain", serverName)
		}
		return cert, nil
	}
	return cfg
}

// errCertificateCurve is crypto/tls's reason for refusing an ECDSA certificate
// whose curve a TLS 1.2 client left out of supported_groups. crypto/tls exports
// no sentinel for it; TestCompanion_Handshakes pins the text.
const errCertificateCurve = "client doesn't support certificate curve"

// companionFor returns domain's RSA companion for a client that cannot use the
// primary certificate but can use the companion. Memory only: the handshake
// never reads storage for it, and a node that does not hold it yet serves the
// primary, as it did before the companion existed.
//
// Go's own ClientHelloInfo.SupportsCertificate decides, against the listener's
// real configuration (its cipher suites above all), on a copy of the hello
// with the server name cleared: the name was resolved above, through the
// default domain when there was none, and the check would otherwise refuse
// both certificates for an IP-literal SNI.
//
// The primary is judged by usableAtHandshake, not by the probe alone; see
// there for the one refusal the probe gets wrong.
func (m *Manager) companionFor(hello *tls.ClientHelloInfo, domain string, primary *tls.Certificate) (*tls.Certificate, bool) {
	probe := *hello
	probe.ServerName = ""
	if usableAtHandshake(probe, primary) {
		return nil, false
	}
	companion, ok := m.certCache.Get(layout.Companion(domain))
	if !ok || probe.SupportsCertificate(companion) != nil {
		return nil, false
	}
	return companion, true
}

// usableAtHandshake reports whether a handshake with the client behind probe
// can use cert. It is SupportsCertificate less one refusal the handshake does
// not make: a TLS 1.2 client that left an ECDSA certificate's curve out of
// supported_groups. The handshake negotiates X25519 and signs with P-256
// regardless, so such a client is served today, and switching it to RSA would
// gain nothing and fail DANE, which pins the primary key only.
//
// The refusal cannot simply be ignored, though: the probe makes it BEFORE it
// looks at cipher suites, so on its own it says nothing about whether the
// client offered an ECDSA suite at all. Asking again with the certificate's
// curve listed gets past that one check, and the answer is then the
// handshake's own.
func usableAtHandshake(probe tls.ClientHelloInfo, cert *tls.Certificate) bool {
	err := probe.SupportsCertificate(cert)
	if err == nil {
		return true
	}
	curve, ok := certificateCurve(cert)
	if err.Error() != errCertificateCurve || !ok {
		return false
	}
	probe.SupportedCurves = append(slices.Clone(probe.SupportedCurves), curve)
	return probe.SupportsCertificate(cert) == nil
}

// certificateCurve names the curve of an ECDSA certificate's key.
func certificateCurve(cert *tls.Certificate) (tls.CurveID, bool) {
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return 0, false
	}
	pub, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok {
		return 0, false
	}
	switch pub.Curve {
	case elliptic.P256():
		return tls.CurveP256, true
	case elliptic.P384():
		return tls.CurveP384, true
	case elliptic.P521():
		return tls.CurveP521, true
	}
	return 0, false
}

// allowsName reports whether a (lower-cased) server name is one this node may
// serve: in the static list or the on-demand allow-set. Pure memory.
func (m *Manager) allowsName(serverName string) bool {
	if m.domainSet[serverName] {
		return true
	}
	return m.onDemand != nil && m.onDemand.allows(serverName)
}

// canIssueName reports whether automatic issuance is allowed by the current
// policy. The configured platform names keep their own authority.
func (m *Manager) canIssueName(serverName string) bool {
	return m.domainSet[serverName] || m.onDemand != nil && m.onDemand.canIssue(serverName)
}

// getCertificate serves a cached cert. It NEVER runs the ACME flow inline on the
// handshake goroutine: a leader cache miss kicks asynchronous issuance and returns
// "unavailable" immediately (the sending MTA retries; maintenance fills the cache),
// so a slow CA can't stall handshakes for minutes. Followers do a throttled,
// deduplicated storage refresh.
//
// ON-DEMAND hostnames get one bounded exception, when HandshakeWait is set. The
// client behind them is typically a person's mail app connecting to a hostname
// they configured seconds ago, and "connection failed, try again" is a support
// ticket where an MTA's retry is invisible. So the handshake WAITS for the
// issuance already in flight — bounded, so a slow CA costs one client one
// timeout rather than the fleet's handshake capacity, and only for names the
// allow-set already vouched for.
func (m *Manager) getCertificate(domain string, onDemandHost bool) (*tls.Certificate, error) {
	canIssue := !onDemandHost || m.canIssueName(domain)
	usable := func(cert *tls.Certificate) bool {
		if canIssue {
			return true
		}
		now := time.Now()
		return cert.Leaf != nil && !now.Before(cert.Leaf.NotBefore) && now.Before(cert.Leaf.NotAfter) &&
			cert.Leaf.VerifyHostname(domain) == nil
	}
	if cert, ok := m.certCache.Get(domain); ok && usable(cert) {
		return cert, nil
	}

	wait := time.Duration(0)
	if onDemandHost && m.onDemand != nil && canIssue {
		wait = m.onDemand.cfg.HandshakeWait
	}

	if m.isLeader() && canIssue {
		// An on-demand hostname is not in preload() (the static list is), so a
		// leader that just restarted has a perfectly good certificate in storage
		// and nothing in memory. Ordering a new one for it would spend a CA order
		// to re-obtain what we already hold — check storage first, exactly as a
		// follower does. Static domains skip this: preload already covered them,
		// so a miss there really is "not issued yet".
		if onDemandHost {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			cert, err := m.certCache.Refresh(ctx, domain)
			cancel()
			if err == nil {
				return cert, nil
			}
			// Only a definite "none" may kick an order. A read that failed
			// says nothing, and the handshake can be repeated by anyone.
			if !absentFromStorage(err) {
				return nil, fmt.Errorf("%w: cannot tell whether a certificate exists for %s: %v", ErrCertificateUnavailable, domain, err)
			}
		}
		m.requestIssue(domain, onDemandHost) // async, deduplicated
		if wait > 0 {
			if cert, ok := m.awaitCertificate(domain, wait); ok {
				return cert, nil
			}
		}
		return nil, fmt.Errorf("%w: issuance in progress for %s", ErrCertificateUnavailable, domain)
	}

	// Followers and serve-only names only read storage on a miss. Dedup
	// concurrent handshakes and throttle those reads. The lock
	// is held only across the STORAGE READ, never across the wait below — ten
	// connections to one not-yet-issued hostname would otherwise queue on it and
	// the tenth would wait ten times the bound, long past any client's patience,
	// each holding a goroutine and a connection the whole time. It is the
	// read lock, not the issuance one: a read must never queue behind an order.
	cert, err := func() (*tls.Certificate, error) {
		unlock := m.refreshing.lock(domain)
		defer unlock()
		if cert, ok := m.certCache.Get(domain); ok && usable(cert) { // populated while we waited
			return cert, nil
		}
		if m.certCache.recentMiss(domain) {
			return nil, fmt.Errorf("%w: %s not yet issued by leader", ErrCertificateUnavailable, domain)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cert, err := m.certCache.Refresh(ctx, domain)
		if err != nil {
			m.certCache.noteMiss(domain)
			return nil, fmt.Errorf("%w: %s not available in storage: %v", ErrCertificateUnavailable, domain, err)
		}
		if !usable(cert) {
			m.certCache.noteMiss(domain)
			return nil, fmt.Errorf("%w: no valid certificate for %s", ErrCertificateUnavailable, domain)
		}
		return cert, nil
	}()
	if err == nil {
		return cert, nil
	}
	if wait > 0 {
		if cert, ok := m.awaitCertificate(domain, wait); ok {
			return cert, nil
		}
	}
	return nil, err
}

// awaitCertificate polls for a certificate appearing for `domain` within
// `limit`, from the in-memory cache (leader, filled by the issuance it just
// kicked) or from storage (follower, filled by the leader's issuance).
//
// Polling rather than a completion channel, deliberately: the certificate can
// arrive from ANOTHER node, so there is no local future to wait on, and a poll
// costs one small read per second against a bound measured in seconds.
func (m *Manager) awaitCertificate(domain string, limit time.Duration) (*tls.Certificate, bool) {
	deadline := time.Now().Add(limit)
	leader := m.isLeader()
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, false
		}
		sleep := time.Second
		if remaining < sleep {
			sleep = remaining
		}
		// select, not a bare Sleep: a shutdown must not wait out every pinned
		// handshake, and Stop() has its own 10s patience.
		select {
		case <-time.After(sleep):
		case <-m.stopCh:
			return nil, false
		}
		if cert, ok := m.certCache.Get(domain); ok {
			return cert, true
		}
		if leader {
			continue // the issuance we kicked publishes into the cache directly
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		cert, err := m.certCache.Refresh(ctx, domain)
		cancel()
		if err == nil {
			return cert, true
		}
	}
}

// requestIssue triggers asynchronous issuance for a domain on the leader,
// deduplicated so repeated handshakes don't spawn duplicate issuance goroutines.
//
// For an ON-DEMAND hostname it enforces the SAME guards the maintenance loop
// does, and that is not defensive duplication — it is the difference between a
// budget and a suggestion. A handshake is triggered by ANYONE who can open a
// TCP connection and send an SNI, so without them a bulk onboarding (or a
// client that simply connects early) drives one CA order per hostname within
// minutes, exhausts the account-wide new-order limit, and takes RENEWALS for
// existing customers down with it — the exact outcome MaxNewOrdersPerHour
// exists to prevent.
//
// The retry budget is asked BEFORE a new-order token is taken. issueWithKey
// asks it again, but only after the token is spent, so a name past its budget
// (orders that keep failing, or a CA rate limit) spent one token per handshake
// for an order that was never placed, and a busy one emptied the node's
// budget for every other name's first certificate (issue #6).
func (m *Manager) requestIssue(domain string, onDemandHost bool) {
	domain = strings.ToLower(domain)
	if _, inFlight := m.issuing.LoadOrStore(domain, struct{}{}); inFlight {
		return
	}
	safego.Go(m.logger, "tls-issue", func() {
		defer m.issuing.Delete(domain)
		ctx, cancel := context.WithTimeout(context.Background(), issueTimeout)
		defer cancel()
		if onDemandHost && m.onDemand != nil {
			if !m.canIssueName(domain) {
				return
			}
			// Ahead of the pre-flight too: it caches only failures, so a name
			// that resolves would cost a DNS lookup per handshake for nothing.
			if wait, ok := m.retries.allow(domain); !ok {
				m.logger.Debug("TLS: handshake issuance skipped — retry budget exhausted", "domain", domain, "retry_in", wait.Round(time.Second))
				return
			}
			if ok, reason := m.onDemand.preflightOK(ctx, domain); !ok {
				m.logger.Debug("TLS: handshake issuance skipped — DNS pre-flight", "domain", domain, "reason", reason)
				return
			}
			if !m.canIssueName(domain) {
				return
			}
			if !m.onDemand.orders.take() {
				m.logger.Info("TLS: handshake issuance deferred — new-order budget exhausted", "domain", domain)
				return
			}
		}
		if _, err := m.obtain(ctx, domain); err != nil {
			m.logger.Warn("TLS: background issuance failed", "domain", domain, "error", err)
		}
	})
}

// obtain issues (or re-issues) a certificate for domain reusing its persistent
// key, deduplicating concurrent requests for the same domain.
func (m *Manager) obtain(ctx context.Context, domain string) (*tls.Certificate, error) {
	domain = strings.ToLower(domain)
	unlock := m.inflight.lock(domain)
	defer unlock()

	// Another goroutine may have populated the cache while we waited.
	if cert, ok := m.certCache.Get(domain); ok {
		return cert, nil
	}

	if err := m.dane.gateIssuance(ctx, domain); err != nil {
		return nil, err
	}
	certKey, err := m.keyStore.LoadOrCreateCertKey(ctx, domain)
	if err != nil {
		return nil, err
	}
	return m.issueWithKey(ctx, domain, certKey, false)
}

// issueWithKey runs the ACME flow for domain with the given key and stores the
// resulting chain, serialized cluster-wide by the issuance lease so two
// believed-leaders can't drive duplicate orders. Attempts are additionally
// capped by the per-domain retry budget so a persistent failure (firewall, DNS)
// can't burn through the CA's failed-validation rate limit.
//
// force is the operator's manual renewal: it orders even though storage holds a
// certificate outside the renewal window, because replacing a still-valid
// certificate (mis-issuance, a CA-requested replacement) is exactly what the
// command exists for. It skips only that freshness check — the lease and the
// retry budget still apply, so a forced order is serialized and bounded like
// any other.
func (m *Manager) issueWithKey(ctx context.Context, domain string, certKey crypto.Signer, force bool) (*tls.Certificate, error) {
	hostname := layout.CertDomain(domain) // a static RSA companion uses its own storage name
	if m.onDemand != nil && !m.canIssueName(hostname) {
		return nil, fmt.Errorf("%w: issuance is no longer allowed for %s", ErrHostNotAllowed, domain)
	}
	if wait, ok := m.retries.allow(domain); !ok {
		return nil, fmt.Errorf("issuance retry budget exhausted for %s (max %d failed attempts per hour, protecting CA rate limits); next attempt allowed in %s",
			domain, m.retries.max, wait.Round(time.Second))
	}

	// Taking the lease is a write, so reaching the CA at all means storage
	// accepted an object from this node seconds ago. That is the cheapest
	// guard against spending an order we cannot keep, and it is why no separate
	// writability probe is needed here.
	release, ok := m.acquireIssueLease(ctx, domain)
	if !ok {
		// Another node holds the issuance lease. Don't drive a duplicate ACME order;
		// serve the peer's result from storage if it's there yet.
		m.logger.Info("TLS: issuance deferred — lease held by another node", "domain", domain)
		// Not under force: the peer's certificate answers "is there one to serve",
		// but the operator asked for a NEW order, and handing back the stored
		// certificate would report a renewal that never happened.
		if cert, err := m.certCache.Refresh(ctx, domain); err == nil && !force {
			return cert, nil
		}
		return nil, fmt.Errorf("issuance in progress on another node for %s", domain)
	}
	defer release()

	// Re-check storage now that we hold the lease: a peer that just released it may
	// already have produced a still-fresh certificate, so we must not re-issue.
	// Refresh runs under force too (it adopts whatever a peer stored); only the
	// decision to stop there is skipped. A read that FAILED stops everything
	// but a forced order: this is the last look before the CA, and a peer's
	// fresh certificate that could not be read for a moment was ordered over.
	// Force is the operator saying "order whatever storage says".
	stored, rerr := m.certCache.Refresh(ctx, domain)
	switch {
	case rerr == nil && !force:
		if na, ok := m.certCache.leafNotAfter(domain); ok && time.Until(na) > m.renewBefore {
			m.logger.Debug("TLS: skipping issuance — peer already produced a fresh cert", "domain", domain)
			return stored, nil
		}
	case rerr == nil, force, absentFromStorage(rerr):
	default:
		return nil, fmt.Errorf("not ordering for %s: %w: %v", domain, ErrStorageUnavailable, rerr)
	}

	issuer, err := m.ensureIssuer(ctx)
	if err != nil {
		m.retries.recordFailure(domain)
		return nil, err
	}
	// The name may have lost issuance permission while waiting for a lease or
	// loading a key or chain. Read the latest policy before contacting the CA.
	if m.onDemand != nil && !m.canIssueName(hostname) {
		return nil, fmt.Errorf("%w: issuance is no longer allowed for %s", ErrHostNotAllowed, domain)
	}
	chainPEM, err := issuer.Issue(ctx, domain, certKey)
	if err != nil {
		m.retries.recordFailure(domain)
		// A rate limit names how long to wait, and the CA means across
		// attempts: the retry budget alone would place three more orders an
		// hour against a limit that just said "a week".
		if until, ok := rateLimitedUntil(err); ok {
			m.retries.block(domain, until)
			m.logger.Error("TLS: the CA rate-limited this domain — no further orders until the limit lifts",
				"domain", domain, "until", until.UTC().Format(time.RFC3339), "error", err)
		}
		return nil, err
	}
	cert, err := m.certCache.Store(ctx, domain, chainPEM, certKey)
	if err != nil {
		// The order was already consumed; a retry drives a fresh one, so a
		// persistent storage failure must also back off.
		m.retries.recordFailure(domain)
		if cert == nil || !errors.Is(err, errPersistFailed) {
			return nil, err // the chain itself is unusable — nothing worth keeping
		}
		// Storage refused a certificate we have already paid for. Serve it and
		// keep it for the next tick rather than discard it and order again.
		m.certCache.hold(domain, cert, chainPEM)
		m.logger.Error("TLS: certificate issued but NOT stored — serving it from memory and retrying the write each tick; do not re-run issuance, the order is spent",
			"domain", domain, "not_after", cert.Leaf.NotAfter, "error", err)
		return cert, fmt.Errorf("%w for %s: %v", ErrOrderNotPersisted, domain, err)
	}
	m.retries.reset(domain)
	return cert, nil
}

// defaultRateLimitBackoff is how long a rate-limited domain waits when the CA
// names no Retry-After. Let's Encrypt's limits are measured in hours and
// weeks; an hour is the shortest wait that is not a guess at a shorter one.
const defaultRateLimitBackoff = time.Hour

// rateLimitedUntil reports whether err is the CA saying "rate limited", and
// until when. acme.RateLimit wants the bare *acme.Error; ours arrive wrapped.
func rateLimitedUntil(err error) (time.Time, bool) {
	var ae *acme.Error
	if !errors.As(err, &ae) {
		return time.Time{}, false
	}
	wait, ok := acme.RateLimit(ae)
	if !ok {
		return time.Time{}, false
	}
	if wait <= 0 {
		wait = defaultRateLimitBackoff
	}
	return time.Now().Add(wait), true
}

// acquireIssueLease takes the cluster-wide issuance lease for domain, returning a
// release func and whether it was acquired. Nil-safe for tests/single-node.
//
// The lease is the hostname's: a companion's name takes its domain's lease, so
// its order and the primary's never run at once anywhere in the cluster. They
// would share the TLS-ALPN-01 answer, which is filed by hostname.
func (m *Manager) acquireIssueLease(ctx context.Context, domain string) (func(), bool) {
	if m.leaser == nil {
		return func() {}, true
	}
	return m.leaser.acquire(ctx, layout.CertDomain(domain))
}

// preload loads any already-issued certs from storage into memory so the server
// can serve before maintenance runs. Best-effort. A name storage could not be
// read for is served from the local copy, when there is one; a name storage
// answered for, "none" included, is not.
func (m *Manager) preload(ctx context.Context) {
	loadCtx, cancel := context.WithTimeout(ctx, preloadTimeout)
	defer cancel()
	for _, d := range slices.Concat(m.domains, m.companionNames()) {
		_, err := m.certCache.Refresh(loadCtx, d)
		switch {
		case err == nil:
			m.logger.Info("TLS: preloaded certificate from storage", "domain", d)
		case m.local != nil && errors.Is(err, ErrStorageUnavailable):
			m.startFromLocalCopy(d, err)
		default:
			m.logger.Debug("TLS: no preexisting certificate to preload", "domain", d, "error", err)
		}
	}
}

// companionNames is the name of every configured domain's RSA companion, none
// when RSACompanion is off.
func (m *Manager) companionNames() []string {
	if !m.rsaCompanion {
		return nil
	}
	names := make([]string, 0, len(m.domains))
	for _, d := range m.domains {
		names = append(names, layout.Companion(d))
	}
	return names
}

// TLSConfig returns a clone of the TLS configuration for HTTP/SMTP servers.
func (m *Manager) TLSConfig() *tls.Config {
	if m == nil || m.tlsConfig == nil {
		return nil
	}
	return m.tlsConfig.Clone()
}

// HTTPHandler returns the HTTP-01 challenge handler for the :80 / health servers.
func (m *Manager) HTTPHandler() http.Handler {
	if m == nil {
		return nil
	}
	return m.challenges.HTTPHandler()
}

// CertificateInfo describes a certificate's validity window.
type CertificateInfo struct {
	Domain          string
	NotBefore       time.Time
	NotAfter        time.Time
	DaysUntilExpiry int
	IsExpired       bool
	Error           error
}

// GetCertificateInfo reports the current certificate state for a domain.
func (m *Manager) GetCertificateInfo(domain string) CertificateInfo {
	info := CertificateInfo{Domain: domain}
	if m == nil {
		info.Error = fmt.Errorf("TLS manager not initialized")
		return info
	}
	cert, ok := m.certCache.Get(domain)
	if !ok {
		// Attempt a storage refresh before reporting unavailable.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var err error
		cert, err = m.certCache.Refresh(ctx, domain)
		if err != nil {
			info.Error = fmt.Errorf("no certificate available for %s: %w", domain, err)
			return info
		}
	}
	if cert.Leaf != nil {
		info.NotBefore = cert.Leaf.NotBefore
		info.NotAfter = cert.Leaf.NotAfter
		info.DaysUntilExpiry = int(time.Until(cert.Leaf.NotAfter).Hours() / 24)
		info.IsExpired = time.Now().After(cert.Leaf.NotAfter)
	}
	return info
}

// CheckCertificates logs the status of every configured domain.
func (m *Manager) CheckCertificates() {
	if m == nil {
		return
	}
	m.logger.Info("checking certificate status for all domains")
	for _, domain := range m.domains {
		info := m.GetCertificateInfo(domain)
		switch {
		case info.Error != nil:
			m.logger.Warn("certificate check failed", "domain", domain, "error", info.Error)
		case info.IsExpired:
			m.logger.Error("certificate EXPIRED", "domain", domain, "expired_at", info.NotAfter)
		case info.DaysUntilExpiry <= 30:
			m.logger.Info("certificate expiring soon", "domain", domain, "days_remaining", info.DaysUntilExpiry)
		}
	}
}

// RenewCertificate re-issues a domain's certificate reusing its persistent key, so
// the SPKI (and any DANE TLSA record) is unchanged. Must run on the leader.
//
// It ALWAYS drives a new order, however fresh the current certificate is: the
// maintenance loop already renews on schedule, so the only reason to call this
// is to replace a certificate that is still valid. Each call spends one of the
// CA's duplicate-certificate allowance (Let's Encrypt: 5 per identifier set per
// week), which is the caller's to budget.
func (m *Manager) RenewCertificate(domain string) ([]string, error) {
	if m == nil {
		return nil, fmt.Errorf("TLS manager not initialized")
	}
	if !m.isLeader() {
		return nil, fmt.Errorf("certificate renewal must be performed on the cluster leader node")
	}
	domain = normalizeDomain(domain)
	if !m.domainSet[domain] {
		return nil, fmt.Errorf("domain %q is not in the configured domain list", domain)
	}
	ctx, cancel := context.WithTimeout(context.Background(), issueTimeout)
	defer cancel()

	unlock := m.inflight.lock(domain)
	defer unlock()

	// Manual renewal is the documented override for the DANE issuance gate:
	// surface what the gate would have blocked, but proceed.
	if err := m.dane.gateIssuance(ctx, domain); err != nil {
		m.logger.Warn("TLS: DANE gate would block automatic issuance — proceeding (manual renewal overrides)", "domain", domain, "reason", err)
	}
	certKey, err := m.keyStore.LoadOrCreateCertKey(ctx, domain)
	if err != nil {
		return nil, err
	}
	if _, err := m.issueWithKey(ctx, domain, certKey, true); err != nil {
		return nil, fmt.Errorf("renew %s: %w", domain, err)
	}
	m.logger.Info("certificate renewed (key reused — SPKI unchanged)", "domain", domain)
	return []string{domain}, nil
}

// DesiredTLSARecords returns the DANE TLSA records the operator should publish for
// the configured MX hosts. Empty when DANE is disabled.
func (m *Manager) DesiredTLSARecords(ctx context.Context) ([]dane.TLSARecord, error) {
	if m == nil || m.dane == nil {
		return nil, nil
	}
	return m.dane.DesiredRecords(ctx)
}

// Stop shuts down the maintenance loop.
func (m *Manager) Stop() {
	if m == nil {
		return
	}
	m.stopOnce.Do(func() {
		close(m.stopCh)
		select {
		case <-m.doneCh:
		case <-time.After(10 * time.Second):
			m.logger.Warn("TLS: maintenance loop did not stop in time")
		}
	})
}

func isALPNChallenge(hello *tls.ClientHelloInfo) bool {
	return len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == acme.ALPNProto
}

// isIPAddress reports whether host parses as an IP literal.
func isIPAddress(host string) bool {
	return net.ParseIP(host) != nil
}

// keyedMutex provides per-key mutual exclusion for issuance dedupe.
type keyedMutex struct {
	mu sync.Mutex
	m  map[string]*sync.Mutex
}

func (k *keyedMutex) lock(key string) func() {
	mu := k.forKey(key)
	mu.Lock()
	return mu.Unlock
}

// tryLock takes the key's mutex only if it is free, for callers that would
// rather skip a busy domain than queue behind it. The holder is issuing or
// storing for that domain, which supersedes anything the caller was going to do
// with it anyway.
func (k *keyedMutex) tryLock(key string) (func(), bool) {
	mu := k.forKey(key)
	if !mu.TryLock() {
		return nil, false
	}
	return mu.Unlock, true
}

func (k *keyedMutex) forKey(key string) *sync.Mutex {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.m == nil {
		k.m = make(map[string]*sync.Mutex)
	}
	mu, ok := k.m[key]
	if !ok {
		mu = &sync.Mutex{}
		k.m[key] = mu
	}
	return mu
}
