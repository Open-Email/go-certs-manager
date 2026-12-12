package certmanager

import (
	"context"
	"crypto/tls"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Open-Email/go-certs-manager/storage"
)

// A name whose orders keep failing stays on the allow-set until its authority
// notices: a vanity name whose CAA was changed to exclude our CA after it was
// verified is one, and nothing rechecks it on a schedule. Its retry budget
// stops the ORDERS after the third failure in the hour. The new-order tokens
// must stop there too: the budget is the node's for every on-demand name, and a
// busy failing name (an MX gets a handshake from every sender) would otherwise
// spend one per handshake for nothing and starve every new name's first
// certificate (issue #6).

const failingName = "mx.failing.example"

// newFailingOrderManager is a leader whose CA refuses every order, with the
// default retry budget and a new-order budget far larger than it.
func newFailingOrderManager(t *testing.T, cfg OnDemandConfig) (*Manager, *countingCA) {
	t.Helper()
	fs, err := storage.NewFilesystemBackend(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxNewOrdersPerHour = 40
	m := newOnDemandManager(t, fs, true, cfg)
	ca := &countingCA{err: errors.New("urn:ietf:params:acme:error:caa: CAA record forbids issuance")}
	m.issuer = ca
	m.renewBefore = 30 * 24 * time.Hour
	m.retries = newRetryBudget(3)
	m.onDemand.store([]string{failingName})
	return m, ca
}

func orderTokensSpent(m *Manager) int {
	m.onDemand.orders.mu.Lock()
	defer m.onDemand.orders.mu.Unlock()
	return len(m.onDemand.orders.events)
}

// leaderHandshake drives one TLS handshake for name on the leader and waits for the
// issuance it may have started to finish.
func leaderHandshake(t *testing.T, m *Manager, name string) {
	t.Helper()
	if _, err := m.tlsConfig.GetCertificate(&tls.ClientHelloInfo{ServerName: name}); !errors.Is(err, ErrCertificateUnavailable) {
		t.Fatalf("handshake for %s: %v", name, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, running := m.issuing.Load(name); !running {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("issuance for %s did not finish", name)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestOnDemand_HandshakesPastTheRetryBudgetSpendNoNewOrderTokens(t *testing.T) {
	var lookups atomic.Int32
	m, ca := newFailingOrderManager(t, OnDemandConfig{ExpectedTarget: "smtp.platform.example"})
	m.onDemand.resolveFn = func(context.Context, string, string) string {
		lookups.Add(1)
		return ""
	}

	for range 10 {
		leaderHandshake(t, m, failingName)
	}

	if ca.orders != 3 {
		t.Fatalf("CA saw %d orders, want 3: the retry budget allows three failed attempts an hour", ca.orders)
	}
	if got := orderTokensSpent(m); got != 3 {
		t.Fatalf("10 handshakes spent %d new-order tokens for 3 orders", got)
	}
	// Past the budget the handshake has nothing to order, so it asks DNS
	// nothing either: the pre-flight caches only failures, and this name
	// resolves.
	if got := lookups.Load(); got != 3 {
		t.Fatalf("10 handshakes ran %d DNS pre-flights, want 3", got)
	}
}

// The CA's own rate limit blocks a name for as long as the CA said, through the
// same budget: no token while it lasts either.
func TestOnDemand_HandshakesForARateLimitedNameSpendNoNewOrderTokens(t *testing.T) {
	m, _ := newFailingOrderManager(t, OnDemandConfig{})
	m.retries.block(failingName, time.Now().Add(time.Hour))

	for range 5 {
		leaderHandshake(t, m, failingName)
	}

	// The CA sees no order with or without the fix: issueWithKey asks the
	// same budget before it reaches the CA. Only the tokens measure it.
	if got := orderTokensSpent(m); got != 0 {
		t.Fatalf("handshakes for a rate-limited name spent %d new-order tokens", got)
	}
}

// The maintenance loop takes a token for each first issuance it attempts, and
// a failing name stays a first issuance on every tick.
func TestOnDemandMaintenance_PastTheRetryBudgetSpendsNoNewOrderToken(t *testing.T) {
	m, ca := newFailingOrderManager(t, OnDemandConfig{MaxConcurrentOrders: 1})

	for range 6 {
		m.maintainOnDemand(true)
	}

	if ca.orders != 3 {
		t.Fatalf("CA saw %d orders, want 3", ca.orders)
	}
	if got := orderTokensSpent(m); got != 3 {
		t.Fatalf("6 maintenance ticks spent %d new-order tokens for 3 orders", got)
	}
}

// Adopting a chain that is already in storage orders nothing, so an exhausted
// budget must not stand in its way: a peer may have issued what this leader
// could not.
func TestOnDemandMaintenance_AdoptsAStoredChainPastTheRetryBudget(t *testing.T) {
	m, _ := newFailingOrderManager(t, OnDemandConfig{MaxConcurrentOrders: 1})
	for range 3 {
		m.retries.recordFailure(failingName)
	}
	if _, ok := m.retries.allow(failingName); ok {
		t.Fatal("setup: the retry budget should be exhausted")
	}
	ctx := context.Background()
	key, err := m.keyStore.LoadOrCreateCertKey(ctx, failingName)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := chainWithSerial(key, failingName, 77)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.certCache.persist(ctx, failingName, chain, 1); err != nil {
		t.Fatal(err)
	}

	m.maintainOnDemand(true)

	served, ok := m.certCache.Get(failingName)
	if !ok || served.Leaf.SerialNumber.Int64() != 77 {
		t.Fatalf("the stored certificate was not adopted (ok=%v)", ok)
	}
	// The served serial alone would not tell: Refresh loads the stored chain
	// even when the closure goes on to treat the name as a first issuance.
	// That path takes a token, so the token count is what shows adoption.
	// (The CA cannot see an order here either way: issueWithKey asks the
	// exhausted budget before it reaches the CA.)
	if got := orderTokensSpent(m); got != 0 {
		t.Fatalf("adopting a stored chain spent %d new-order tokens", got)
	}
}
