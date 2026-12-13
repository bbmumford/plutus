/*
 * Copyright (c) 2026 Brandon Miller-Mumford. Licensed under the MIT License; see LICENSE.
 */
package witness

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/bbmumford/plutus/canonical"
	"github.com/bbmumford/plutus/internal/swarmtopic"
)

func TestBroadcastService_ErrorResponse(t *testing.T) {
	t.Parallel()
	engine := swarmtopic.NewLoopback("self")
	reg := NewWitnessRegistry(engine, nil)
	_, key := registerWitness(t, reg, 0.5)
	svc := NewBroadcastService(engine, reg)

	fakeResp := &fakeBroadcastResponder{svc: svc, key: key, errStr: "rpc rejected"}
	_, _ = swarmtopic.Subscribe(engine, canonical.BroadcastTopic(), fakeResp)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := svc.BroadcastTx(ctx, "ethereum", []byte("signed-tx")); err == nil {
		t.Error("expected broadcast error response")
	}
}

func TestBroadcastService_Timeout(t *testing.T) {
	t.Parallel()
	engine := swarmtopic.NewLoopback("self")
	svc := NewBroadcastService(engine, nil)

	// No responder -- ctx must deadline.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := svc.BroadcastTx(ctx, "ethereum", []byte("signed-tx")); err == nil {
		t.Error("expected timeout error")
	}
}

func TestBroadcastService_Validation(t *testing.T) {
	t.Parallel()
	engine := swarmtopic.NewLoopback("self")
	svc := NewBroadcastService(engine, nil)

	if _, err := svc.BroadcastTx(context.Background(), "", []byte("x")); err == nil {
		t.Error("expected chainID required")
	}
	if _, err := svc.BroadcastTx(context.Background(), "ethereum", nil); err == nil {
		t.Error("expected signedTx required")
	}
}

func TestBroadcastService_OnBroadcast_MalformedDropped(t *testing.T) {
	t.Parallel()
	engine := swarmtopic.NewLoopback("self")
	svc := NewBroadcastService(engine, nil)

	// Malformed payload must not panic.
	svc.OnBroadcast(canonical.BroadcastResponseTopic(), "peer", []byte("not-json"))
	// Response for unknown requestID must be silently dropped.
	resp := broadcastResponse{RequestID: "no-such", TxHash: "0xabc"}
	data, _ := json.Marshal(resp)
	svc.OnBroadcast(canonical.BroadcastResponseTopic(), "peer", data)
}

// fakeBroadcastResponder subscribes to the broadcast topic and answers each
// incoming request through svc, signed by the witness key key.
type fakeBroadcastResponder struct {
	svc    *BroadcastService
	key    ed25519.PrivateKey
	txHash string
	errStr string
}

func (r *fakeBroadcastResponder) OnBroadcast(topic string, from string, payload []byte) {
	if topic != canonical.BroadcastTopic() {
		return
	}
	var req broadcastRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		return
	}
	_ = r.svc.Answer(req.RequestID, r.txHash, r.errStr, r.key)
}

// --- BalanceVerifier integration ---

// fakeBalanceProvider lets tests serve BalanceSnapshots for specific chains.
type fakeBalanceProvider struct {
	snapshot BalanceSnapshot
	err      error
}

func (p *fakeBalanceProvider) QueryBalance(ctx context.Context, addr, token string) (BalanceSnapshot, error) {
	if p.err != nil {
		return BalanceSnapshot{}, p.err
	}
	return p.snapshot, nil
}

func TestBalanceVerifier_QuerySucceeds(t *testing.T) {
	t.Parallel()
	// 3 co-located verifier+witness instances on one engine. Each registers a
	// provider and runs in the same process.
	engine := swarmtopic.NewLoopback("self")

	// Three witness-side verifiers sharing the engine.
	snap := BalanceSnapshot{
		Balance:     big.NewInt(4242),
		Decimals:    18,
		BlockHash:   "0xblock",
		BlockNumber: 1000,
		Timestamp:   time.Now(),
	}
	for i := 0; i < 3; i++ {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		wv := NewBalanceVerifier(engine, BalanceVerifierConfig{
			WitnessPrivKey: priv,
			Providers: map[string]ChainBalanceProvider{
				"ethereum": &fakeBalanceProvider{snapshot: snap},
			},
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() { _ = wv.Run(ctx) }()
	}

	// Client-side verifier (also on the same engine).
	client := NewBalanceVerifier(engine, BalanceVerifierConfig{
		Policy: VerificationPolicy{MinWitnesses: 3, MinAgreement: 2, Timeout: 2 * time.Second},
	})

	// Give witnesses a moment to subscribe.
	time.Sleep(50 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result, err := client.QueryBalance(ctx, BalanceQuery{
		ChainID:       "ethereum",
		Address:       "0xSomeone",
		MaxAgeSeconds: 3600,
	})
	if err != nil {
		t.Fatalf("QueryBalance: %v", err)
	}
	if result.Balance.Cmp(snap.Balance) != 0 {
		t.Errorf("balance: got %s, want %s", result.Balance, snap.Balance)
	}
	if result.QuorumCount < 2 {
		t.Errorf("quorum count: got %d, want >=2", result.QuorumCount)
	}
}

func TestBalanceVerifier_QueryValidation(t *testing.T) {
	t.Parallel()
	engine := swarmtopic.NewLoopback("self")
	v := NewBalanceVerifier(engine, BalanceVerifierConfig{})
	if _, err := v.QueryBalance(context.Background(), BalanceQuery{ChainID: "", Address: "0xA"}); err == nil {
		t.Error("expected chainID required")
	}
	if _, err := v.QueryBalance(context.Background(), BalanceQuery{ChainID: "ethereum", Address: ""}); err == nil {
		t.Error("expected address required")
	}
}

func TestBalanceVerifier_Run_RequiresConfig(t *testing.T) {
	t.Parallel()
	engine := swarmtopic.NewLoopback("self")
	v := NewBalanceVerifier(engine, BalanceVerifierConfig{}) // no priv key
	if err := v.Run(context.Background()); err == nil {
		t.Error("expected priv key required")
	}

	// Priv key but no providers.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	v = NewBalanceVerifier(engine, BalanceVerifierConfig{WitnessPrivKey: priv})
	if err := v.Run(context.Background()); err == nil {
		t.Error("expected providers required")
	}
}

func TestBalanceVerifier_QueryCached(t *testing.T) {
	t.Parallel()
	engine := swarmtopic.NewLoopback("self")
	v := NewBalanceVerifier(engine, BalanceVerifierConfig{})
	// Cache is empty — returns nil.
	if got := v.QueryCached("ethereum", "0xA", ""); got != nil {
		t.Error("expected nil cache miss")
	}
}

func TestBalanceVerifier_RegisterProvider(t *testing.T) {
	t.Parallel()
	engine := swarmtopic.NewLoopback("self")
	v := NewBalanceVerifier(engine, BalanceVerifierConfig{})
	v.RegisterProvider("ethereum", &fakeBalanceProvider{
		snapshot: BalanceSnapshot{Balance: big.NewInt(1), Timestamp: time.Now()},
	})
	v.mu.Lock()
	_, ok := v.providers["ethereum"]
	v.mu.Unlock()
	if !ok {
		t.Error("expected provider registered")
	}
}

// --- WitnessRegistry integration ---

func TestWitnessRegistry_RegisterAndFind(t *testing.T) {
	t.Parallel()
	engine := swarmtopic.NewLoopback("self")
	r := &WitnessRegistry{node: engine, entries: map[string]*WitnessRegistration{}}
	// Manually register topic so Publish works.

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	reg := WitnessRegistration{
		PubKey:       pub,
		ChainIDs:     []string{"ethereum", "polygon"},
		Reputation:   0.8,
		RegisteredAt: time.Now(),
	}
	if err := reg.Sign(priv); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := r.Register(reg); err != nil {
		t.Fatalf("Register: %v", err)
	}
	got := r.FindForChain("ethereum")
	if len(got) != 1 {
		t.Fatalf("FindForChain: got %d, want 1", len(got))
	}
	if r.Count() != 1 {
		t.Errorf("Count: got %d, want 1", r.Count())
	}
	fetched := r.Get(pub)
	if fetched == nil || fetched.Reputation != 0.8 {
		t.Errorf("Get: got %+v, want reputation 0.8", fetched)
	}
}

func TestWitnessRegistry_ValidationErrors(t *testing.T) {
	t.Parallel()
	engine := swarmtopic.NewLoopback("self")
	r := &WitnessRegistry{node: engine, entries: map[string]*WitnessRegistration{}}

	// Short pubkey.
	if err := r.Register(WitnessRegistration{PubKey: []byte{1, 2}, ChainIDs: []string{"ethereum"}}); err == nil {
		t.Error("expected short-pubkey error")
	}
	// No chains.
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := r.Register(WitnessRegistration{PubKey: pub}); err == nil {
		t.Error("expected no-chains error")
	}
	// Unsigned registration: has pubkey + chains but no signature.
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := r.Register(WitnessRegistration{PubKey: pub2, ChainIDs: []string{"ethereum"}}); err == nil {
		t.Error("expected unsigned-registration error")
	}
	// Mismatched signature: signed by different key.
	pub3, _, _ := ed25519.GenerateKey(rand.Reader)
	_, priv4, _ := ed25519.GenerateKey(rand.Reader)
	bad := WitnessRegistration{PubKey: pub3, ChainIDs: []string{"ethereum"}}
	// Force-forge a signature over the wrong key's canonical bytes.
	bad.PubKey = priv4.Public().(ed25519.PublicKey)
	_ = bad.Sign(priv4)
	bad.PubKey = pub3 // restore mismatched pubkey
	if err := r.Register(bad); err == nil {
		t.Error("expected mismatched-signature error")
	}
}

func TestWitnessRegistry_UpdateReputation(t *testing.T) {
	t.Parallel()
	engine := swarmtopic.NewLoopback("self")
	r := &WitnessRegistry{node: engine, entries: map[string]*WitnessRegistration{}}

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	reg := WitnessRegistration{
		PubKey: pub, ChainIDs: []string{"ethereum"}, Reputation: 0.5,
		RegisteredAt: time.Now(),
	}
	if err := reg.Sign(priv); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := r.Register(reg); err != nil {
		t.Fatalf("Register: %v", err)
	}
	_, observer, _ := ed25519.GenerateKey(rand.Reader)
	if err := r.UpdateReputation(pub, 0.3, observer); err != nil {
		t.Fatalf("UpdateReputation: %v", err)
	}
	if got := r.Reputation(pub); got != 0.8 {
		t.Errorf("updated reputation: got %v, want 0.8", got)
	}
	// Cap at 1.0.
	if err := r.UpdateReputation(pub, 5.0, observer); err != nil {
		t.Fatalf("UpdateReputation: %v", err)
	}
	if got := r.Reputation(pub); got != 1.0 {
		t.Errorf("capped: got %v, want 1.0", got)
	}
	// Floor at 0.
	if err := r.UpdateReputation(pub, -99, observer); err != nil {
		t.Fatalf("UpdateReputation: %v", err)
	}
	if got := r.Reputation(pub); got != 0.0 {
		t.Errorf("floored: got %v, want 0.0", got)
	}
	// The registration stays as its witness signed it.
	if got := r.Get(pub); got.Reputation != 0.5 || got.Verify() != nil {
		t.Errorf("the registration changed: Reputation %v, Verify %v", got.Reputation, got.Verify())
	}
}

func TestWitnessRegistry_Unregister(t *testing.T) {
	t.Parallel()
	engine := swarmtopic.NewLoopback("self")
	r := &WitnessRegistry{node: engine, entries: map[string]*WitnessRegistration{}}

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	reg := WitnessRegistration{PubKey: pub, ChainIDs: []string{"ethereum"}, RegisteredAt: time.Now()}
	if err := reg.Sign(priv); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := r.Register(reg); err != nil {
		t.Fatalf("Register: %v", err)
	}

	if err := r.Unregister(pub); err != nil {
		t.Fatalf("Unregister: %v", err)
	}
	if r.Count() != 0 {
		t.Error("count after unregister must be 0")
	}
	// Unregistering again should error.
	if err := r.Unregister(pub); err == nil {
		t.Error("expected not-found error on double-unregister")
	}
	// Short pubkey.
	if err := r.Unregister([]byte{1, 2}); err == nil {
		t.Error("expected short-key error")
	}
}

func TestWitnessRegistry_OnBroadcast_MergeNewer(t *testing.T) {
	t.Parallel()
	engine := swarmtopic.NewLoopback("self")
	r := &WitnessRegistry{node: engine, entries: map[string]*WitnessRegistration{}}

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	// Register an initial entry with old timestamp.
	old := WitnessRegistration{PubKey: pub, ChainIDs: []string{"ethereum"}, Reputation: 0.1, RegisteredAt: time.Now().Add(-1 * time.Hour)}
	if err := old.Sign(priv); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	_ = r.Register(old)

	// A newer registration the witness signed, with a better reputation.
	signed := WitnessRegistration{PubKey: pub, ChainIDs: []string{"ethereum"}, Reputation: 0.9, RegisteredAt: time.Now()}
	if err := signed.Sign(priv); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	newer := witnessRegistrationWire{
		PubKey:       pub,
		ChainIDs:     signed.ChainIDs,
		Reputation:   signed.Reputation,
		RegisteredAt: signed.RegisteredAt.UnixNano(),
		Signature:    signed.Signature,
	}
	data, _ := json.Marshal(newer)
	r.OnBroadcast(canonical.WitnessTopic(), "peer", data)

	got := r.Get(pub)
	if got == nil || got.Reputation != 0.9 {
		t.Errorf("newer gossip did not merge: got %v", got)
	}
}
