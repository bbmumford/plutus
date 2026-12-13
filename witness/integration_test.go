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
	"sync"
	"testing"
	"time"

	"github.com/bbmumford/plutus/canonical"
	"github.com/bbmumford/plutus/internal/swarmtopic"
)

// fakeWitness simulates a remote witness that responds to attestation requests.
// It subscribes to the request topic and publishes signed responses according
// to a programmable response function.
type fakeWitness struct {
	engine  *swarmtopic.Loopback
	priv    ed25519.PrivateKey
	pub     ed25519.PublicKey
	respond func(req attestRequest) *ChainWitnessAttestation // nil = no response

	mu           sync.Mutex
	requestsSeen int
}

func newFakeWitness(engine *swarmtopic.Loopback, respond func(req attestRequest) *ChainWitnessAttestation) *fakeWitness {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	w := &fakeWitness{engine: engine, priv: priv, pub: pub, respond: respond}
	_, _ = swarmtopic.Subscribe(engine, canonical.AttestRequestTopic(), w)
	return w
}

func (w *fakeWitness) OnBroadcast(topic string, from string, payload []byte) {
	if topic != canonical.AttestRequestTopic() {
		return
	}
	var req attestRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		return
	}
	w.mu.Lock()
	w.requestsSeen++
	w.mu.Unlock()

	att := w.respond(req)
	if att == nil {
		return
	}
	att.WitnessPubKey = w.pub
	// Sign if not already signed.
	if len(att.Signature) == 0 {
		_ = SignAttestation(att, w.priv)
	}

	resp := attestResponse{RequestID: req.RequestID, Attestation: att}
	data, _ := json.Marshal(resp)
	_ = swarmtopic.Broadcast(w.engine, canonical.AttestResponseTopic(), data)
}

// meshFixture wires a MeshVerifier with N fake witnesses to one engine.
type meshFixture struct {
	engine    *swarmtopic.Loopback
	registry  *WitnessRegistry
	detector  *CollusionDetector
	verifier  *MeshVerifier
	witnesses []*fakeWitness
}

func newMeshFixture(t *testing.T) *meshFixture {
	t.Helper()
	engine := swarmtopic.NewLoopback("self")
	detector := NewCollusionDetector()
	// Skip NewWitnessRegistry which wants a real cache — tests don't need it.
	reg := &WitnessRegistry{node: engine, entries: map[string]*WitnessRegistration{}}
	verifier := NewMeshVerifier(engine, reg, detector)
	return &meshFixture{
		engine:   engine,
		registry: reg,
		detector: detector,
		verifier: verifier,
	}
}

func (f *meshFixture) addWitness(respond func(req attestRequest) *ChainWitnessAttestation) *fakeWitness {
	w := newFakeWitness(f.engine, respond)
	f.witnesses = append(f.witnesses, w)
	return w
}

// --- Tests ---

func TestIsConfirmed_QuorumReached_Quick(t *testing.T) {
	t.Parallel()
	f := newMeshFixture(t)
	// Quick policy wants 1 witness, 1 agree; $5 is Quick.
	f.addWitness(func(req attestRequest) *ChainWitnessAttestation {
		return &ChainWitnessAttestation{
			ChainID:   req.ChainID,
			TxHash:    req.TxHash,
			Confirmed: true,
			Timestamp: time.Now(),
		}
	})

	policy := PolicyForValue(5)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ok, err := f.verifier.IsConfirmed(ctx, "ethereum", "0xabc", policy)
	if err != nil {
		t.Fatalf("IsConfirmed: %v", err)
	}
	if !ok {
		t.Error("expected confirmed with one agreeing witness")
	}
}

func TestIsConfirmed_StandardQuorum_2of3(t *testing.T) {
	t.Parallel()
	f := newMeshFixture(t)
	// Standard policy wants 3 witnesses, 2 agree.
	confirmer := func(confirmed bool) func(attestRequest) *ChainWitnessAttestation {
		return func(req attestRequest) *ChainWitnessAttestation {
			return &ChainWitnessAttestation{
				ChainID:   req.ChainID,
				TxHash:    req.TxHash,
				Confirmed: confirmed,
				Timestamp: time.Now(),
			}
		}
	}
	f.addWitness(confirmer(true))
	f.addWitness(confirmer(true))
	f.addWitness(confirmer(false))

	policy := PolicyForValue(50)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ok, err := f.verifier.IsConfirmed(ctx, "ethereum", "0xabc", policy)
	if err != nil {
		t.Fatalf("IsConfirmed: %v", err)
	}
	if !ok {
		t.Error("expected confirmed with 2-of-3 agreement")
	}
}

func TestIsConfirmed_InsufficientAgreement(t *testing.T) {
	t.Parallel()
	f := newMeshFixture(t)
	// 3 witnesses respond but only 1 confirms.
	f.addWitness(func(req attestRequest) *ChainWitnessAttestation {
		return &ChainWitnessAttestation{ChainID: req.ChainID, TxHash: req.TxHash, Confirmed: true, Timestamp: time.Now()}
	})
	f.addWitness(func(req attestRequest) *ChainWitnessAttestation {
		return &ChainWitnessAttestation{ChainID: req.ChainID, TxHash: req.TxHash, Confirmed: false, Timestamp: time.Now()}
	})
	f.addWitness(func(req attestRequest) *ChainWitnessAttestation {
		return &ChainWitnessAttestation{ChainID: req.ChainID, TxHash: req.TxHash, Confirmed: false, Timestamp: time.Now()}
	})

	policy := PolicyForValue(50)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ok, err := f.verifier.IsConfirmed(ctx, "ethereum", "0xabc", policy)
	if err != nil {
		t.Fatalf("IsConfirmed: %v", err)
	}
	if ok {
		t.Error("expected false with only 1 confirming witness against 2-agree requirement")
	}
}

func TestIsConfirmed_Validation(t *testing.T) {
	t.Parallel()
	f := newMeshFixture(t)
	policy := PolicyForValue(5)
	if _, err := f.verifier.IsConfirmed(context.Background(), "", "0xabc", policy); err == nil {
		t.Error("expected chainID required")
	}
	if _, err := f.verifier.IsConfirmed(context.Background(), "ethereum", "", policy); err == nil {
		t.Error("expected txHash required")
	}
}

func TestAttestBalance_Quorum(t *testing.T) {
	t.Parallel()
	f := newMeshFixture(t)
	agreeBalance := big.NewInt(12345)
	reply := func(req attestRequest) *ChainWitnessAttestation {
		return &ChainWitnessAttestation{
			ChainID:   req.ChainID,
			Balance:   new(big.Int).Set(agreeBalance),
			Timestamp: time.Now(),
		}
	}
	f.addWitness(reply)
	f.addWitness(reply)
	f.addWitness(func(req attestRequest) *ChainWitnessAttestation {
		return &ChainWitnessAttestation{
			ChainID:   req.ChainID,
			Balance:   big.NewInt(99999), // disagrees
			Timestamp: time.Now(),
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	bal, err := f.verifier.AttestBalance(ctx, "ethereum", "0xaddr")
	if err != nil {
		t.Fatalf("AttestBalance: %v", err)
	}
	if bal.Cmp(agreeBalance) != 0 {
		t.Errorf("balance: got %s, want %s", bal, agreeBalance)
	}
}

func TestAttestBalance_NoQuorum(t *testing.T) {
	t.Parallel()
	f := newMeshFixture(t)
	// All three disagree on balance.
	for i := 0; i < 3; i++ {
		i := i
		f.addWitness(func(req attestRequest) *ChainWitnessAttestation {
			return &ChainWitnessAttestation{
				ChainID:   req.ChainID,
				Balance:   big.NewInt(int64(100 + i)),
				Timestamp: time.Now(),
			}
		})
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := f.verifier.AttestBalance(ctx, "ethereum", "0xaddr"); err == nil {
		t.Error("expected no-quorum error")
	}
}

func TestAttestBalance_Validation(t *testing.T) {
	t.Parallel()
	f := newMeshFixture(t)
	if _, err := f.verifier.AttestBalance(context.Background(), "", "0xaddr"); err == nil {
		t.Error("expected chainID required")
	}
	if _, err := f.verifier.AttestBalance(context.Background(), "ethereum", ""); err == nil {
		t.Error("expected address required")
	}
}

func TestAttestPRCState_QuorumAgreement(t *testing.T) {
	t.Parallel()
	f := newMeshFixture(t)
	prcData := big.NewInt(0xDEADBEEF)
	reply := func(req attestRequest) *ChainWitnessAttestation {
		return &ChainWitnessAttestation{
			ChainID:   req.ChainID,
			Balance:   new(big.Int).Set(prcData),
			Timestamp: time.Now(),
		}
	}
	f.addWitness(reply)
	f.addWitness(reply)
	f.addWitness(reply)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	got, err := f.verifier.AttestPRCState(ctx, "ethereum", "0xprc")
	if err != nil {
		t.Fatalf("AttestPRCState: %v", err)
	}
	decoded := new(big.Int).SetBytes(got)
	if decoded.Cmp(prcData) != 0 {
		t.Errorf("prc data: got %s, want %s", decoded, prcData)
	}
}

func TestAttestPRCState_Validation(t *testing.T) {
	t.Parallel()
	f := newMeshFixture(t)
	if _, err := f.verifier.AttestPRCState(context.Background(), "", "0xprc"); err == nil {
		t.Error("expected chainID required")
	}
	if _, err := f.verifier.AttestPRCState(context.Background(), "ethereum", ""); err == nil {
		t.Error("expected PRC address required")
	}
}

func TestAttestEscrowState_HighPolicy_Quorum(t *testing.T) {
	t.Parallel()
	f := newMeshFixture(t)

	// High policy wants 5 witnesses, 4 agree, with Merkle proofs.
	escrow := &EscrowSnapshot{
		Address:   "0xE",
		Buyer:     "0xB",
		Seller:    "0xS",
		Amount:    big.NewInt(500),
		Status:    EscrowSnapshotStatusFunded,
		TimeoutAt: 100,
	}
	replyAgree := func(req attestRequest) *ChainWitnessAttestation {
		es := *escrow
		return &ChainWitnessAttestation{
			ChainID:     req.ChainID,
			EscrowState: &es,
			Timestamp:   time.Now(),
			MerkleRoot:  []byte("merkle-root"),
			MerkleProof: [][]byte{[]byte("proof-node")},
		}
	}
	// 4 agree, 1 disagrees.
	for i := 0; i < 4; i++ {
		f.addWitness(replyAgree)
	}
	f.addWitness(func(req attestRequest) *ChainWitnessAttestation {
		dis := &EscrowSnapshot{Address: "0xOther", Status: EscrowSnapshotStatusPending}
		return &ChainWitnessAttestation{
			ChainID:     req.ChainID,
			EscrowState: dis,
			Timestamp:   time.Now(),
			MerkleRoot:  []byte("merkle-root"),
			MerkleProof: [][]byte{[]byte("p")},
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	snap, err := f.verifier.AttestEscrowState(ctx, "ethereum", "0xE")
	if err != nil {
		t.Fatalf("AttestEscrowState: %v", err)
	}
	if snap.Address != "0xE" {
		t.Errorf("address: got %s, want 0xE", snap.Address)
	}
	if snap.Status != EscrowSnapshotStatusFunded {
		t.Errorf("status: got %d, want %d", snap.Status, EscrowSnapshotStatusFunded)
	}
}

func TestAttestEscrowState_MissingMerkleProofRejected(t *testing.T) {
	t.Parallel()
	f := newMeshFixture(t)
	// All responses lack Merkle proofs at High policy — must fail.
	for i := 0; i < 5; i++ {
		f.addWitness(func(req attestRequest) *ChainWitnessAttestation {
			return &ChainWitnessAttestation{
				ChainID: req.ChainID,
				EscrowState: &EscrowSnapshot{
					Address: "0xE",
					Status:  EscrowSnapshotStatusFunded,
					Amount:  big.NewInt(500),
				},
				Timestamp: time.Now(),
				// no MerkleRoot, no MerkleProof
			}
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if _, err := f.verifier.AttestEscrowState(ctx, "ethereum", "0xE"); err == nil {
		t.Error("expected error: attestations lack Merkle proofs under High policy")
	}
}

func TestAttestEscrowState_Validation(t *testing.T) {
	t.Parallel()
	f := newMeshFixture(t)
	if _, err := f.verifier.AttestEscrowState(context.Background(), "", "0xE"); err == nil {
		t.Error("expected chainID required")
	}
	if _, err := f.verifier.AttestEscrowState(context.Background(), "ethereum", ""); err == nil {
		t.Error("expected escrow address required")
	}
}

func TestMeshVerifier_OnBroadcast_RoutesResponses(t *testing.T) {
	t.Parallel()
	f := newMeshFixture(t)
	// Send a malformed response — it must be silently dropped.
	f.verifier.OnBroadcast(canonical.AttestResponseTopic(), "peer", []byte("not-json"))
	// Send a valid response with no pending request — must not panic.
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	att := &ChainWitnessAttestation{
		ChainID:       "ethereum",
		TxHash:        "0xabc",
		Confirmed:     true,
		WitnessPubKey: pub,
		Timestamp:     time.Now(),
	}
	_ = SignAttestation(att, priv)
	resp := attestResponse{RequestID: "no-such-request", Attestation: att}
	data, _ := json.Marshal(resp)
	f.verifier.OnBroadcast(canonical.AttestResponseTopic(), "peer", data)

	// Send a response with Error set — must drop.
	errResp := attestResponse{RequestID: "x", Error: "bad", Attestation: att}
	data, _ = json.Marshal(errResp)
	f.verifier.OnBroadcast(canonical.AttestResponseTopic(), "peer", data)
}

// --- BroadcastService integration ---

func TestBroadcastService_SuccessfulTx(t *testing.T) {
	t.Parallel()
	engine := swarmtopic.NewLoopback("self")
	reg := NewWitnessRegistry(engine, nil)
	_, key := registerWitness(t, reg, 0.5)
	svc := NewBroadcastService(engine, reg)

	// Set up a fake broadcaster that publishes a success response, signed by
	// a registered witness, for every request on the broadcast topic.
	fakeResp := &fakeBroadcastResponder{svc: svc, key: key, txHash: "0xRESULT"}
	_, _ = swarmtopic.Subscribe(engine, canonical.BroadcastTopic(), fakeResp)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	txHash, err := svc.BroadcastTx(ctx, "ethereum", []byte("signed-tx"))
	if err != nil {
		t.Fatalf("BroadcastTx: %v", err)
	}
	if txHash != "0xRESULT" {
		t.Errorf("txHash: got %q, want 0xRESULT", txHash)
	}
}
