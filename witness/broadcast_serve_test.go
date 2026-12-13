/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package witness

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/bbmumford/plutus/canonical"
	"github.com/bbmumford/plutus/internal/swarmtopic"
	"github.com/bbmumford/swarm"
)

// fakeSubmitter records submissions and answers with hash (or the
// transaction's own EVM hash when hash is empty); block holds each
// submission until its context ends.
type fakeSubmitter struct {
	mu    sync.Mutex
	txs   [][]byte
	hash  string
	err   error
	block bool
}

func (f *fakeSubmitter) SubmitTx(ctx context.Context, chainID string, tx []byte) (string, error) {
	f.mu.Lock()
	f.txs = append(f.txs, append([]byte(nil), tx...))
	f.mu.Unlock()
	if f.block {
		<-ctx.Done()
		return "", ctx.Err()
	}
	if f.err != nil {
		return "", f.err
	}
	if f.hash != "" {
		return f.hash, nil
	}
	h, _ := evmTxHash(chainID, tx)
	return h, nil
}

func (f *fakeSubmitter) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.txs)
}

func registerBroadcastWitness(t *testing.T, reg *WitnessRegistry) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv := observerKey(t)
	w := WitnessRegistration{PubKey: pub, ChainIDs: []string{"ethereum"}, Capabilities: []string{CapabilityBroadcast},
		Reputation: 0.5, RegisteredAt: time.Now()}
	if err := w.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(w); err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func deliverRequest(t *testing.T, n *swarmtopic.Loopback, req broadcastRequest) {
	t.Helper()
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	n.Deliver(swarm.Record{Topic: swarm.Topic(canonical.BroadcastTopic()), NodeID: "peer-1", Body: b, Broadcast: true})
}

// TestAWitnessSubmitsTheRequestNamingItAndAnswersSigned: the request names
// the best-ranked broadcast witness; that witness submits the transaction
// and its signed answer completes BroadcastTx with the hash.
func TestAWitnessSubmitsTheRequestNamingItAndAnswersSigned(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	reg := NewWitnessRegistry(n, nil)
	wPub, wPriv := registerBroadcastWitness(t, reg)
	registerWitness(t, reg, 0.9) // ranked higher, but serves no broadcasts
	svc := NewBroadcastService(n, reg)
	defer svc.Close()
	sub := &fakeSubmitter{}
	if err := svc.ServeBroadcasts(wPriv, map[string]TxSubmitter{"ethereum": sub}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tx := []byte("signed-tx")
	got, err := svc.BroadcastTx(ctx, "ethereum", tx)
	want, _ := evmTxHash("ethereum", tx)
	if err != nil || got != want || sub.count() != 1 {
		t.Fatalf("BroadcastTx = %q, %v; submissions %d", got, err, sub.count())
	}
	for _, s := range n.Sent() {
		if s.Topic == swarm.Topic(canonical.BroadcastTopic()) {
			var req broadcastRequest
			if json.Unmarshal(s.Body, &req) != nil || req.Witness != hex.EncodeToString(wPub) {
				t.Fatalf("the request named %q, want the registered broadcast witness", req.Witness)
			}
		}
	}
}

// TestAWitnessServesOnlyItsOwnChainsAndRequestsOnce: a request naming another
// witness, one for a chain it has no submitter for, and a repeated request
// ID are not submitted again.
func TestAWitnessServesOnlyItsOwnChainsAndRequestsOnce(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	reg := NewWitnessRegistry(n, nil)
	_, wPriv := registerBroadcastWitness(t, reg)
	svc := NewBroadcastService(n, reg)
	defer svc.Close()
	sub := &fakeSubmitter{}
	if err := svc.ServeBroadcasts(wPriv, map[string]TxSubmitter{"ethereum": sub}); err != nil {
		t.Fatal(err)
	}
	if svc.ServeBroadcasts(wPriv, map[string]TxSubmitter{"ethereum": sub}) == nil {
		t.Fatal("served twice")
	}
	deliverRequest(t, n, broadcastRequest{RequestID: "a", ChainID: "ethereum", SignedTx: []byte("x"), Witness: hex.EncodeToString(make([]byte, 32))})
	deliverRequest(t, n, broadcastRequest{RequestID: "b", ChainID: "polygon", SignedTx: []byte("x")})
	deliverRequest(t, n, broadcastRequest{RequestID: "c", ChainID: "ethereum", SignedTx: []byte("x")})
	deliverRequest(t, n, broadcastRequest{RequestID: "c", ChainID: "ethereum", SignedTx: []byte("x")})
	deadline := time.Now().Add(time.Second)
	for sub.count() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if sub.count() != 1 {
		t.Fatalf("submitted %d times, want once (request c)", sub.count())
	}
}

// TestCloseStopsServingAndWaitsForSubmissions: Close cancels a submission in
// flight, returns once it has ended, and no answer is published after it.
func TestCloseStopsServingAndWaitsForSubmissions(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	reg := NewWitnessRegistry(n, nil)
	_, wPriv := registerBroadcastWitness(t, reg)
	svc := NewBroadcastService(n, reg)
	sub := &fakeSubmitter{block: true}
	if err := svc.ServeBroadcasts(wPriv, map[string]TxSubmitter{"ethereum": sub}); err != nil {
		t.Fatal(err)
	}
	deliverRequest(t, n, broadcastRequest{RequestID: "slow", ChainID: "ethereum", SignedTx: []byte("x")})
	for sub.count() < 1 {
		time.Sleep(time.Millisecond)
	}
	done := make(chan struct{})
	go func() { svc.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not return")
	}
	for _, s := range n.Sent() {
		if s.Topic == swarm.Topic(canonical.BroadcastResponseTopic()) {
			t.Fatal("an answer was published after Close")
		}
	}
}

// TestBroadcastOutcomesBecomeObservations: with an observer key set, an answer
// the chain check confirms raises the witness's reputation, the right hash
// alone does not (a witness can compute it without submitting), a false hash
// and an unconfirmed one lower it, and a named witness that never answers is
// lowered on the timeout; with no observer nothing is recorded. The chain
// check runs after BroadcastTx returns, so the reputation is awaited.
func TestBroadcastOutcomesBecomeObservations(t *testing.T) {
	cases := []struct {
		name    string
		hash    string
		confirm ConfirmFunc
		serve   bool
		observe bool
		want    float64
	}{
		// The check is told which witness answered, so it can ask another.
		{"confirmed", "", func(_ context.Context, _, _ string, by ed25519.PublicKey) (bool, error) {
			return len(by) == ed25519.PublicKeySize, nil
		}, true, true, 0.5 + observeConfirmed},
		{"right hash, no chain check", "", nil, true, true, 0.5},
		{"false hash", "0xnot-the-transactions", nil, true, true, 0.5 + observeFalseHash},
		{"unconfirmed", "", func(context.Context, string, string, ed25519.PublicKey) (bool, error) { return false, nil }, true, true, 0.5 + observeUnconfirmed},
		{"chain check failed", "", func(context.Context, string, string, ed25519.PublicKey) (bool, error) {
			return false, errors.New("rpc")
		}, true, true, 0.5},
		{"no answer", "", nil, false, true, 0.5 + observeNoAnswer},
		{"no observer", "0xnot-the-transactions", nil, true, false, 0.5},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n := swarmtopic.NewLoopback("self")
			reg := NewWitnessRegistry(n, nil)
			wPub, wPriv := registerBroadcastWitness(t, reg)
			svc := NewBroadcastService(n, reg)
			defer svc.Close()
			if c.observe {
				_, obs := observerKey(t)
				svc.ObserveWitnesses(obs, c.confirm)
			}
			if c.serve {
				if err := svc.ServeBroadcasts(wPriv, map[string]TxSubmitter{"ethereum": &fakeSubmitter{hash: c.hash}}); err != nil {
					t.Fatal(err)
				}
			}
			timeout := 2 * time.Second
			if !c.serve {
				timeout = 100 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			_, _ = svc.BroadcastTx(ctx, "ethereum", []byte("signed-tx"))
			deadline := time.Now().Add(2 * time.Second)
			got := reg.Reputation(wPub)
			for math.Abs(got-c.want) > 1e-9 && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
				got = reg.Reputation(wPub)
			}
			if math.Abs(got-c.want) > 1e-9 {
				t.Fatalf("reputation %v, want %v", got, c.want)
			}
			// Nothing further lands: an unchanged expectation stays unchanged.
			time.Sleep(50 * time.Millisecond)
			if got := reg.Reputation(wPub); math.Abs(got-c.want) > 1e-9 {
				t.Fatalf("reputation moved to %v after settling at %v", got, c.want)
			}
		})
	}
}
