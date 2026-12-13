/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package witness

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/bbmumford/plutus/canonical"
	"github.com/bbmumford/plutus/internal/swarmtopic"
	"github.com/bbmumford/swarm"
)

// gatedProvider answers a balance query only once release is closed, and
// counts the queries it was asked. With ignoreCtx it waits for release even
// when the query's context ends, as a chain client that ignores it would.
type gatedProvider struct {
	release   chan struct{}
	ignoreCtx bool
	mu        sync.Mutex
	asked     int
}

func (p *gatedProvider) QueryBalance(ctx context.Context, _, _ string) (BalanceSnapshot, error) {
	p.mu.Lock()
	p.asked++
	p.mu.Unlock()
	done := ctx.Done()
	if p.ignoreCtx {
		done = nil
	}
	select {
	case <-p.release:
		return BalanceSnapshot{Balance: big.NewInt(7), Timestamp: time.Now()}, nil
	case <-done:
		return BalanceSnapshot{}, ctx.Err()
	}
}

func (p *gatedProvider) count() int { p.mu.Lock(); defer p.mu.Unlock(); return p.asked }

func balanceRequest(t *testing.T, id string) swarm.Record {
	t.Helper()
	body, err := json.Marshal(balanceRequestEnvelope{RequestID: id, Query: BalanceQuery{ChainID: "testchain", Address: "0xA"}})
	if err != nil {
		t.Fatal(err)
	}
	return swarm.Record{Topic: swarm.Topic(canonical.BalanceRequestTopic()), NodeID: "peer-1", Body: body, Broadcast: true}
}

func witnessVerifier(t *testing.T, n *swarmtopic.Loopback, p ChainBalanceProvider) *BalanceVerifier {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return NewBalanceVerifier(n, BalanceVerifierConfig{WitnessPrivKey: priv,
		Providers: map[string]ChainBalanceProvider{"testchain": p}})
}

// answers returns the balance responses sent so far.
func answers(n *swarmtopic.Loopback) []balanceResponse {
	var out []balanceResponse
	for _, s := range n.Sent() {
		if s.Topic != swarm.Topic(canonical.BalanceResponseTopic()) {
			continue
		}
		var r balanceResponse
		if json.Unmarshal(s.Body, &r) == nil {
			out = append(out, r)
		}
	}
	return out
}

// A balance request's chain query runs off the delivering goroutine: the
// delivery returns while the query is still waiting, and the signed answer is
// broadcast once the query completes.
func TestBalanceRequestIsAnsweredOffTheDeliveryGoroutine(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	p := &gatedProvider{release: make(chan struct{})}
	v := witnessVerifier(t, n, p)
	defer v.Close()
	delivered := make(chan struct{})
	go func() { n.Deliver(balanceRequest(t, "r-1")); close(delivered) }()
	select {
	case <-delivered:
	case <-time.After(time.Second):
		close(p.release)
		t.Fatal("the delivery waited on the chain query")
	}
	if got := answers(n); len(got) != 0 {
		t.Fatalf("answered %+v before the query completed", got)
	}
	close(p.release)
	deadline := time.Now().Add(2 * time.Second)
	for len(answers(n)) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	got := answers(n)
	if len(got) != 1 || got[0].RequestID != "r-1" || got[0].Attestation == nil || !verifyBalanceAttestation(got[0].Attestation) {
		t.Fatalf("answers %+v, want one signed answer to r-1", got)
	}
}

// After Close nothing reaches the verifier and nothing is answered: a query
// still running when Close ran is cancelled and, even when its chain client
// completes it regardless, not answered; a later request is not served.
func TestCloseStopsAnsweringBalanceRequests(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	p := &gatedProvider{release: make(chan struct{}), ignoreCtx: true}
	v := witnessVerifier(t, n, p)
	n.Deliver(balanceRequest(t, "r-running"))
	deadline := time.Now().Add(2 * time.Second)
	for p.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	v.Close()
	v.serveRequest(balanceRequest(t, "r-late").Body)
	n.Deliver(balanceRequest(t, "r-after"))
	close(p.release)
	time.Sleep(300 * time.Millisecond)
	if got := p.count(); got != 1 {
		t.Fatalf("the provider was asked %d times, want only the request running at Close", got)
	}
	if got := answers(n); len(got) != 0 {
		t.Fatalf("answered %+v after Close", got)
	}
	for _, topic := range []string{canonical.BalanceRequestTopic(), canonical.BalanceResponseTopic()} {
		if subs := n.Subscribers(swarm.Topic(topic)); subs != 0 {
			t.Fatalf("%s has %d subscribers after Close, want 0", topic, subs)
		}
	}
}

// At most maxConcurrentBalanceRequests requests are answered at once; one
// beyond them is dropped rather than queued behind the chain.
func TestBalanceRequestsAreBounded(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	p := &gatedProvider{release: make(chan struct{})}
	v := witnessVerifier(t, n, p)
	defer v.Close()
	defer close(p.release)
	for i := 0; i <= maxConcurrentBalanceRequests; i++ {
		n.Deliver(balanceRequest(t, fmt.Sprintf("r-%d", i)))
	}
	deadline := time.Now().Add(2 * time.Second)
	for p.count() < maxConcurrentBalanceRequests && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if got := p.count(); got != maxConcurrentBalanceRequests {
		t.Fatalf("%d chain queries ran at once, want %d", got, maxConcurrentBalanceRequests)
	}
}

// TestAQueryFinishingAfterCloseIsNotAnswered: a request's own context is
// cancelled on another goroutine and can still read live once Close has
// returned; the verifier's closed lifetime alone keeps the answer back.
func TestAQueryFinishingAfterCloseIsNotAnswered(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	p := &gatedProvider{release: make(chan struct{}), ignoreCtx: true}
	close(p.release)
	v := witnessVerifier(t, n, p)
	v.Close()
	v.handleRequest(context.Background(), balanceRequest(t, "r-live-ctx").Body)
	if p.count() != 1 {
		t.Fatalf("the provider was asked %d times, want the one query", p.count())
	}
	if got := answers(n); len(got) != 0 {
		t.Fatalf("answered %+v after Close", got)
	}
}
