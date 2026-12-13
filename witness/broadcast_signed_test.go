/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package witness

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	"github.com/bbmumford/plutus/canonical"
	"github.com/bbmumford/plutus/internal/swarmtopic"
	"github.com/bbmumford/swarm"
)

// signedResponse is key's signed answer txHash to requestID, in wire form.
func signedResponse(t *testing.T, requestID, txHash string, key ed25519.PrivateKey) broadcastResponse {
	t.Helper()
	r := broadcastResponse{RequestID: requestID, TxHash: txHash, WitnessPubKey: append([]byte(nil), key.Public().(ed25519.PublicKey)...)}
	r.Signature = ed25519.Sign(key, responseSigningBytes(&r))
	return r
}

func deliverResponse(t *testing.T, n *swarmtopic.Loopback, r broadcastResponse) {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	n.Deliver(swarm.Record{Topic: swarm.Topic(canonical.BroadcastResponseTopic()), NodeID: "peer-1", Body: b, Broadcast: true})
}

// awaitBroadcastRequest starts BroadcastTx and returns the request ID it published
// and the channel its result arrives on.
func awaitBroadcastRequest(t *testing.T, n *swarmtopic.Loopback, svc *BroadcastService, ctx context.Context) (string, chan string) {
	t.Helper()
	got := make(chan string, 1)
	go func() {
		h, err := svc.BroadcastTx(ctx, "ethereum", []byte("signed-tx"))
		if err != nil {
			h = "error: " + err.Error()
		}
		got <- h
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, s := range n.Sent() {
			if s.Topic == swarm.Topic(canonical.BroadcastTopic()) {
				var req broadcastRequest
				if err := json.Unmarshal(s.Body, &req); err != nil {
					t.Fatal(err)
				}
				return req.RequestID, got
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("BroadcastTx published no request")
	return "", nil
}

// A response reaches the request only when a registered witness signed it
// for that request: unsigned, from an unregistered key, changed after
// signing, signed for another request, or naming a witness's key it was not
// signed by, it is dropped and the request still waits for its answer.
func TestABroadcastResponseNeedsARegisteredWitnessesSignature(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	reg := NewWitnessRegistry(n, nil)
	wPub, wPriv := registerWitness(t, reg, 0.5)
	_, stranger := observerKey(t)
	svc := NewBroadcastService(n, reg)
	defer svc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	id, got := awaitBroadcastRequest(t, n, svc, ctx)

	changed := signedResponse(t, id, "0xsigned", wPriv)
	changed.TxHash = "0xchanged"
	replayed := signedResponse(t, "bc-other", "0xreplayed", wPriv)
	replayed.RequestID = id
	claimed := signedResponse(t, id, "0xclaimed", stranger)
	claimed.WitnessPubKey = append([]byte(nil), wPub...)
	for _, r := range []broadcastResponse{
		{RequestID: id, TxHash: "0xunsigned"},
		signedResponse(t, id, "0xstranger", stranger),
		changed,
		replayed,
		claimed,
	} {
		deliverResponse(t, n, r)
	}
	deliverResponse(t, n, signedResponse(t, id, "0xgood", wPriv))
	select {
	case h := <-got:
		if h != "0xgood" {
			t.Fatalf("BroadcastTx = %q, want the registered witness's 0xgood", h)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("BroadcastTx did not return")
	}
}

// Answer publishes the witness's signed response on the response topic.
func TestAnswerPublishesASignedResponse(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	reg := NewWitnessRegistry(n, nil)
	wPub, wPriv := registerWitness(t, reg, 0.5)
	svc := NewBroadcastService(n, reg)
	defer svc.Close()
	if err := svc.Answer("bc-1", "0xabc", "", wPriv); err != nil {
		t.Fatal(err)
	}
	sent := n.Sent()
	last := sent[len(sent)-1]
	if last.Topic != swarm.Topic(canonical.BroadcastResponseTopic()) || !last.Broadcast {
		t.Fatalf("Answer sent %+v, want a broadcast on the response topic", last)
	}
	var r broadcastResponse
	if err := json.Unmarshal(last.Body, &r); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(r.WitnessPubKey, wPub) || svc.admitResponse(&r) != nil {
		t.Fatalf("the response sent is not the witness's signed answer: %+v", r)
	}
}

// With no witness registry, no response is admitted.
func TestABroadcastServiceWithNoRegistryAdmitsNoResponse(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	_, key := observerKey(t)
	svc := NewBroadcastService(n, nil)
	defer svc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	id, got := awaitBroadcastRequest(t, n, svc, ctx)
	deliverResponse(t, n, signedResponse(t, id, "0xsigned", key))
	if h := <-got; h == "0xsigned" {
		t.Fatal("a response was admitted with no witness registry")
	}
}
