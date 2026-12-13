/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package witness

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/bbmumford/plutus/internal/swarmtopic"
	"github.com/bbmumford/swarm"
)

func observerKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// registerWitness registers a fresh witness on reg with the given
// registration reputation and returns its keys.
func registerWitness(t *testing.T, reg *WitnessRegistry, reputation float64) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv := observerKey(t)
	w := WitnessRegistration{PubKey: pub, ChainIDs: []string{"ethereum"}, Reputation: reputation, RegisteredAt: time.Now()}
	if err := w.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(w); err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// observation is observer's signed observation of witness, in its wire form.
func observation(t *testing.T, witness ed25519.PublicKey, observer ed25519.PrivateKey, score float64, at time.Time) []byte {
	t.Helper()
	o := ReputationObservation{Witness: witness, Observer: observer.Public().(ed25519.PublicKey), Score: score, ObservedAt: at}
	o.Signature = ed25519.Sign(observer, observationSigningBytes(&o))
	b, err := json.Marshal(o.wire())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func deliverObservation(n *swarmtopic.Loopback, body []byte) {
	n.Deliver(swarm.Record{Topic: swarm.Topic(topicWitnessReputation), NodeID: "peer-1", Key: "k", Body: body})
}

// newObservingRegistry is a registry on a loopback node, subscribed to the
// observations, with arbitrators the set isArb names.
func newObservingRegistry(isArb map[string]bool) (*WitnessRegistry, *swarmtopic.Loopback) {
	n := swarmtopic.NewLoopback("self")
	reg := NewWitnessRegistry(n, nil)
	reg.StartReputation(func(pub ed25519.PublicKey) bool { return isArb[hex.EncodeToString(pub)] })
	return reg, n
}

// Observe signs the observation with the observer's key and publishes it into
// this node's slot keyed by the witness; this node counts its own once, even
// though its own publish comes back to its subscriber.
func TestObserveSignsAndPublishesIntoTheWitnessSlot(t *testing.T) {
	reg, n := newObservingRegistry(nil)
	w, _ := registerWitness(t, reg, 0.5)
	_, peerPriv := registerWitness(t, reg, 0.5)
	deliverObservation(n, observation(t, w, peerPriv, 0.2, time.Now()))
	ownPub, ownPriv := observerKey(t)
	if err := reg.Observe(w, 0.9, ownPriv); err != nil {
		t.Fatal(err)
	}
	sent := n.Sent()
	last := sent[len(sent)-1]
	if last.Topic != swarm.Topic(topicWitnessReputation) || last.Broadcast || last.Key != hex.EncodeToString(w) {
		t.Fatalf("Observe sent %+v, want a keyed publish into the witness's slot on the reputation topic", last)
	}
	o, err := decodeObservation(last.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(o.Observer, ownPub) || o.verify() != nil || o.Score != 0.9 {
		t.Fatalf("the observation sent is not the observer's signed 0.9: %+v", o)
	}
	if got := reg.Reputation(w); got != 0.55 {
		t.Fatalf("Reputation = %v, want 0.55 (the median of 0.2 and this node's 0.9, its own counted once)", got)
	}
}

// The reputation in use is the median of the observations from registered
// witnesses and arbitrators plus this node's own; an unregistered observer's
// is refused, and an observer that withdraws drops out.
func TestReputationIsTheMedianOfRegisteredObservers(t *testing.T) {
	arbs := map[string]bool{}
	reg, n := newObservingRegistry(arbs)
	w, _ := registerWitness(t, reg, 0.5)
	_, aPriv := registerWitness(t, reg, 0.5)
	bPub, bPriv := registerWitness(t, reg, 0.5)
	cPub, cPriv := observerKey(t)
	arbs[hex.EncodeToString(cPub)] = true
	_, dPriv := observerKey(t)
	now := time.Now()
	deliverObservation(n, observation(t, w, aPriv, 0.2, now))
	deliverObservation(n, observation(t, w, bPriv, 0.4, now))
	deliverObservation(n, observation(t, w, cPriv, 0.9, now))
	deliverObservation(n, observation(t, w, dPriv, 0.0, now))
	if got := reg.Reputation(w); got != 0.4 {
		t.Fatalf("Reputation = %v, want 0.4 (median of 0.2, 0.4, 0.9; the unregistered 0.0 refused)", got)
	}
	_, ownPriv := observerKey(t)
	if err := reg.Observe(w, 0.6, ownPriv); err != nil {
		t.Fatal(err)
	}
	if got := reg.Reputation(w); got != 0.5 {
		t.Fatalf("Reputation = %v, want 0.5 (median of 0.2, 0.4, 0.6, 0.9)", got)
	}
	if err := reg.Unregister(bPub); err != nil {
		t.Fatal(err)
	}
	if got := reg.Reputation(w); got != 0.6 {
		t.Fatalf("Reputation = %v, want 0.6 once the observer of 0.4 withdrew", got)
	}
}

// An observation that does not qualify is refused: unsigned, changed after
// signing, a score outside [0, 1], stamped far ahead, a witness's view of
// itself, or older than the one held from its observer.
func TestAnObservationThatDoesNotQualifyIsRefused(t *testing.T) {
	reg, n := newObservingRegistry(nil)
	w, wPriv := registerWitness(t, reg, 0.5)
	_, aPriv := registerWitness(t, reg, 0.5)
	now := time.Now()
	deliverObservation(n, observation(t, w, aPriv, 0.3, now))
	if got := reg.Reputation(w); got != 0.3 {
		t.Fatalf("Reputation = %v, want the registered observer's 0.3", got)
	}
	var unsigned reputationObservationWire
	if err := json.Unmarshal(observation(t, w, aPriv, 0.9, now.Add(time.Second)), &unsigned); err != nil {
		t.Fatal(err)
	}
	unsigned.Signature = nil
	var changed reputationObservationWire
	if err := json.Unmarshal(observation(t, w, aPriv, 0.1, now.Add(time.Second)), &changed); err != nil {
		t.Fatal(err)
	}
	changed.Score = 0.9
	wireOf := func(v reputationObservationWire) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for name, body := range map[string][]byte{
		"unsigned":              wireOf(unsigned),
		"changed after signing": wireOf(changed),
		"score above 1":         observation(t, w, aPriv, 1.5, now.Add(time.Second)),
		"score below 0":         observation(t, w, aPriv, -0.1, now.Add(time.Second)),
		"stamped an hour ahead": observation(t, w, aPriv, 0.9, now.Add(time.Hour)),
		"the witness of itself": observation(t, w, wPriv, 0.9, now.Add(time.Second)),
		"older than the held":   observation(t, w, aPriv, 0.9, now.Add(-time.Second)),
	} {
		deliverObservation(n, body)
		if got := reg.Reputation(w); got != 0.3 {
			t.Fatalf("%s: Reputation = %v, want 0.3 (refused)", name, got)
		}
	}
	deliverObservation(n, observation(t, w, aPriv, 0.7, now.Add(time.Second)))
	if got := reg.Reputation(w); got != 0.7 {
		t.Fatalf("Reputation = %v, want the observer's newer 0.7", got)
	}
}

// UpdateReputation publishes this node's signed observation, moved by delta
// from the reputation in use; the witness's registration stays as signed.
func TestUpdateReputationPublishesASignedObservation(t *testing.T) {
	reg, n := newObservingRegistry(nil)
	w, _ := registerWitness(t, reg, 0.5)
	_, observer := observerKey(t)
	before := len(n.Sent())
	if err := reg.UpdateReputation(w, 0.25, observer); err != nil {
		t.Fatal(err)
	}
	if got := reg.Reputation(w); got != 0.75 {
		t.Fatalf("Reputation = %v, want 0.75", got)
	}
	sent := n.Sent()[before:]
	if len(sent) != 1 || sent[0].Topic != swarm.Topic(topicWitnessReputation) || sent[0].Key != hex.EncodeToString(w) {
		t.Fatalf("UpdateReputation sent %+v, want one observation in the witness's slot", sent)
	}
	if o, err := decodeObservation(sent[0].Body); err != nil || o.verify() != nil {
		t.Fatalf("the observation sent does not verify: %v", err)
	}
	if got := reg.Get(w); got.Reputation != 0.5 || got.Verify() != nil {
		t.Fatalf("the registration changed: Reputation %v, Verify %v", got.Reputation, got.Verify())
	}
	unknown, _ := observerKey(t)
	if err := reg.UpdateReputation(unknown, 0.1, observer); err == nil {
		t.Fatal("UpdateReputation observed a witness with no registration")
	}
}

// FindForChain ranks by the reputation in use, not by the value a witness
// registered for itself.
func TestFindForChainRanksByTheReputationInUse(t *testing.T) {
	reg, n := newObservingRegistry(nil)
	claimsHigh, _ := registerWitness(t, reg, 0.9)
	unobserved, _ := registerWitness(t, reg, 0.5)
	_, aPriv := registerWitness(t, reg, 0.0)
	deliverObservation(n, observation(t, claimsHigh, aPriv, 0.1, time.Now()))
	var order []string
	for _, w := range reg.FindForChain("ethereum") {
		switch {
		case bytes.Equal(w.PubKey, claimsHigh):
			order = append(order, "claimsHigh")
		case bytes.Equal(w.PubKey, unobserved):
			order = append(order, "unobserved")
		}
	}
	if len(order) != 2 || order[0] != "unobserved" || order[1] != "claimsHigh" {
		t.Fatalf("FindForChain order = %v, want unobserved (0.5) before claimsHigh (observed 0.1)", order)
	}
}

// The observations held are bounded by witness key.
func TestTheObservationsHeldAreBounded(t *testing.T) {
	reg := NewWitnessRegistry(nil, nil)
	o := ReputationObservation{ObservedAt: time.Now()}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	for i := 0; i < maxObservedWitnesses; i++ {
		if err := reg.holdLocked(hex.EncodeToString([]byte{byte(i >> 16), byte(i >> 8), byte(i)}), "o", o); err != nil {
			t.Fatalf("witness %d within the bound refused: %v", i, err)
		}
	}
	if err := reg.holdLocked("one-more", "o", o); err != errObservationFull {
		t.Fatalf("a witness past the bound = %v, want errObservationFull", err)
	}
}

// StartReputation subscribes once, and Close releases the subscription.
func TestStartReputationSubscribesOnceAndCloseReleasesIt(t *testing.T) {
	reg, n := newObservingRegistry(nil)
	reg.StartReputation(nil)
	if got := n.Subscribers(swarm.Topic(topicWitnessReputation)); got != 1 {
		t.Fatalf("the reputation topic has %d subscribers, want 1", got)
	}
	reg.Close()
	if got := n.Subscribers(swarm.Topic(topicWitnessReputation)); got != 0 {
		t.Fatalf("the reputation topic has %d subscribers after Close, want 0", got)
	}
}
