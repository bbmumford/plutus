/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package witness

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/bbmumford/plutus/canonical"
	"github.com/bbmumford/plutus/internal/swarmtopic"
	"github.com/bbmumford/swarm"
)

func signedRegistration(t *testing.T) (WitnessRegistration, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reg := WitnessRegistration{PubKey: pub, ChainIDs: []string{"ethereum"}, Capabilities: []string{"balance"},
		Reputation: 0.5, RegisteredAt: time.Now(), PayoutAddresses: map[string]string{"ethereum": "0xW"}}
	if err := reg.Sign(priv); err != nil {
		t.Fatal(err)
	}
	return reg, priv
}

// A registration is published into its witness key's slot on the witness
// topic, so a peer that subscribes later is replayed it.
func TestRegisterPublishesIntoTheWitnessKeysSlot(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	r := NewWitnessRegistry(n, nil)
	reg, _ := signedRegistration(t)
	if err := r.Register(reg); err != nil {
		t.Fatal(err)
	}
	var keyed []swarmtopic.Sent
	for _, s := range n.Sent() {
		if s.Topic == swarm.Topic(canonical.WitnessTopic()) {
			keyed = append(keyed, s)
		}
	}
	if len(keyed) != 1 || keyed[0].Broadcast || keyed[0].Key != hex.EncodeToString(reg.PubKey) {
		t.Fatalf("sent on the witness topic %+v, want one keyed publish under the witness key", keyed)
	}
	late := NewWitnessRegistry(n, nil)
	if late.Get(reg.PubKey) == nil {
		t.Fatal("a registry subscribing later was not replayed the registration")
	}
}

// A peer's registration arriving on the node reaches the registry.
func TestAPeersRegistrationReachesTheRegistry(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	r := NewWitnessRegistry(n, nil)
	reg, _ := signedRegistration(t)
	data, err := json.Marshal(witnessRegistrationWire{PubKey: []byte(reg.PubKey), ChainIDs: reg.ChainIDs,
		Capabilities: reg.Capabilities, Reputation: reg.Reputation, RegisteredAt: reg.RegisteredAt.UnixNano(),
		PayoutAddresses: reg.PayoutAddresses, Signature: reg.Signature})
	if err != nil {
		t.Fatal(err)
	}
	n.Deliver(swarm.Record{Topic: swarm.Topic(canonical.WitnessTopic()), NodeID: "peer-1",
		Key: hex.EncodeToString(reg.PubKey), Body: data})
	if r.Get(reg.PubKey) == nil {
		t.Fatal("the peer's registration did not reach the registry")
	}
}

// A balance query is broadcast on the request topic, never stored.
func TestQueryBalanceBroadcastsOnTheRequestTopic(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	v := NewBalanceVerifier(n, BalanceVerifierConfig{})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, _ = v.QueryBalance(ctx, BalanceQuery{ChainID: "testchain", Address: "0xA", MaxAgeSeconds: 60})
	for _, s := range n.Sent() {
		if s.Topic == swarm.Topic(canonical.BalanceRequestTopic()) && s.Broadcast {
			return
		}
	}
	t.Fatalf("sent %+v, want a broadcast on %s", n.Sent(), canonical.BalanceRequestTopic())
}
