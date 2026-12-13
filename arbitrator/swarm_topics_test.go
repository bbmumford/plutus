/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package arbitrator

import (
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

// Register and Unregister publish into the arbitrator key's slot on the
// arbitrator topic, so the newest of the two is what a peer converges on, and
// a registry subscribing later is replayed the profile.
func TestRegisterAndUnregisterPublishIntoTheArbitratorKeysSlot(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	r := NewArbitratorRegistry(n, nil)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := ArbitratorProfile{PubKey: pub, ChainAddrs: map[string]string{"ethereum": "0xA"}, Categories: []string{"digital-goods"}, FeeBPS: 100,
		RegisteredAt: time.Now(), Availability: true}
	if err := SignProfile(&p, priv); err != nil {
		t.Fatal(err)
	}
	if err := r.Register(p); err != nil {
		t.Fatal(err)
	}
	late := NewArbitratorRegistry(n, nil)
	if _, ok := late.Get(pub); !ok {
		t.Fatal("a registry subscribing later was not replayed the profile")
	}
	if err := r.Unregister(priv); err != nil {
		t.Fatal(err)
	}
	key := hex.EncodeToString(pub)
	var sent []swarmtopic.Sent
	for _, s := range n.Sent() {
		if s.Topic == swarm.Topic(canonical.ArbitratorTopic()) {
			sent = append(sent, s)
		}
	}
	if len(sent) != 2 || sent[0].Key != key || sent[1].Key != key || sent[0].Broadcast || sent[1].Broadcast {
		t.Fatalf("sent on the arbitrator topic %+v, want two keyed publishes under %s", sent, key)
	}
	var last ArbitratorProfile
	if err := json.Unmarshal(sent[1].Body, &last); err != nil || last.Availability {
		t.Fatalf("Unregister published %s (err %v), want an unavailable profile", sent[1].Body, err)
	}
	if !VerifyProfile(&last) {
		t.Fatal("the withdrawal is not signed by the arbitrator, so every peer refuses it")
	}
	again := NewArbitratorRegistry(n, nil)
	if p, ok := again.Get(pub); !ok || p.Availability {
		t.Fatalf("a registry subscribing after the withdrawal holds %+v (held %v), want the unavailable profile", p, ok)
	}
}
