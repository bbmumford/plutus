/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package plutus

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/bbmumford/plutus/arbitrator"
	"github.com/bbmumford/plutus/canonical"
)

// An arbitrator counts as a reputation observer while its profile is
// available; the withdrawal a peer receives (a newer profile with
// Availability false) ends that.
func TestAWithdrawnArbitratorIsNoReputationObserver(t *testing.T) {
	reg := arbitrator.NewArbitratorRegistry(nil, nil)
	s := &PlutusSDK{ArbitratorRegistry: reg}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	deliver := func(p arbitrator.ArbitratorProfile) {
		t.Helper()
		if err := arbitrator.SignProfile(&p, priv); err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		reg.OnBroadcast(canonical.ArbitratorTopic(), "peer-1", b)
	}
	if s.isAvailableArbitrator(pub) {
		t.Fatal("an unknown key counts as an arbitrator")
	}
	registered := time.Now()
	deliver(arbitrator.ArbitratorProfile{PubKey: pub, Availability: true, RegisteredAt: registered})
	if !s.isAvailableArbitrator(pub) {
		t.Fatal("an available arbitrator does not count")
	}
	deliver(arbitrator.ArbitratorProfile{PubKey: pub, Availability: false, RegisteredAt: registered.Add(time.Second)})
	if s.isAvailableArbitrator(pub) {
		t.Fatal("a withdrawn arbitrator still counts")
	}
}
