/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package plutus

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/bbmumford/plutus/internal/swarmtopic"
	"github.com/bbmumford/plutus/witness"
)

// TestTheSDKObservesTheWitnessItsBroadcastNamed: a broadcast the SDK sends
// names the registered broadcast witness, and when that witness never
// answers the SDK records a lower reputation for it under its own identity.
func TestTheSDKObservesTheWitnessItsBroadcastNamed(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	sdk, err := New(Config{Node: n})
	if err != nil {
		t.Fatal(err)
	}
	defer sdk.StopServices()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reg := witness.WitnessRegistration{PubKey: pub, ChainIDs: []string{"ethereum"},
		Capabilities: []string{witness.CapabilityBroadcast}, Reputation: 0.5, RegisteredAt: time.Now()}
	if err := reg.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if err := sdk.WitnessRegistry.Register(reg); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := sdk.BroadcastService.BroadcastTx(ctx, "ethereum", []byte("signed-tx")); err == nil {
		t.Fatal("a broadcast no witness answered succeeded")
	}
	if got := sdk.WitnessRegistry.Reputation(pub); got >= 0.5 {
		t.Fatalf("the unanswering witness's reputation is %v, want below 0.5", got)
	}
}
