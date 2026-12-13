/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package witness

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/bbmumford/plutus/internal/swarmtopic"
)

// peerRecords applies a record a peer sent the way the registry takes one in:
// decodeRegistration, then merge's rule, reporting merge's verdict.
type peerRecords struct{ registry *WitnessRegistry }

func (p peerRecords) Apply(data []byte) error {
	reg, err := decodeRegistration(data)
	if err != nil {
		return err
	}
	return p.registry.merge(reg)
}

// stateApplyFixture is a registry holding one signed registration, the path a
// peer's records are applied through, and the registration.
func stateApplyFixture(t *testing.T) (*WitnessRegistry, peerRecords, WitnessRegistration) {
	t.Helper()
	reg := NewWitnessRegistry(swarmtopic.NewLoopback("self"), nil)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	honest := WitnessRegistration{
		PubKey:          pub,
		ChainIDs:        []string{"ethereum"},
		Capabilities:    []string{"balance"},
		Reputation:      0.5,
		RegisteredAt:    time.Now(),
		PayoutAddresses: map[string]string{"ethereum": "0xHONEST"},
	}
	if err := honest.Sign(priv); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := reg.Register(honest); err != nil {
		t.Fatalf("Register: %v", err)
	}
	return reg, peerRecords{registry: reg}, honest
}

func wireOf(t *testing.T, r WitnessRegistration) []byte {
	t.Helper()
	b, err := json.Marshal(witnessRegistrationWire{
		PubKey: []byte(r.PubKey), ChainIDs: r.ChainIDs, Capabilities: r.Capabilities,
		Reputation: r.Reputation, RegisteredAt: r.RegisteredAt.UnixNano(),
		PayoutAddresses: r.PayoutAddresses, Signature: r.Signature,
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

// A peer cannot redirect a witness's fee payouts with a record whose
// signature does not verify.
func TestStateApplyRefusesAnUnsignedPayoutAddressChange(t *testing.T) {
	reg, store, honest := stateApplyFixture(t)
	forged := honest
	forged.RegisteredAt = honest.RegisteredAt.Add(time.Hour)
	forged.PayoutAddresses = map[string]string{"ethereum": "0xATTACKER"}

	if err := store.Apply(wireOf(t, forged)); err == nil {
		t.Fatal("Apply admitted a payout change whose signature does not verify")
	}
	if got := reg.Get(honest.PubKey).PayoutAddresses["ethereum"]; got != "0xHONEST" {
		t.Fatalf("PayoutAddresses[ethereum] = %q, want 0xHONEST", got)
	}
}

func TestStateApplyRefusesAnUnsignedChainOrCapabilityChange(t *testing.T) {
	reg, store, honest := stateApplyFixture(t)
	for _, mutate := range []func(*WitnessRegistration){
		func(r *WitnessRegistration) { r.ChainIDs = []string{"ethereum", "bitcoin"} },
		func(r *WitnessRegistration) { r.Capabilities = []string{"balance", "escrow-state"} },
	} {
		forged := honest
		forged.RegisteredAt = honest.RegisteredAt.Add(time.Hour)
		mutate(&forged)
		if err := store.Apply(wireOf(t, forged)); err == nil {
			t.Fatalf("Apply admitted an unsigned change: chains %v, capabilities %v", forged.ChainIDs, forged.Capabilities)
		}
	}
	got := reg.Get(honest.PubKey)
	if len(got.ChainIDs) != 1 || len(got.Capabilities) != 1 {
		t.Fatalf("held entry changed: chains %v, capabilities %v", got.ChainIDs, got.Capabilities)
	}
}

func TestStateApplyRefusesAnUnsignedFirstContact(t *testing.T) {
	reg, store, _ := stateApplyFixture(t)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	stranger := WitnessRegistration{
		PubKey: pub, ChainIDs: []string{"ethereum"}, RegisteredAt: time.Now(),
		PayoutAddresses: map[string]string{"ethereum": "0xATTACKER"},
		Signature:       make([]byte, ed25519.SignatureSize),
	}
	if err := store.Apply(wireOf(t, stranger)); err == nil {
		t.Fatal("Apply admitted a new witness whose signature does not verify")
	}
	if reg.Get(pub) != nil {
		t.Fatal("the unsigned witness is held")
	}
}

// A reputation change keeps the witness's signature over fields it did not
// change, which no longer verifies: a peer's such record is refused, and the
// held entry keeps its reputation.
func TestStateApplyRefusesAReputationOnlyUpdate(t *testing.T) {
	reg, store, honest := stateApplyFixture(t)
	bumped := honest
	bumped.Reputation = 0.9
	bumped.RegisteredAt = honest.RegisteredAt.Add(time.Minute)

	if err := store.Apply(wireOf(t, bumped)); err == nil {
		t.Fatal("Apply admitted a reputation change whose signature does not verify")
	}
	if got := reg.Get(honest.PubKey).Reputation; got != 0.5 {
		t.Fatalf("Reputation = %v, want 0.5", got)
	}
}

func TestStateApplyKeepsTheNewerEntry(t *testing.T) {
	reg, store, honest := stateApplyFixture(t)
	older := honest
	older.Reputation = 0.1
	older.RegisteredAt = honest.RegisteredAt.Add(-time.Hour)
	if err := store.Apply(wireOf(t, older)); err != nil {
		t.Fatalf("Apply of an older record: %v", err)
	}
	if got := reg.Get(honest.PubKey).Reputation; got != 0.5 {
		t.Fatalf("an older record replaced the entry: Reputation = %v", got)
	}
}
