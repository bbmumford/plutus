/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package witness

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"
)

func TestFeeDistributorPoolBalanceCap(t *testing.T) {
	reg, keys := newFakeRegistry(t, []string{"ethereum"}, 3)
	records := []EarningRecord{
		{ChainID: "ethereum", Currency: "USDC", WitnessPubKey: keys[0], Amount: big.NewInt(1000)},
		{ChainID: "ethereum", Currency: "USDC", WitnessPubKey: keys[1], Amount: big.NewInt(1000)},
		{ChainID: "ethereum", Currency: "USDC", WitnessPubKey: keys[2], Amount: big.NewInt(1000)},
	}
	// Pool only has 1500 on-chain. Pro-rata cap scales every payout by
	// poolBal/sumRequested = 1500/3000 = 0.5; every witness still gets paid,
	// each receives 500, and the 1500 of unpaid requested amount carries
	// over to the next round's residual so witnesses later-sorted don't
	// starve (which was the old lex-drop failure mode).
	d, _, bcast := newTestDistributor(t, reg, &fakeEarnings{records: records}, func(c *FeeDistributorConfig) {
		c.PoolProvider = &fakePool{bals: map[string]*big.Int{"ethereum:USDC": big.NewInt(1500)}}
		c.UseMulticall3 = true
	})

	result, err := d.Run(context.Background(), time.Now().Add(-time.Hour), time.Now())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	// Default builder produces a Multicall3 batch → exactly 1 broadcast.
	if len(bcast.sentTxs) != 1 {
		t.Fatalf("expected 1 broadcast, got %d", len(bcast.sentTxs))
	}
	receipt := result.Receipts[0]
	if len(receipt.Payouts) != 3 {
		t.Fatalf("pro-rata cap must preserve all 3 payouts, got %d", len(receipt.Payouts))
	}
	// Each payout should be scaled to 500 (1500 pool / 3000 requested × 1000).
	for i, p := range receipt.Payouts {
		if p.Amount.Cmp(big.NewInt(500)) != 0 {
			t.Errorf("payout[%d] Amount=%s, want 500 (pro-rata)", i, p.Amount)
		}
	}
	// Residual must equal the sum of unpaid remainders (3×500 = 1500) so the
	// next round can make them whole.
	key := "ethereum:USDC"
	if residual, ok := result.ResidualByGroup[key]; !ok || residual.Cmp(big.NewInt(1500)) != 0 {
		t.Errorf("expected residual 1500 after pro-rata cap, got %v", residual)
	}
}

func TestFeeDistributorRoundIDDeterministic(t *testing.T) {
	start := time.Unix(1700000000, 0)
	end := start.Add(time.Hour)
	a := roundIDFor(start, end)
	b := roundIDFor(start, end)
	if a != b {
		t.Fatalf("roundIDFor not deterministic: %s vs %s", a, b)
	}
	c := roundIDFor(start, end.Add(time.Second))
	if a == c {
		t.Fatalf("roundIDFor collision across different windows")
	}
}

// TestFeeDistributorIndividualPartialBroadcastFailure simulates an
// EVM-individual batch where the builder emits one tx per payout and the
// broadcaster fails on the middle tx. We must:
//   - record ONE receipt per successfully-broadcast tx (index 0),
//   - attribute each receipt to the SINGLE payout that tx paid (not the full
//     slice, which was the pre-fix over-report),
//   - roll only the failing-and-later payouts into the residual (not already
//     confirmed ones).
func TestFeeDistributorIndividualPartialBroadcastFailure(t *testing.T) {
	reg, keys := newFakeRegistry(t, []string{"ethereum"}, 3)
	// Each witness earned 1000 on ethereum.
	records := []EarningRecord{
		{ChainID: "ethereum", Currency: "USDC", WitnessPubKey: keys[0], Amount: big.NewInt(1000)},
		{ChainID: "ethereum", Currency: "USDC", WitnessPubKey: keys[1], Amount: big.NewInt(1000)},
		{ChainID: "ethereum", Currency: "USDC", WitnessPubKey: keys[2], Amount: big.NewInt(1000)},
	}
	// Builder emits per-item payloads and declares the kind as individual.
	builder := &fakeBuilder{kind: BatchKindEVMIndividual}
	// Broadcaster that fails on tx[1] so tx[0] has already landed.
	broadcaster := &midFailBroadcaster{failAt: 1}

	cfg := FeeDistributorConfig{
		Registry: reg,
		Source:   &fakeEarnings{records: records},
		Adapters: &fakeAdapters{byKey: map[string]PayoutBuilder{
			"ethereum:USDC": builder,
		}},
		Signer:      &fakeSigner{},
		Broadcaster: broadcaster,
		PoolAddresses: map[string]string{
			"ethereum": "0xpool",
		},
		Window:        24 * time.Hour,
		MinPayout:     big.NewInt(0),
		UseMulticall3: false,
	}
	d, err := NewWitnessFeeDistributor(cfg)
	if err != nil {
		t.Fatalf("NewWitnessFeeDistributor: %v", err)
	}

	result, err := d.Run(context.Background(), time.Now().Add(-time.Hour), time.Now())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	// broadcaster.failAt=1 means index 0 succeeds; indices 1 and 2 never get
	// broadcast. We expect exactly 1 receipt (index 0), and the receipt must
	// reference ONLY the one payout it paid.
	if len(result.Receipts) != 1 {
		t.Fatalf("receipts=%d, want 1 (only the pre-failure tx)", len(result.Receipts))
	}
	if len(result.Receipts[0].Payouts) != 1 {
		t.Fatalf("receipt[0].Payouts=%d, want 1 (not the whole batch slice)", len(result.Receipts[0].Payouts))
	}
	// Residual must be exactly the two un-broadcast payouts: 1000 + 1000 = 2000.
	// If we had added index-0's 1000 back in (the pre-fix bug), we'd see 3000.
	key := "ethereum:USDC"
	residual, ok := result.ResidualByGroup[key]
	if !ok {
		t.Fatalf("missing residual for %s", key)
	}
	if residual.Cmp(big.NewInt(2000)) != 0 {
		t.Errorf("residual=%s, want 2000 (only payouts[1..2] failed, payout[0] already landed)", residual)
	}
}

// midFailBroadcaster is a FeeDistributionBroadcaster that succeeds for the
// first `failAt` calls and returns an error on the `failAt`-th call. The
// counter ignores chainID (tests only exercise one chain).
type midFailBroadcaster struct {
	failAt int
	count  int
}

func (b *midFailBroadcaster) BroadcastTx(_ context.Context, _ string, _ []byte) (string, error) {
	idx := b.count
	b.count++
	if idx == b.failAt {
		return "", errors.New("simulated mid-batch broadcast failure")
	}
	return fmt.Sprintf("0xmid-%d", idx), nil
}

// TestFeeDistributorProRataCapPreservesAllWitnesses verifies the
// capPayoutsToBalance fix: when the pool is less than the aggregate, every
// witness still receives a proportional share instead of the old lex-drop
// behaviour where late-sorted witnesses were starved.
func TestFeeDistributorProRataCapPreservesAllWitnesses(t *testing.T) {
	reg, keys := newFakeRegistry(t, []string{"ethereum"}, 4)
	// Aggregate requested = 4 × 500 = 2000. Pool = 1000. Scale = 0.5.
	// Every witness should get 250; residual = 4 × 250 = 1000.
	records := []EarningRecord{
		{ChainID: "ethereum", Currency: "USDC", WitnessPubKey: keys[0], Amount: big.NewInt(500)},
		{ChainID: "ethereum", Currency: "USDC", WitnessPubKey: keys[1], Amount: big.NewInt(500)},
		{ChainID: "ethereum", Currency: "USDC", WitnessPubKey: keys[2], Amount: big.NewInt(500)},
		{ChainID: "ethereum", Currency: "USDC", WitnessPubKey: keys[3], Amount: big.NewInt(500)},
	}
	d, _, _ := newTestDistributor(t, reg, &fakeEarnings{records: records}, func(c *FeeDistributorConfig) {
		c.PoolProvider = &fakePool{bals: map[string]*big.Int{"ethereum:USDC": big.NewInt(1000)}}
		c.UseMulticall3 = true
	})

	result, err := d.Run(context.Background(), time.Now().Add(-time.Hour), time.Now())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(result.Receipts) != 1 {
		t.Fatalf("receipts=%d, want 1 (Multicall3 aggregate)", len(result.Receipts))
	}
	r := result.Receipts[0]
	if len(r.Payouts) != 4 {
		t.Fatalf("payouts=%d, want 4 (pro-rata must preserve every witness)", len(r.Payouts))
	}
	for i, p := range r.Payouts {
		if p.Amount.Cmp(big.NewInt(250)) != 0 {
			t.Errorf("payouts[%d].Amount=%s, want 250", i, p.Amount)
		}
	}
}

// TestFeeDistributorWindowMetadata verifies Run populates deterministic
// windowID + attestationLogRoot and threads them onto the UnsignedBatch the
// signer receives (stamped AFTER BuildBatchPayout, so we capture at the
// signer rather than the builder).
func TestFeeDistributorWindowMetadata(t *testing.T) {
	reg, keys := newFakeRegistry(t, []string{"ethereum"}, 2)
	// Records carry non-empty AttestationIDs so the root is non-zero.
	records := []EarningRecord{
		{ChainID: "ethereum", Currency: "USDC", WitnessPubKey: keys[0], Amount: big.NewInt(100), AttestationID: []byte("att-0")},
		{ChainID: "ethereum", Currency: "USDC", WitnessPubKey: keys[1], Amount: big.NewInt(200), AttestationID: []byte("att-1")},
	}
	// Reuse capturingSigner from finalizing_signer_test.go: it records the
	// batch it received and returns a valid SignedBatch by default.
	capturing := &capturingSigner{}
	cfg := FeeDistributorConfig{
		Registry: reg,
		Source:   &fakeEarnings{records: records},
		Adapters: &fakeAdapters{byKey: map[string]PayoutBuilder{
			"ethereum:USDC": &fakeBuilder{kind: BatchKindEVMMulticall3},
		}},
		Signer:      capturing,
		Broadcaster: &fakeBroadcaster{txHash: "0xtx"},
		PoolAddresses: map[string]string{
			"ethereum": "0xpool",
		},
		Window: 24 * time.Hour,
	}
	d, err := NewWitnessFeeDistributor(cfg)
	if err != nil {
		t.Fatalf("NewWitnessFeeDistributor: %v", err)
	}

	// Pick fixed window bounds so truncateToWindow is deterministic.
	start := time.Unix(1_700_000_000, 0).UTC()
	end := start.Add(24 * time.Hour)
	if _, err := d.Run(context.Background(), start, end); err != nil {
		t.Fatalf("Run: %v", err)
	}

	if capturing.last.WindowID == 0 {
		t.Errorf("WindowID is zero, want truncated start unix")
	}
	var zero [32]byte
	if capturing.last.AttestationLogRoot == zero {
		t.Errorf("AttestationLogRoot is zero, want non-zero Merkle root from populated AttestationIDs")
	}
}

func TestAggregateEarningsDropsInvalid(t *testing.T) {
	records := []EarningRecord{
		{ChainID: "", Currency: "USDC", WitnessPubKey: "abc", Amount: big.NewInt(100)},
		{ChainID: "eth", Currency: "USDC", WitnessPubKey: "", Amount: big.NewInt(100)},
		{ChainID: "eth", Currency: "USDC", WitnessPubKey: "abc", Amount: nil},
		{ChainID: "eth", Currency: "USDC", WitnessPubKey: "abc", Amount: big.NewInt(0)},
		{ChainID: "eth", Currency: "USDC", WitnessPubKey: "abc", Amount: big.NewInt(100)},
	}
	out := aggregateEarnings(records)
	if len(out) != 1 {
		t.Fatalf("expected one group, got %d", len(out))
	}
	gk := groupKey{chainID: "eth", currency: "USDC"}
	if out[gk]["abc"].amount.Cmp(big.NewInt(100)) != 0 {
		t.Fatalf("expected 100, got %s", out[gk]["abc"].amount)
	}
}
