/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package witness

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/bbmumford/plutus/internal/swarmtopic"
)

// --- fakes -----------------------------------------------------------------

type fakeEarnings struct {
	records []EarningRecord
	err     error
}

func (f *fakeEarnings) CollectEarnings(_ context.Context, _, _ time.Time) ([]EarningRecord, error) {
	return f.records, f.err
}

type fakePool struct {
	bals map[string]*big.Int // key: chainID + ":" + currency
	err  error
}

func (f *fakePool) PoolBalance(_ context.Context, chainID, currency string) (*big.Int, error) {
	if f.err != nil {
		return nil, f.err
	}
	if v, ok := f.bals[chainID+":"+currency]; ok {
		return new(big.Int).Set(v), nil
	}
	return nil, nil
}

type fakeAdapters struct {
	byKey map[string]PayoutBuilder
	err   error
}

func (f *fakeAdapters) ResolvePayoutBuilder(chainID, currency string) (PayoutBuilder, error) {
	if f.err != nil {
		return nil, f.err
	}
	if b, ok := f.byKey[chainID+":"+currency]; ok {
		return b, nil
	}
	return nil, fmt.Errorf("no builder for %s/%s", chainID, currency)
}

type fakeBuilder struct {
	calls int
	last  []Payout
	kind  BatchKind
}

func (b *fakeBuilder) BuildBatchPayout(from string, payouts []Payout, useMulticall3 bool) (UnsignedBatch, error) {
	b.calls++
	cp := append([]Payout(nil), payouts...)
	b.last = cp
	kind := b.kind
	if kind == BatchKindUnspecified {
		if useMulticall3 {
			kind = BatchKindEVMMulticall3
		} else {
			kind = BatchKindEVMIndividual
		}
	}
	out := UnsignedBatch{
		ChainID:  payouts[0].ChainID,
		Currency: payouts[0].Currency,
		Kind:     kind,
		Payload:  []byte(fmt.Sprintf("batch-%s-%d", from, len(payouts))),
	}
	if kind == BatchKindEVMIndividual {
		for _, p := range payouts {
			out.Items = append(out.Items, UnsignedBatchItem{
				To:     p.WitnessAddr,
				Amount: new(big.Int).Set(p.Amount),
			})
		}
	}
	return out, nil
}

type fakeSigner struct {
	err error
}

func (s *fakeSigner) SignBatchPayout(_ context.Context, batch UnsignedBatch) (SignedBatch, error) {
	if s.err != nil {
		return SignedBatch{}, s.err
	}
	if batch.Kind == BatchKindEVMIndividual {
		txs := make([][]byte, 0, len(batch.Items))
		for _, it := range batch.Items {
			txs = append(txs, []byte(fmt.Sprintf("signed-%s-%s", it.To, it.Amount.String())))
		}
		return SignedBatch{ChainID: batch.ChainID, Txs: txs}, nil
	}
	return SignedBatch{ChainID: batch.ChainID, Txs: [][]byte{append([]byte("signed:"), batch.Payload...)}}, nil
}

type fakeBroadcaster struct {
	mu      sync.Mutex
	sentTxs [][]byte
	txHash  string
	err     error
	counter int
}

func (b *fakeBroadcaster) BroadcastTx(_ context.Context, chainID string, signedTx []byte) (string, error) {
	if b.err != nil {
		return "", b.err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sentTxs = append(b.sentTxs, append([]byte(nil), signedTx...))
	b.counter++
	if b.txHash != "" {
		return fmt.Sprintf("%s-%d", b.txHash, b.counter), nil
	}
	return fmt.Sprintf("0xhash%d", b.counter), nil
}

// newFakeRegistry spins up a WitnessRegistry backed by a loopback node
// and seeds it with n witnesses on the given chain. Returns the hex-encoded
// pubkeys so tests can refer to them.
//
// Each witness is registered with a real Ed25519 signature (so Register's
// Verify() gate is satisfied) and with a synthetic per-chain payout address
// of the form "0xPAYOUT-<witIdx>-<chainID>" for every chain in chainIDs, so
// fee_distributor code paths that call resolvePayoutAddress succeed.
func newFakeRegistry(t *testing.T, chainIDs []string, n int) (*WitnessRegistry, []string) {
	t.Helper()
	engine := swarmtopic.NewLoopback("self")
	reg := NewWitnessRegistry(engine, nil)
	keys := make([]string, 0, n)
	for i := 0; i < n; i++ {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		payouts := make(map[string]string, len(chainIDs))
		for _, cid := range chainIDs {
			payouts[cid] = fmt.Sprintf("0xPAYOUT-%d-%s", i, cid)
		}
		wr := WitnessRegistration{
			PubKey:          pub,
			ChainIDs:        chainIDs,
			Capabilities:    []string{"balance"},
			Reputation:      0.5,
			RegisteredAt:    time.Now(),
			PayoutAddresses: payouts,
		}
		if err := wr.Sign(priv); err != nil {
			t.Fatalf("sign witness: %v", err)
		}
		if err := reg.Register(wr); err != nil {
			t.Fatalf("register witness: %v", err)
		}
		keys = append(keys, hex.EncodeToString(pub))
	}
	return reg, keys
}

func newTestDistributor(t *testing.T, reg *WitnessRegistry, src *fakeEarnings, cfgTweaks func(*FeeDistributorConfig)) (*WitnessFeeDistributor, *fakeBuilder, *fakeBroadcaster) {
	t.Helper()
	builder := &fakeBuilder{}
	bcast := &fakeBroadcaster{txHash: "0xtx"}
	cfg := FeeDistributorConfig{
		Registry: reg,
		Source:   src,
		Adapters: &fakeAdapters{byKey: map[string]PayoutBuilder{
			"ethereum:USDC": builder,
			"polygon:USDC":  builder,
			"bitcoin:BTC":   builder,
		}},
		Signer:      &fakeSigner{},
		Broadcaster: bcast,
		PoolAddresses: map[string]string{
			"ethereum": "0xpool",
			"polygon":  "0xpool",
			"bitcoin":  "bc1qpool",
		},
		Window:    24 * time.Hour,
		MinPayout: big.NewInt(0),
	}
	if cfgTweaks != nil {
		cfgTweaks(&cfg)
	}
	d, err := NewWitnessFeeDistributor(cfg)
	if err != nil {
		t.Fatalf("new distributor: %v", err)
	}
	return d, builder, bcast
}

// --- tests -----------------------------------------------------------------

func TestFeeDistributorHappyPath(t *testing.T) {
	reg, keys := newFakeRegistry(t, []string{"ethereum"}, 3)
	// Three orders; each order pays each of the three witnesses 100.
	var records []EarningRecord
	for order := 0; order < 3; order++ {
		for _, k := range keys {
			records = append(records, EarningRecord{
				OrderID:       fmt.Sprintf("order-%d", order),
				ChainID:       "ethereum",
				Currency:      "USDC",
				WitnessPubKey: k,
				Amount:        big.NewInt(100),
				AttestationID: []byte(fmt.Sprintf("att-%d-%s", order, k[:8])),
				SettledAt:     time.Now(),
			})
		}
	}
	d, builder, bcast := newTestDistributor(t, reg, &fakeEarnings{records: records}, func(c *FeeDistributorConfig) {
		c.UseMulticall3 = true
	})

	end := time.Now()
	start := end.Add(-time.Hour)
	result, err := d.Run(context.Background(), start, end)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if builder.calls != 1 {
		t.Fatalf("expected 1 builder call, got %d", builder.calls)
	}
	if len(bcast.sentTxs) != 1 {
		t.Fatalf("expected 1 broadcast (Multicall3), got %d", len(bcast.sentTxs))
	}
	if len(result.Receipts) != 1 {
		t.Fatalf("expected 1 receipt, got %d", len(result.Receipts))
	}
	receipt := result.Receipts[0]
	if len(receipt.Payouts) != 3 {
		t.Fatalf("expected 3 payouts, got %d", len(receipt.Payouts))
	}
	for _, p := range receipt.Payouts {
		if p.Amount.Cmp(big.NewInt(300)) != 0 {
			t.Errorf("expected each witness to receive 300, got %s for %s", p.Amount, hex.EncodeToString(p.WitnessPubKey)[:16])
		}
	}
	if len(result.Skipped) != 0 {
		t.Errorf("expected no skipped payouts, got %d", len(result.Skipped))
	}
}

func TestFeeDistributorDustThreshold(t *testing.T) {
	reg, keys := newFakeRegistry(t, []string{"ethereum"}, 2)
	records := []EarningRecord{
		{OrderID: "o1", ChainID: "ethereum", Currency: "USDC", WitnessPubKey: keys[0], Amount: big.NewInt(5)},
		{OrderID: "o1", ChainID: "ethereum", Currency: "USDC", WitnessPubKey: keys[1], Amount: big.NewInt(5000)},
	}
	d, _, bcast := newTestDistributor(t, reg, &fakeEarnings{records: records}, func(c *FeeDistributorConfig) {
		c.MinPayout = big.NewInt(1000)
	})

	result, err := d.Run(context.Background(), time.Now().Add(-time.Hour), time.Now())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(result.Skipped) != 1 {
		t.Fatalf("expected 1 skipped payout (dust), got %d", len(result.Skipped))
	}
	if result.Skipped[0].Reason != "below min payout" {
		t.Errorf("unexpected skip reason: %s", result.Skipped[0].Reason)
	}
	if len(bcast.sentTxs) != 1 {
		t.Fatalf("expected 1 broadcast for the non-dust witness, got %d", len(bcast.sentTxs))
	}
	// Residual should track the dust amount so the next round can see it.
	key := "ethereum:USDC"
	if residual, ok := result.ResidualByGroup[key]; !ok || residual.Cmp(big.NewInt(5)) != 0 {
		t.Errorf("expected residual 5 for %s, got %v", key, residual)
	}
}

func TestFeeDistributorMultipleChains(t *testing.T) {
	reg, keys := newFakeRegistry(t, []string{"ethereum", "polygon", "bitcoin"}, 2)
	records := []EarningRecord{
		{ChainID: "ethereum", Currency: "USDC", WitnessPubKey: keys[0], Amount: big.NewInt(1000)},
		{ChainID: "polygon", Currency: "USDC", WitnessPubKey: keys[0], Amount: big.NewInt(1000)},
		{ChainID: "bitcoin", Currency: "BTC", WitnessPubKey: keys[1], Amount: big.NewInt(10000)},
	}
	d, builder, bcast := newTestDistributor(t, reg, &fakeEarnings{records: records}, nil)

	result, err := d.Run(context.Background(), time.Now().Add(-time.Hour), time.Now())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if builder.calls != 3 {
		t.Fatalf("expected 3 builder calls (one per group), got %d", builder.calls)
	}
	if len(bcast.sentTxs) != 3 {
		t.Fatalf("expected 3 broadcasts, got %d", len(bcast.sentTxs))
	}
	if len(result.Receipts) != 3 {
		t.Fatalf("expected 3 receipts, got %d", len(result.Receipts))
	}
	// Check receipts cover the expected chains.
	seen := map[string]bool{}
	for _, r := range result.Receipts {
		seen[r.ChainID+":"+r.Currency] = true
	}
	for _, want := range []string{"ethereum:USDC", "polygon:USDC", "bitcoin:BTC"} {
		if !seen[want] {
			t.Errorf("missing receipt for %s", want)
		}
	}
}

func TestFeeDistributorMissingPayoutAddress(t *testing.T) {
	reg, keys := newFakeRegistry(t, []string{"ethereum"}, 1)
	// An EarningRecord for an unknown witness pubkey (hex of random bytes).
	unknownPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	unknownHex := hex.EncodeToString(unknownPub)
	records := []EarningRecord{
		{ChainID: "ethereum", Currency: "USDC", WitnessPubKey: keys[0], Amount: big.NewInt(500)},
		{ChainID: "ethereum", Currency: "USDC", WitnessPubKey: unknownHex, Amount: big.NewInt(250)},
	}
	d, _, bcast := newTestDistributor(t, reg, &fakeEarnings{records: records}, nil)

	result, err := d.Run(context.Background(), time.Now().Add(-time.Hour), time.Now())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(result.Skipped) != 1 {
		t.Fatalf("expected 1 skipped payout (missing address), got %d", len(result.Skipped))
	}
	if result.Skipped[0].WitnessPubKey != unknownHex {
		t.Errorf("unexpected skipped witness: %s", result.Skipped[0].WitnessPubKey)
	}
	// The unknown witness's 250 must stay in the residual; it must NOT be
	// silently absorbed by another witness.
	key := "ethereum:USDC"
	if residual, ok := result.ResidualByGroup[key]; !ok || residual.Cmp(big.NewInt(250)) != 0 {
		t.Errorf("expected residual 250, got %v", residual)
	}
	// One payout for the registered witness still went out.
	if len(bcast.sentTxs) != 1 {
		t.Fatalf("expected 1 broadcast, got %d", len(bcast.sentTxs))
	}
}

func TestFeeDistributorIdempotency(t *testing.T) {
	reg, keys := newFakeRegistry(t, []string{"ethereum"}, 1)
	records := []EarningRecord{
		{ChainID: "ethereum", Currency: "USDC", WitnessPubKey: keys[0], Amount: big.NewInt(1000)},
	}
	d, _, bcast := newTestDistributor(t, reg, &fakeEarnings{records: records}, nil)

	start := time.Unix(1_700_000_000, 0)
	end := start.Add(time.Hour)

	first, err := d.Run(context.Background(), start, end)
	if err != nil {
		t.Fatalf("first Run: %v", err)
	}
	if len(first.Receipts) != 1 {
		t.Fatalf("first run: expected 1 receipt, got %d", len(first.Receipts))
	}
	// Second call with the same window must not double-pay.
	second, err := d.Run(context.Background(), start, end)
	if !errors.Is(err, ErrRoundAlreadyProcessed) {
		t.Fatalf("expected ErrRoundAlreadyProcessed, got %v", err)
	}
	if second == nil || second.RoundID != first.RoundID {
		t.Fatalf("idempotent call must return the original round result, got %+v", second)
	}
	if len(bcast.sentTxs) != 1 {
		t.Fatalf("expected exactly 1 broadcast after idempotent retry, got %d", len(bcast.sentTxs))
	}
}

func TestFeeDistributorEmptyWindow(t *testing.T) {
	reg, _ := newFakeRegistry(t, []string{"ethereum"}, 1)
	d, builder, bcast := newTestDistributor(t, reg, &fakeEarnings{records: nil}, nil)

	result, err := d.Run(context.Background(), time.Now().Add(-time.Hour), time.Now())
	if err != nil {
		t.Fatalf("Run on empty window: %v", err)
	}
	if len(result.Receipts) != 0 {
		t.Errorf("expected no receipts, got %d", len(result.Receipts))
	}
	if builder.calls != 0 {
		t.Errorf("expected no builder calls, got %d", builder.calls)
	}
	if len(bcast.sentTxs) != 0 {
		t.Errorf("expected no broadcasts, got %d", len(bcast.sentTxs))
	}
}

func TestFeeDistributorSingleWitness(t *testing.T) {
	reg, keys := newFakeRegistry(t, []string{"ethereum"}, 1)
	records := []EarningRecord{
		{ChainID: "ethereum", Currency: "USDC", WitnessPubKey: keys[0], Amount: big.NewInt(500)},
		{ChainID: "ethereum", Currency: "USDC", WitnessPubKey: keys[0], Amount: big.NewInt(500)},
	}
	d, _, bcast := newTestDistributor(t, reg, &fakeEarnings{records: records}, nil)

	result, err := d.Run(context.Background(), time.Now().Add(-time.Hour), time.Now())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(result.Receipts) != 1 {
		t.Fatalf("expected 1 receipt, got %d", len(result.Receipts))
	}
	receipt := result.Receipts[0]
	if len(receipt.Payouts) != 1 {
		t.Fatalf("expected 1 aggregated payout, got %d", len(receipt.Payouts))
	}
	if receipt.Payouts[0].Amount.Cmp(big.NewInt(1000)) != 0 {
		t.Errorf("expected aggregated amount 1000, got %s", receipt.Payouts[0].Amount)
	}
	if len(bcast.sentTxs) != 1 {
		t.Errorf("expected 1 broadcast, got %d", len(bcast.sentTxs))
	}
}
