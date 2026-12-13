//go:build js && wasm

/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"math/big"
	"syscall/js"
	"time"

	"github.com/bbmumford/plutus/adapter"
	"github.com/bbmumford/plutus/escrow"
	"github.com/bbmumford/plutus/settle"
	"github.com/bbmumford/plutus/wallet"
	"github.com/bbmumford/plutus/witness"
)

// publishState synchronously publishes a snapshot of wallet state onto
// window.Plutus.state for reactive UI consumption. Mirrors the Mercury.state
// pattern.
func (b *jsBridge) publishState() {
	views, _, err := b.collectAccounts()
	if err != nil {
		// No wallet: clear state.
		state := js.Global().Get("Object").New()
		state.Set("accounts", js.Global().Get("Array").New())
		state.Set("totalBalance", js.Global().Get("Object").New())
		state.Set("defaultChain", "")
		plutus := js.Global().Get("Plutus")
		if !plutus.IsUndefined() && !plutus.IsNull() {
			plutus.Set("state", state)
		}
		return
	}

	// Accounts array
	accountsArr := js.Global().Get("Array").New()
	defaultChain := ""
	for i, v := range views {
		item := js.Global().Get("Object").New()
		item.Set("handle", float64(v.Handle))
		item.Set("chainID", v.ChainID)
		item.Set("chain", v.Chain)
		item.Set("currency", v.Currency)
		item.Set("address", v.Address)
		item.Set("account", float64(v.Account))
		item.Set("name", v.Name)
		item.Set("identityOnly", v.IdentityOnly)
		accountsArr.SetIndex(i, item)
		if defaultChain == "" {
			defaultChain = v.Chain
		}
	}

	// Total balance map: seed with zero strings; the 30s refresh goroutine
	// (see balanceRefreshLoop) will overwrite with real values from the
	// witness mesh. Keeping publishState fully synchronous avoids blocking
	// the UI on a mesh roundtrip.
	totalBalance := js.Global().Get("Object").New()
	for _, v := range views {
		if cached := b.balanceVerif.QueryCached(v.ChainID, v.Address, ""); cached != nil {
			totalBalance.Set(v.Chain, formatBalance(cached.Balance, cached.Decimals)+" "+v.Currency)
		} else {
			totalBalance.Set(v.Chain, "0 "+v.Currency)
		}
	}
	totalBalance.Set("usdEquivalent", "")

	state := js.Global().Get("Object").New()
	state.Set("accounts", accountsArr)
	state.Set("totalBalance", totalBalance)
	state.Set("defaultChain", defaultChain)

	plutus := js.Global().Get("Plutus")
	if !plutus.IsUndefined() && !plutus.IsNull() {
		plutus.Set("state", state)
	}
}

// parseDecimal parses a decimal string like "1.5" into an integer with the
// given number of fractional digits (e.g. scale=18 -> wei).
func parseDecimal(s string, scale int) (*big.Int, error) {
	if s == "" {
		return nil, fmt.Errorf("empty")
	}
	// Split on '.'
	whole := s
	frac := ""
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			whole = s[:i]
			frac = s[i+1:]
			break
		}
	}
	if len(frac) > scale {
		frac = frac[:scale]
	}
	for len(frac) < scale {
		frac += "0"
	}
	combined := whole + frac
	// Strip leading zeros but keep at least one digit.
	i := 0
	for i < len(combined)-1 && combined[i] == '0' {
		i++
	}
	combined = combined[i:]
	n, ok := new(big.Int).SetString(combined, 10)
	if !ok {
		return nil, fmt.Errorf("not a decimal number")
	}
	return n, nil
}

// --- Helper types for WASM bridge ---

// wasmMeshVerifier implements escrow.MeshVerifier for the WASM bridge.
type wasmMeshVerifier struct {
	bridge *jsBridge
}

func (v *wasmMeshVerifier) IsConfirmed(ctx context.Context, chainID string, txHash string) (bool, error) {
	policy := witness.PolicyForValue(50)
	return v.bridge.verifier.IsConfirmed(ctx, chainID, txHash, policy)
}

func (v *wasmMeshVerifier) AttestEscrowState(ctx context.Context, chainID string, escrowAddr string) (*escrow.EscrowSnapshot, error) {
	snap, err := v.bridge.verifier.AttestEscrowState(ctx, chainID, escrowAddr)
	if err != nil {
		return nil, err
	}
	// Convert witness.EscrowSnapshot to escrow.EscrowSnapshot
	return &escrow.EscrowSnapshot{
		ChainID:    chainID,
		EscrowAddr: escrowAddr,
		State: escrow.OnChainEscrowState{
			Buyer:        snap.Buyer,
			Seller:       snap.Seller,
			Arbitrator:   snap.Arbitrator,
			Amount:       snap.Amount,
			Funded:       snap.Status == witness.EscrowSnapshotStatusFunded,
			Released:     snap.Status == witness.EscrowSnapshotStatusReleased,
			Disputed:     snap.Status == witness.EscrowSnapshotStatusDisputed,
			Settled:      snap.Status == witness.EscrowSnapshotStatusSettled,
			TimeoutBlock: snap.TimeoutAt,
		},
		AttestedAt:   time.Now(),
		WitnessCount: 1,
		Quorum:       true,
	}, nil
}

func (v *wasmMeshVerifier) BroadcastTx(ctx context.Context, chainID string, signedTx []byte) (string, error) {
	return v.bridge.broadcast.BroadcastTx(ctx, chainID, signedTx)
}

// wasmWallet implements escrow.Wallet for the WASM bridge.
type wasmWallet struct {
	bridge       *jsBridge
	walletHandle int64
}

func (w *wasmWallet) PublicKey() ed25519.PublicKey {
	w.bridge.mu.RLock()
	ws := w.bridge.wallets[w.walletHandle]
	w.bridge.mu.RUnlock()
	return ws.identityKey.Public().(ed25519.PublicKey)
}

func (w *wasmWallet) ChainAddress(chainID string) (string, error) {
	w.bridge.mu.RLock()
	ws := w.bridge.wallets[w.walletHandle]
	w.bridge.mu.RUnlock()

	coinType := chainIDToCoinType(chainID)
	chainKey, err := wallet.DeriveChainKey(ws.seed, coinType, 0)
	if err != nil {
		return "", err
	}
	return wallet.ChainAddress(chainKey), nil
}

func (w *wasmWallet) SignEscrowFunding(tx *escrow.UnsignedTx) ([]byte, error) {
	w.bridge.mu.RLock()
	ws := w.bridge.wallets[w.walletHandle]
	w.bridge.mu.RUnlock()
	return ed25519.Sign(ws.identityKey, tx.Data), nil
}

func (w *wasmWallet) SignSettlement(tx *escrow.UnsignedTx, expectedFees escrow.FeeBreakdown) ([]byte, error) {
	w.bridge.mu.RLock()
	ws := w.bridge.wallets[w.walletHandle]
	w.bridge.mu.RUnlock()

	// Delegate to the real Signer which enforces PRC fee validation.
	// If the signer is nil (PRC not configured in WASM context), refuse to
	// sign rather than bypassing fee enforcement.
	if ws.signer == nil {
		return nil, fmt.Errorf("plutus: wallet not configured for settlement signing")
	}

	adapterFees := adapter.FeeBreakdown{
		MaintainerFee:      expectedFees.MaintainerFee,
		ServiceProviderFee: expectedFees.ServiceProviderFee,
		ArbitratorFee:      expectedFees.ArbitratorFee,
		WitnessFee:         expectedFees.WitnessFee,
		SellerProceeds:     expectedFees.SellerProceeds,
		Total:              expectedFees.Total,
	}
	adapterTx := &adapter.UnsignedTx{
		ChainID: tx.ChainID,
		To:      tx.To,
		Amount:  tx.Value,
		Payload: tx.Data,
	}
	return ws.signer.SignSettlement(adapterTx, adapterFees)
}

func (w *wasmWallet) SignDispute(tx *escrow.UnsignedTx) ([]byte, error) {
	w.bridge.mu.RLock()
	ws := w.bridge.wallets[w.walletHandle]
	w.bridge.mu.RUnlock()
	return ed25519.Sign(ws.identityKey, tx.Data), nil
}

// wasmAdapterResolver is a no-op adapter resolver for the WASM bridge.
// In the browser, actual chain interaction happens via the witness mesh,
// not direct RPC. The adapter is only needed for TX construction.
type wasmAdapterResolver struct{}

func (r *wasmAdapterResolver) Resolve(chainID, currency string) (escrow.CurrencyAdapter, error) {
	return nil, fmt.Errorf("plutus/wasm: chain adapters not available in WASM; use witness mesh for chain operations")
}

// wasmFeeCalculator adapts settle.FeeCalculator to escrow.FeeCalculator
// for the WASM bridge context.
type wasmFeeCalculator struct {
	calc *settle.FeeCalculator
}

func (c *wasmFeeCalculator) Calculate(amount *big.Int, opts escrow.FeeOptions) (escrow.FeeBreakdown, error) {
	if c.calc == nil {
		c.calc = settle.NewFeeCalculator()
	}
	adapterOpts := adapter.FeeOptions{
		MaintainerBPS:      opts.MaintainerBPS,
		HasServiceProvider: opts.HasServiceProvider,
		ServiceProviderBPS: opts.ServiceProviderBPS,
		HasDispute:         opts.HasDispute,
		ArbitratorBPS:      opts.ArbitratorBPS,
		HasWitness:         opts.HasWitness,
		WitnessBPS:         opts.WitnessBPS,
	}
	result, err := c.calc.Calculate(amount, adapterOpts)
	if err != nil {
		return escrow.FeeBreakdown{}, err
	}
	return escrow.FeeBreakdown{
		MaintainerFee:      result.MaintainerFee,
		ServiceProviderFee: result.ServiceProviderFee,
		ArbitratorFee:      result.ArbitratorFee,
		WitnessFee:         result.WitnessFee,
		SellerProceeds:     result.SellerProceeds,
		Total:              result.Total,
	}, nil
}

// --- Utility functions ---

// chainIDToCoinType maps chain IDs to BIP44 coin types.
func chainIDToCoinType(chainID string) uint32 {
	switch chainID {
	case "ethereum", "eth":
		return 60
	case "polygon":
		return 966
	case "bitcoin", "btc":
		return 0
	case "solana", "sol":
		return 501
	case "avalanche", "avax":
		return 9005
	default:
		return 60 // default to Ethereum
	}
}

// toJSValue converts a Go value to a JS value.
func toJSValue(v interface{}) interface{} {
	if v == nil {
		return js.Null()
	}
	switch val := v.(type) {
	case string:
		return val
	case int64:
		return val
	case float64:
		return val
	case bool:
		return val
	default:
		// JSON-encode complex types
		data, err := json.Marshal(v)
		if err != nil {
			return js.Null()
		}
		return string(data)
	}
}

// marshalEscrowState converts an EscrowState to a JSON string for JS consumption.
func marshalEscrowState(state *escrow.EscrowState) string {
	data, err := json.Marshal(map[string]interface{}{
		"address":      state.Address,
		"chainId":      state.ChainID,
		"buyer":        state.Buyer,
		"seller":       state.Seller,
		"arbitrator":   state.Arbitrator,
		"amount":       state.Amount.String(),
		"status":       string(state.Status),
		"funded":       state.Funded,
		"released":     state.Released,
		"disputed":     state.Disputed,
		"settled":      state.Settled,
		"timedOut":     state.TimedOut,
		"timeoutBlock": state.TimeoutBlock,
		"currentBlock": state.CurrentBlock,
		"witnessCount": state.WitnessCount,
		"quorum":       state.Quorum,
	})
	if err != nil {
		return "{}"
	}
	return string(data)
}
