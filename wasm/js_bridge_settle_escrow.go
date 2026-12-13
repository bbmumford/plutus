//go:build js && wasm

/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"syscall/js"
	"time"

	"github.com/bbmumford/plutus/escrow"
	"github.com/bbmumford/plutus/wallet"
	"github.com/bbmumford/plutus/witness"
)

// settleEscrow settles a disputed escrow with an arbitrator ruling.
// Plutus.settleEscrow(escrowHandle, ruling) -> txHash
func (b *jsBridge) settleEscrow(this js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 2 {
			return nil, fmt.Errorf("settleEscrow: requires escrowHandle and ruling")
		}
		handle := int64(args[0].Float())

		b.mu.RLock()
		es, ok := b.escrowMgrs[handle]
		b.mu.RUnlock()
		if !ok {
			return nil, fmt.Errorf("settleEscrow: unknown handle %d", handle)
		}

		if es.lastInstance == nil {
			return nil, fmt.Errorf("settleEscrow: no funded escrow on this handle")
		}

		rulingJS := args[1]
		ruling := escrow.Ruling{
			Outcome:       "settle",
			BuyerPercent:  uint32(rulingJS.Get("buyerPercent").Int()),
			SellerPercent: uint32(rulingJS.Get("sellerPercent").Int()),
		}
		if v := rulingJS.Get("outcome"); !v.IsUndefined() && !v.IsNull() {
			ruling.Outcome = v.String()
		}
		if v := rulingJS.Get("arbitratorSig"); !v.IsUndefined() && !v.IsNull() {
			sig, err := hex.DecodeString(v.String())
			if err != nil {
				return nil, fmt.Errorf("settleEscrow: invalid arbitratorSig hex: %w", err)
			}
			ruling.ArbitratorSig = sig
		}

		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()

		txHash, err := es.manager.SettleWithRuling(ctx, es.lastInstance.Address, ruling)
		if err != nil {
			return nil, fmt.Errorf("settleEscrow: %w", err)
		}

		return txHash, nil
	})
}

// findArbitrators searches for available arbitrators.
// Plutus.findArbitrators(category, chainID) -> profiles
func (b *jsBridge) findArbitrators(this js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		var category, chainID string
		if len(args) > 0 && !args[0].IsUndefined() {
			category = args[0].String()
		}
		if len(args) > 1 && !args[1].IsUndefined() {
			chainID = args[1].String()
		}

		profiles := b.arbRegistry.Find(category, chainID)

		data, err := json.Marshal(profiles)
		if err != nil {
			return nil, fmt.Errorf("findArbitrators: marshal profiles: %w", err)
		}

		return string(data), nil
	})
}

// ============================================================
//  Marketplace-facing wallet helpers
// ============================================================

// supportedChains is the canonical list of chain short-codes that the bridge
// exposes to marketplace-style JS callers. These are the short "ETH"/"SOL"
// style names the UI uses; the bridge maps them to internal chainIDs via
// normalizeChainID.
var supportedChains = []string{"ETH", "SOL", "BTC", "ARB", "POLYGON"}

// normalizeChainID maps a UI-facing short chain code to the internal chain ID
// used throughout the plutus packages.
func normalizeChainID(chain string) string {
	switch chain {
	case "ETH":
		return "ethereum"
	case "SOL":
		return "solana"
	case "BTC":
		return "bitcoin"
	case "ARB":
		return "arbitrum"
	case "POLYGON":
		return "polygon"
	default:
		return chain
	}
}

// denormalizeChainID returns the short code for an internal chainID.
func denormalizeChainID(chainID string) string {
	switch chainID {
	case "ethereum", "eth":
		return "ETH"
	case "solana", "sol":
		return "SOL"
	case "bitcoin", "btc":
		return "BTC"
	case "arbitrum":
		return "ARB"
	case "polygon":
		return "POLYGON"
	default:
		return chainID
	}
}

// chainCurrency returns the native/display currency for a chain code.
func chainCurrency(chain string) string {
	switch chain {
	case "ETH", "ARB":
		return "ETH"
	case "POLYGON":
		return "POL"
	case "SOL":
		return "SOL"
	case "BTC":
		return "BTC"
	default:
		return chain
	}
}

// defaultWalletHandle returns the most recently created wallet handle, or an
// error if none is unlocked. Mirrors the "default unlocked wallet" convention
// requested by the marketplace-facing JS API.
func (b *jsBridge) defaultWalletHandle() (int64, *walletState, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if len(b.wallets) == 0 {
		return 0, nil, fmt.Errorf("no wallet available; call Plutus.createWallet first")
	}
	var bestHandle int64
	for h := range b.wallets {
		if h > bestHandle {
			bestHandle = h
		}
	}
	return bestHandle, b.wallets[bestHandle], nil
}

// accountView is the JS-friendly representation of an account used by the
// marketplace wallet page.
type accountView struct {
	Handle       int64  `json:"handle"`
	ChainID      string `json:"chainID"`
	Chain        string `json:"chain"`
	Currency     string `json:"currency"`
	Address      string `json:"address"`
	Account      uint32 `json:"account"`
	Name         string `json:"name"`
	IdentityOnly bool   `json:"identityOnly"`
}

// collectAccounts returns a snapshot of every account across every chain on
// the default wallet. When no accounts have been explicitly created yet an
// identity-only record is returned so the UI can prompt the user to create
// their first chain account.
func (b *jsBridge) collectAccounts() ([]accountView, int64, error) {
	handle, ws, err := b.defaultWalletHandle()
	if err != nil {
		return nil, 0, err
	}

	b.mu.RLock()
	defer b.mu.RUnlock()

	var out []accountView
	if len(ws.accounts) == 0 {
		// Identity-only wallet: surface a synthetic record so the UI can
		// render the "no chain accounts yet" empty state.
		return out, handle, nil
	}

	for chainID, accts := range ws.accounts {
		short := denormalizeChainID(chainID)
		for _, a := range accts {
			out = append(out, accountView{
				Handle:       handle,
				ChainID:      chainID,
				Chain:        short,
				Currency:     chainCurrency(short),
				Address:      a.Address,
				Account:      a.Index,
				Name:         a.Name,
				IdentityOnly: false,
			})
		}
	}
	return out, handle, nil
}

// getAccounts returns an array of {handle, chainID, chain, currency, address,
// account, name, identityOnly, balance, balanceUsd} for every account on the
// default unlocked wallet.
// Plutus.getAccounts() -> Promise<Array>
func (b *jsBridge) getAccounts(this js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		views, _, err := b.collectAccounts()
		if err != nil {
			return nil, err
		}

		// Enrich with a balance string by querying the witness mesh for each
		// account. Queries run in parallel with a short timeout; on failure
		// we fall back to a zero-string display so the UI remains usable.
		type enriched struct {
			accountView
			Balance    string `json:"balance"`
			BalanceUsd string `json:"balanceUsd"`
			Icon       string `json:"icon"`
		}
		out := make([]enriched, len(views))
		var wg sync.WaitGroup
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		for i, v := range views {
			out[i] = enriched{accountView: v, Balance: "0 " + v.Currency, BalanceUsd: "", Icon: ""}
			if v.Address == "" {
				continue
			}
			wg.Add(1)
			go func(idx int, ac accountView) {
				defer wg.Done()
				result, err := b.balanceVerif.QueryBalance(ctx, witness.BalanceQuery{
					ChainID:       ac.ChainID,
					Address:       ac.Address,
					MaxAgeSeconds: 60,
				})
				if err == nil && result != nil {
					out[idx].Balance = formatBalance(result.Balance, result.Decimals) + " " + ac.Currency
				}
			}(i, v)
		}
		wg.Wait()

		data, err := json.Marshal(out)
		if err != nil {
			return nil, fmt.Errorf("getAccounts: marshal: %w", err)
		}
		return string(data), nil
	})
}

// createAccountDefault creates a new BIP44 account on the given chain for the
// default unlocked wallet. Arg: chain short-code (e.g. "ETH").
// Plutus.createAccountOnChain(chain) -> Promise<account view>
func (b *jsBridge) createAccountDefault(this js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 1 || args[0].IsNull() || args[0].IsUndefined() {
			return nil, fmt.Errorf("createAccountOnChain: requires chain")
		}
		chainShort := args[0].String()
		chainID := normalizeChainID(chainShort)

		handle, ws, err := b.defaultWalletHandle()
		if err != nil {
			return nil, err
		}

		b.mu.Lock()
		if ws.accounts == nil {
			ws.accounts = make(map[string][]wallet.WalletAccount)
		}
		idx := uint32(0)
		if existing := ws.accounts[chainID]; len(existing) > 0 {
			for _, a := range existing {
				if a.Index >= idx {
					idx = a.Index + 1
				}
			}
		}

		coinType := chainIDToCoinType(chainID)
		chainKey, err := wallet.DeriveChainKey(ws.seed, coinType, idx)
		if err != nil {
			b.mu.Unlock()
			return nil, fmt.Errorf("createAccountOnChain: %w", err)
		}

		addr := wallet.ChainAddress(chainKey)
		name := fmt.Sprintf("%s Account %d", chainShort, idx)
		acct := wallet.WalletAccount{
			Index:     idx,
			Name:      name,
			ChainID:   chainID,
			Address:   addr,
			CreatedAt: time.Now(),
		}
		ws.accounts[chainID] = append(ws.accounts[chainID], acct)
		b.mu.Unlock()

		b.publishState()

		view := accountView{
			Handle:   handle,
			ChainID:  chainID,
			Chain:    chainShort,
			Currency: chainCurrency(chainShort),
			Address:  addr,
			Account:  idx,
			Name:     name,
		}
		data, err := json.Marshal(view)
		if err != nil {
			return nil, fmt.Errorf("createAccountOnChain: marshal: %w", err)
		}
		return string(data), nil
	})
}
