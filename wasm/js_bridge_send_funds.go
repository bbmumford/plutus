//go:build js && wasm

/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"syscall/js"
	"time"

	"github.com/bbmumford/plutus/adapter"
	"github.com/bbmumford/plutus/witness"
)

// sendFunds sends `amount` (native units, e.g. "1.5" ETH or "100" USDC) from
// the default account on `chain` to `to`. It builds an unsigned transfer tx,
// asks the Signer to validate + sign (which enforces wallet-level policy),
// then broadcasts via the witness mesh. In the WASM build there are no
// chain adapters available, so the transfer payload is a minimal canonical
// representation used for witness-mesh broadcast.
// Plutus.sendFunds(to, amount, chain) -> Promise<{id, txHash, chainID}>
func (b *jsBridge) sendFunds(this js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 3 {
			return nil, fmt.Errorf("sendFunds: requires to, amount, chain")
		}
		to := args[0].String()
		amountStr := args[1].String()
		chainShort := args[2].String()
		chainID := normalizeChainID(chainShort)
		currency := chainCurrency(chainShort)

		if to == "" {
			return nil, fmt.Errorf("sendFunds: recipient is empty")
		}

		// Parse amount as a decimal string. Accept integer or decimal forms.
		// We scale by 10^18 for EVM-like chains and 10^8 for BTC as a best
		// effort; the witness mesh is the source of truth for final units.
		scale := 18
		switch chainShort {
		case "BTC":
			scale = 8
		case "SOL":
			scale = 9
		}
		amountUnits, err := parseDecimal(amountStr, scale)
		if err != nil {
			return nil, fmt.Errorf("sendFunds: invalid amount %q: %w", amountStr, err)
		}

		_, ws, err := b.defaultWalletHandle()
		if err != nil {
			return nil, err
		}

		if ws.signer == nil {
			return nil, fmt.Errorf("sendFunds: wallet is not configured for signing")
		}

		// Build a canonical unsigned-transfer payload. The payload bytes are
		// what the Signer signs; the witness mesh interprets them chain-side.
		payload, err := json.Marshal(map[string]interface{}{
			"kind":     "transfer",
			"chainID":  chainID,
			"currency": currency,
			"to":       to,
			"amount":   amountUnits.String(),
			"ts":       time.Now().UnixNano(),
		})
		if err != nil {
			return nil, fmt.Errorf("sendFunds: build payload: %w", err)
		}

		unsigned := &adapter.UnsignedTx{
			ChainID: chainID,
			To:      to,
			Amount:  amountUnits,
			Payload: payload,
		}

		// Signer enforces wallet-level policy (not locked, valid amount,
		// valid recipient). Refuses to sign otherwise.
		signed, err := ws.signer.SignTransfer(unsigned)
		if err != nil {
			return nil, fmt.Errorf("sendFunds: signer refused: %w", err)
		}

		// Broadcast via the witness mesh. The signed envelope combines the
		// payload and signature so the mesh can verify origin.
		envelope, err := json.Marshal(map[string]interface{}{
			"payload":   payload,
			"signature": hex.EncodeToString(signed),
			"pubKey":    hex.EncodeToString(ws.identityKey.Public().(ed25519.PublicKey)),
		})
		if err != nil {
			return nil, fmt.Errorf("sendFunds: build envelope: %w", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		txHash, err := b.broadcast.BroadcastTx(ctx, chainID, envelope)
		if err != nil {
			return nil, fmt.Errorf("sendFunds: broadcast: %w", err)
		}

		// Record into in-memory tx log for getTransactions().
		b.recordTx(txRecord{
			TxHash:       txHash,
			ChainID:      chainID,
			Chain:        chainShort,
			Direction:    "sent",
			Amount:       amountStr + " " + currency,
			Counterparty: to,
			Timestamp:    time.Now(),
			Status:       "pending",
		})

		b.publishState()

		resp := map[string]interface{}{
			"id":      txHash,
			"txHash":  txHash,
			"chainID": chainID,
			"chain":   chainShort,
		}
		data, err := json.Marshal(resp)
		if err != nil {
			return nil, fmt.Errorf("sendFunds: marshal: %w", err)
		}
		return string(data), nil
	})
}

// txRecord represents a single wallet transaction for UI display.
type txRecord struct {
	TxHash       string    `json:"txHash"`
	ChainID      string    `json:"chainID"`
	Chain        string    `json:"chain"`
	Direction    string    `json:"direction"` // "sent" | "received"
	Amount       string    `json:"amount"`    // display string incl. currency
	Counterparty string    `json:"counterparty"`
	BlockNumber  uint64    `json:"blockNumber"`
	Timestamp    time.Time `json:"timestamp"`
	Status       string    `json:"status"` // "pending" | "confirmed"
}

// recordTx appends to the in-memory tx log (kept simple: no persistence).
func (b *jsBridge) recordTx(rec txRecord) {
	b.mu.Lock()
	b.txLog = append(b.txLog, rec)
	b.mu.Unlock()
}

// getTransactions returns recent wallet activity. chainID is optional; when
// present (as a short code like "ETH") results are filtered to that chain.
// Returns a JS-friendly array sorted newest-first.
// Plutus.getTransactions(chain?) -> Promise<Array>
func (b *jsBridge) getTransactions(this js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		var filterChainID string
		if len(args) > 0 && !args[0].IsNull() && !args[0].IsUndefined() {
			filterChainID = normalizeChainID(args[0].String())
		}

		b.mu.RLock()
		records := make([]txRecord, 0, len(b.txLog))
		for _, r := range b.txLog {
			if filterChainID != "" && r.ChainID != filterChainID {
				continue
			}
			records = append(records, r)
		}
		b.mu.RUnlock()

		// Sort newest-first.
		for i := 0; i < len(records); i++ {
			for j := i + 1; j < len(records); j++ {
				if records[j].Timestamp.After(records[i].Timestamp) {
					records[i], records[j] = records[j], records[i]
				}
			}
		}

		// Render into the shape the marketplace UI consumes:
		// {id, type, amount, to, time, status}
		type view struct {
			ID           string `json:"id"`
			TxHash       string `json:"txHash"`
			ChainID      string `json:"chainID"`
			Chain        string `json:"chain"`
			Type         string `json:"type"`
			Direction    string `json:"direction"`
			Amount       string `json:"amount"`
			To           string `json:"to"`
			Counterparty string `json:"counterparty"`
			Time         string `json:"time"`
			Timestamp    int64  `json:"timestamp"`
			BlockNumber  uint64 `json:"blockNumber"`
			Status       string `json:"status"`
		}

		out := make([]view, 0, len(records))
		for _, r := range records {
			out = append(out, view{
				ID:           r.TxHash,
				TxHash:       r.TxHash,
				ChainID:      r.ChainID,
				Chain:        r.Chain,
				Type:         r.Direction,
				Direction:    r.Direction,
				Amount:       r.Amount,
				To:           r.Counterparty,
				Counterparty: r.Counterparty,
				Time:         r.Timestamp.Format(time.RFC3339),
				Timestamp:    r.Timestamp.Unix(),
				BlockNumber:  r.BlockNumber,
				Status:       r.Status,
			})
		}

		data, err := json.Marshal(out)
		if err != nil {
			return nil, fmt.Errorf("getTransactions: marshal: %w", err)
		}
		return string(data), nil
	})
}

// getBalance returns the balance for a single account on a chain. address is
// optional and defaults to account index 0 on that chain. The WASM build has
// no direct chain RPC, so balance reads go through the witness-mesh balance
// verifier: it publishes a BalanceQuery, collects K-of-N signed
// BalanceAttestations, and returns the quorum-agreed value.
//
// PRIVACY NOTE: every witness that responds sees the queried address; the
// verifier does no query mixing.
//
// Plutus.getBalance(chain, address?) -> Promise<{chain, address, balance,
// balanceRaw, decimals, blockNumber, balanceUsd}>
func (b *jsBridge) getBalance(this js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 1 {
			return nil, fmt.Errorf("getBalance: requires chain")
		}
		chainShort := args[0].String()
		chainID := normalizeChainID(chainShort)
		currency := chainCurrency(chainShort)

		_, ws, err := b.defaultWalletHandle()
		if err != nil {
			return nil, err
		}

		var addr string
		if len(args) > 1 && !args[1].IsNull() && !args[1].IsUndefined() {
			addr = args[1].String()
		} else {
			b.mu.RLock()
			if accts := ws.accounts[chainID]; len(accts) > 0 {
				addr = accts[0].Address
			}
			b.mu.RUnlock()
		}

		if addr == "" {
			return nil, fmt.Errorf("getBalance: no account on %s", chainShort)
		}

		// Query the witness mesh. On failure (no witnesses, timeout, no
		// quorum) fall back to a zero-string display so the UI stays usable.
		balanceStr := "0 " + currency
		balanceRaw := "0"
		var decimals uint64
		var blockNumber uint64
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		result, qErr := b.balanceVerif.QueryBalance(ctx, witness.BalanceQuery{
			ChainID:       chainID,
			Address:       addr,
			MaxAgeSeconds: 60,
		})
		if qErr == nil && result != nil {
			balanceRaw = result.Balance.String()
			decimals = result.Decimals
			blockNumber = result.BlockNumber
			balanceStr = formatBalance(result.Balance, result.Decimals) + " " + currency
		}

		resp := map[string]interface{}{
			"chain":       chainShort,
			"chainID":     chainID,
			"address":     addr,
			"currency":    currency,
			"balance":     balanceStr,
			"balanceRaw":  balanceRaw,
			"decimals":    decimals,
			"blockNumber": blockNumber,
			"balanceUsd":  "",
		}
		data, err := json.Marshal(resp)
		if err != nil {
			return nil, fmt.Errorf("getBalance: marshal: %w", err)
		}
		return string(data), nil
	})
}

// formatBalance renders a big.Int with the given decimal count as a
// human-friendly string with up to 6 fractional digits (trailing zeros
// trimmed). Used by getBalance / getTotalBalance to produce the UI display.
func formatBalance(amount *big.Int, decimals uint64) string {
	if amount == nil || amount.Sign() == 0 {
		return "0"
	}
	s := amount.String()
	if decimals == 0 {
		return s
	}
	d := int(decimals)
	if len(s) <= d {
		s = strings.Repeat("0", d-len(s)+1) + s
	}
	whole := s[:len(s)-d]
	frac := s[len(s)-d:]
	// Show at most 6 fractional digits.
	if len(frac) > 6 {
		frac = frac[:6]
	}
	// Trim trailing zeros.
	for len(frac) > 0 && frac[len(frac)-1] == '0' {
		frac = frac[:len(frac)-1]
	}
	if frac == "" {
		return whole
	}
	return whole + "." + frac
}

// getTotalBalance returns a chain-keyed balance map plus a human display
// string for the marketplace UI. Each balance comes from the witness-mesh
// BalanceVerifier; on failure we fall back to "0 <currency>" per account.
// USD conversion is not implemented in v1.
// Plutus.getTotalBalance() -> Promise<{perChain, display, usd, usdEquivalent}>
func (b *jsBridge) getTotalBalance(this js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		views, _, err := b.collectAccounts()
		if err != nil {
			return nil, err
		}

		perChain := make(map[string]string)
		var mu sync.Mutex
		var wg sync.WaitGroup
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		for _, v := range views {
			mu.Lock()
			perChain[v.Chain] = "0 " + v.Currency
			mu.Unlock()
			if v.Address == "" {
				continue
			}
			wg.Add(1)
			go func(ac accountView) {
				defer wg.Done()
				result, err := b.balanceVerif.QueryBalance(ctx, witness.BalanceQuery{
					ChainID:       ac.ChainID,
					Address:       ac.Address,
					MaxAgeSeconds: 60,
				})
				if err == nil && result != nil {
					mu.Lock()
					perChain[ac.Chain] = formatBalance(result.Balance, result.Decimals) + " " + ac.Currency
					mu.Unlock()
				}
			}(v)
		}
		wg.Wait()

		display := "0.00"
		if len(perChain) == 0 {
			display = "No accounts"
		}

		resp := map[string]interface{}{
			"perChain":      perChain,
			"display":       display,
			"usd":           "",
			"usdEquivalent": "",
		}
		data, err := json.Marshal(resp)
		if err != nil {
			return nil, fmt.Errorf("getTotalBalance: marshal: %w", err)
		}
		return string(data), nil
	})
}
