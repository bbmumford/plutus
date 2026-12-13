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
	"syscall/js"
	"time"

	"github.com/bbmumford/plutus/escrow"
	"github.com/bbmumford/plutus/reputation"
	"github.com/bbmumford/plutus/witness"
)

// fundEscrow funds an escrow.
// Plutus.fundEscrow(escrowHandle) -> txHash
func (b *jsBridge) fundEscrow(this js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 1 {
			return nil, fmt.Errorf("fundEscrow: requires escrowHandle")
		}
		handle := int64(args[0].Float())

		b.mu.RLock()
		es, ok := b.escrowMgrs[handle]
		b.mu.RUnlock()
		if !ok {
			return nil, fmt.Errorf("fundEscrow: unknown handle %d", handle)
		}

		// Extract fund params from JS args
		params := escrow.FundParams{
			Amount:        big.NewInt(0),
			Currency:      "USDC",
			TimeoutBlocks: 1000,
		}
		if len(args) > 1 && !args[1].IsNull() && !args[1].IsUndefined() {
			p := args[1]
			if v := p.Get("amount"); !v.IsUndefined() {
				params.Amount, _ = new(big.Int).SetString(v.String(), 10)
			}
			if v := p.Get("buyer"); !v.IsUndefined() {
				params.Buyer = v.String()
			}
			if v := p.Get("seller"); !v.IsUndefined() {
				params.Seller = v.String()
			}
			if v := p.Get("currency"); !v.IsUndefined() {
				params.Currency = v.String()
			}
			if v := p.Get("chainId"); !v.IsUndefined() {
				params.ChainID = v.String()
			}
			if v := p.Get("timeoutBlocks"); !v.IsUndefined() {
				params.TimeoutBlocks = uint64(v.Float())
			}
		}

		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()

		inst, err := es.manager.Fund(ctx, params)
		if err != nil {
			return nil, fmt.Errorf("fundEscrow: %w", err)
		}

		b.mu.Lock()
		es.lastInstance = inst
		b.mu.Unlock()

		return inst.TxHash, nil
	})
}

// releaseEscrow releases funds from an escrow.
// Plutus.releaseEscrow(escrowHandle) -> txHash
func (b *jsBridge) releaseEscrow(this js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 1 {
			return nil, fmt.Errorf("releaseEscrow: requires escrowHandle")
		}
		handle := int64(args[0].Float())

		b.mu.RLock()
		es, ok := b.escrowMgrs[handle]
		b.mu.RUnlock()
		if !ok {
			return nil, fmt.Errorf("releaseEscrow: unknown handle %d", handle)
		}

		if es.lastInstance == nil {
			return nil, fmt.Errorf("releaseEscrow: no funded escrow on this handle")
		}

		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()

		txHash, err := es.manager.Release(ctx, es.lastInstance.Address, escrow.ReleaseParams{})
		if err != nil {
			return nil, fmt.Errorf("releaseEscrow: %w", err)
		}

		return txHash, nil
	})
}

// disputeEscrow files a dispute on an escrow.
// Plutus.disputeEscrow(escrowHandle, evidence) -> txHash
func (b *jsBridge) disputeEscrow(this js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 1 {
			return nil, fmt.Errorf("disputeEscrow: requires escrowHandle")
		}
		handle := int64(args[0].Float())

		b.mu.RLock()
		es, ok := b.escrowMgrs[handle]
		b.mu.RUnlock()
		if !ok {
			return nil, fmt.Errorf("disputeEscrow: unknown handle %d", handle)
		}

		if es.lastInstance == nil {
			return nil, fmt.Errorf("disputeEscrow: no funded escrow on this handle")
		}

		var evidence []byte
		if len(args) > 1 && !args[1].IsNull() && !args[1].IsUndefined() {
			evidence = []byte(args[1].String())
		}

		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()

		txHash, err := es.manager.Dispute(ctx, es.lastInstance.Address, escrow.DisputeParams{
			Evidence: evidence,
		})
		if err != nil {
			return nil, fmt.Errorf("disputeEscrow: %w", err)
		}

		return txHash, nil
	})
}

// escrowState queries the current escrow state.
// Plutus.escrowState(escrowHandle) -> state
func (b *jsBridge) escrowState(this js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 1 {
			return nil, fmt.Errorf("escrowState: requires escrowHandle")
		}
		handle := int64(args[0].Float())

		b.mu.RLock()
		es, ok := b.escrowMgrs[handle]
		b.mu.RUnlock()
		if !ok {
			return nil, fmt.Errorf("escrowState: unknown handle %d", handle)
		}

		if es.lastInstance == nil {
			return nil, fmt.Errorf("escrowState: no funded escrow on this handle")
		}

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		state, err := es.manager.State(ctx, es.lastInstance.Address)
		if err != nil {
			return nil, fmt.Errorf("escrowState: %w", err)
		}

		return marshalEscrowState(state), nil
	})
}

// verifyTx verifies a transaction via the witness mesh.
// Plutus.verifyTx(chainID, txHash, policyLevel) -> confirmed
func (b *jsBridge) verifyTx(this js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 2 {
			return nil, fmt.Errorf("verifyTx: requires chainID and txHash")
		}
		chainID := args[0].String()
		txHash := args[1].String()

		var policyLevel float64 = 50 // default standard
		if len(args) > 2 && !args[2].IsUndefined() {
			policyLevel = args[2].Float()
		}

		policy := witness.PolicyForValue(policyLevel)

		ctx, cancel := context.WithTimeout(context.Background(), policy.Timeout+5*time.Second)
		defer cancel()

		confirmed, err := b.verifier.IsConfirmed(ctx, chainID, txHash, policy)
		if err != nil {
			return nil, fmt.Errorf("verifyTx: %w", err)
		}

		return confirmed, nil
	})
}

// broadcastTx broadcasts a signed transaction via the witness mesh.
// Plutus.broadcastTx(chainID, signedTx) -> txHash
func (b *jsBridge) broadcastTx(this js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 2 {
			return nil, fmt.Errorf("broadcastTx: requires chainID and signedTx")
		}
		chainID := args[0].String()
		signedTxHex := args[1].String()

		signedTx, err := hex.DecodeString(signedTxHex)
		if err != nil {
			return nil, fmt.Errorf("broadcastTx: invalid hex: %w", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		txHash, err := b.broadcast.BroadcastTx(ctx, chainID, signedTx)
		if err != nil {
			return nil, fmt.Errorf("broadcastTx: %w", err)
		}

		return txHash, nil
	})
}

// registerWitness registers the wallet as a witness for the given chain IDs.
// Plutus.registerWitness(walletHandle, chainIDs) -> void
func (b *jsBridge) registerWitness(this js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 2 {
			return nil, fmt.Errorf("registerWitness: requires walletHandle and chainIDs")
		}
		walletHandle := int64(args[0].Float())

		b.mu.RLock()
		ws, ok := b.wallets[walletHandle]
		b.mu.RUnlock()
		if !ok {
			return nil, fmt.Errorf("registerWitness: unknown wallet handle %d", walletHandle)
		}

		chainIDsJS := args[1]
		chainIDs := make([]string, chainIDsJS.Length())
		for i := range chainIDs {
			chainIDs[i] = chainIDsJS.Index(i).String()
		}

		pubKey := ws.identityKey.Public().(ed25519.PublicKey)

		// Optional third argument: payoutAddresses as a JS object keyed by
		// chainID. Absent / wrong-typed objects leave the map nil; the fee
		// distributor will skip any chain with no configured address.
		var payoutAddresses map[string]string
		if len(args) >= 3 && args[2].Type() == js.TypeObject {
			payoutAddresses = make(map[string]string, len(chainIDs))
			for _, cid := range chainIDs {
				v := args[2].Get(cid)
				if v.Type() == js.TypeString {
					payoutAddresses[cid] = v.String()
				}
			}
		}

		reg := witness.WitnessRegistration{
			PubKey:          pubKey,
			ChainIDs:        chainIDs,
			Capabilities:    []string{"tx-confirm", "balance", "escrow-state", "broadcast"},
			Reputation:      0.5,
			RegisteredAt:    time.Now(),
			PayoutAddresses: payoutAddresses,
		}

		// Sign with the wallet identity key so Register()'s Verify() step
		// accepts the registration. ws.identityKey is an ed25519.PrivateKey
		// whose public half matches pubKey above.
		if err := reg.Sign(ws.identityKey); err != nil {
			return nil, fmt.Errorf("registerWitness: sign: %w", err)
		}

		if err := b.witnessReg.Register(reg); err != nil {
			return nil, fmt.Errorf("registerWitness: %w", err)
		}

		return nil, nil
	})
}

// reputation queries the reputation score for a pubkey.
// Plutus.reputation(pubkey) -> score
func (b *jsBridge) reputation(this js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 1 {
			return nil, fmt.Errorf("reputation: requires pubkey")
		}
		pubkeyHex := args[0].String()
		pubkey, err := hex.DecodeString(pubkeyHex)
		if err != nil {
			return nil, fmt.Errorf("reputation: invalid hex pubkey: %w", err)
		}

		score := b.repService.Score(pubkey)

		data, err := json.Marshal(score)
		if err != nil {
			return nil, fmt.Errorf("reputation: marshal score: %w", err)
		}

		return string(data), nil
	})
}

// recordReputation records a new reputation event via the WASM bridge.
// Plutus.recordReputation(record) -> void
func (b *jsBridge) recordReputation(this js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 1 || args[0].IsNull() || args[0].IsUndefined() {
			return nil, fmt.Errorf("recordReputation: requires record object")
		}

		recJS := args[0]

		subjectHex := recJS.Get("subjectPubKey").String()
		subjectPubKey, err := hex.DecodeString(subjectHex)
		if err != nil {
			return nil, fmt.Errorf("recordReputation: invalid subjectPubKey hex: %w", err)
		}

		recorderHex := recJS.Get("recorderPubKey").String()
		recorderPubKey, err := hex.DecodeString(recorderHex)
		if err != nil {
			return nil, fmt.Errorf("recordReputation: invalid recorderPubKey hex: %w", err)
		}

		rec := reputation.ReputationRecord{
			SubjectPubKey:  subjectPubKey,
			RecorderPubKey: recorderPubKey,
			Score:          int32(recJS.Get("score").Int()),
			Timestamp:      time.Now(),
		}

		if v := recJS.Get("type"); !v.IsUndefined() {
			rec.Type = reputation.RepType(v.Int())
		}
		if v := recJS.Get("appId"); !v.IsUndefined() {
			rec.AppID = v.String()
		}
		if v := recJS.Get("txHash"); !v.IsUndefined() {
			rec.TxHash = v.String()
		}
		if v := recJS.Get("comment"); !v.IsUndefined() {
			rec.Comment = v.String()
		}
		if v := recJS.Get("signature"); !v.IsUndefined() && !v.IsNull() {
			sigHex := v.String()
			sig, err := hex.DecodeString(sigHex)
			if err != nil {
				return nil, fmt.Errorf("recordReputation: invalid signature hex: %w", err)
			}
			rec.Signature = sig
		}

		if err := b.repService.Record(rec); err != nil {
			return nil, fmt.Errorf("recordReputation: %w", err)
		}

		return nil, nil
	})
}

// reputationHistory returns the reputation history for a pubkey.
// Plutus.reputationHistory(pubkeyHex, limit) -> array
func (b *jsBridge) reputationHistory(this js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 1 {
			return nil, fmt.Errorf("reputationHistory: requires pubkey")
		}
		pubkeyHex := args[0].String()
		pubkey, err := hex.DecodeString(pubkeyHex)
		if err != nil {
			return nil, fmt.Errorf("reputationHistory: invalid hex pubkey: %w", err)
		}

		limit := 50
		if len(args) > 1 && !args[1].IsUndefined() && !args[1].IsNull() {
			limit = args[1].Int()
		}

		records := b.repService.History(pubkey, limit)

		data, err := json.Marshal(records)
		if err != nil {
			return nil, fmt.Errorf("reputationHistory: marshal records: %w", err)
		}

		return string(data), nil
	})
}
