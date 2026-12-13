/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package plutus

import (
	"context"
	"math/big"

	"github.com/bbmumford/plutus/adapter"
	"github.com/bbmumford/plutus/escrow"
	"github.com/bbmumford/plutus/settle"
	"github.com/bbmumford/plutus/wallet"
	"github.com/bbmumford/plutus/witness"
)

func (b *adapterBridge) RefundAfterTimeout(escrowAddr string) (*escrow.UnsignedTx, error) {
	tx, err := b.inner.RefundAfterTimeout(escrowAddr)
	if err != nil {
		return nil, err
	}
	return adapterTxToEscrowTx(tx), nil
}

func (b *adapterBridge) EscrowState(escrowAddr string) (*escrow.OnChainEscrowState, error) {
	state, err := b.inner.EscrowState(escrowAddr)
	if err != nil {
		return nil, err
	}
	return &escrow.OnChainEscrowState{
		Buyer:        state.Buyer,
		Seller:       state.Seller,
		Arbitrator:   state.ArbitratorAddr,
		Amount:       state.Amount,
		Funded:       state.Status == adapter.EscrowStatusFunded,
		Released:     state.Status == adapter.EscrowStatusReleased,
		Disputed:     state.Status == adapter.EscrowStatusDisputed,
		Settled:      state.Status == adapter.EscrowStatusSettled,
		TimeoutBlock: state.TimeoutAt,
	}, nil
}

// adapterTxToEscrowTx converts an adapter.UnsignedTx to escrow.UnsignedTx.
func adapterTxToEscrowTx(tx *adapter.UnsignedTx) *escrow.UnsignedTx {
	return &escrow.UnsignedTx{
		ChainID:  tx.ChainID,
		To:       tx.To,
		Data:     tx.Payload,
		Value:    tx.Amount,
		GasLimit: tx.GasLimit,
		Nonce:    tx.Nonce,
	}
}

// sdkSettleSigner implements settle.Signer.
type sdkSettleSigner struct {
	signer *wallet.Signer
}

func (s *sdkSettleSigner) SignSettlement(tx *adapter.UnsignedTx, expected adapter.FeeBreakdown) ([]byte, error) {
	return s.signer.SignSettlement(tx, expected)
}

// sdkSettleBroadcaster implements settle.Broadcaster.
type sdkSettleBroadcaster struct {
	sdk *PlutusSDK
}

func (b *sdkSettleBroadcaster) BroadcastTx(ctx context.Context, chainID string, signedTx []byte) (string, error) {
	return b.sdk.BroadcastService.BroadcastTx(ctx, chainID, signedTx)
}

// sdkAntiGamingVerifier implements reputation.ChainVerifier.
type sdkAntiGamingVerifier struct {
	sdk *PlutusSDK
}

func (v *sdkAntiGamingVerifier) IsConfirmed(ctx context.Context, chainID string, txHash string) (bool, error) {
	policy := witness.PolicyForValue(50)
	return v.sdk.MeshVerifier.IsConfirmed(ctx, chainID, txHash, policy)
}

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
		return 60
	}
}

// sdkFeeCalcBridge adapts settle.FeeCalculator to escrow.FeeCalculator.
// The two packages define compatible types but cannot import each other.
type sdkFeeCalcBridge struct {
	calc *settle.FeeCalculator
}

func (b *sdkFeeCalcBridge) Calculate(amount *big.Int, opts escrow.FeeOptions) (escrow.FeeBreakdown, error) {
	adapterOpts := adapter.FeeOptions{
		MaintainerBPS:      opts.MaintainerBPS,
		HasServiceProvider: opts.HasServiceProvider,
		ServiceProviderBPS: opts.ServiceProviderBPS,
		HasDispute:         opts.HasDispute,
		ArbitratorBPS:      opts.ArbitratorBPS,
		HasWitness:         opts.HasWitness,
		WitnessBPS:         opts.WitnessBPS,
	}
	result, err := b.calc.Calculate(amount, adapterOpts)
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
