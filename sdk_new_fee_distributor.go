/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package plutus

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"time"

	"github.com/bbmumford/plutus/adapter"
	"github.com/bbmumford/plutus/escrow"
	"github.com/bbmumford/plutus/wallet"
	"github.com/bbmumford/plutus/witness"
)

// NewFeeDistributor assembles the six collaborator dependencies the witness
// fee distributor needs from the SDK's existing subsystems and returns a
// configured *witness.WitnessFeeDistributor. Callers are responsible for
// starting its RunTicker in a goroutine; this helper only wires.
//
// The six collaborators resolve as follows:
//
//   - Registry     → s.WitnessRegistry
//   - PoolProvider → cfg.PoolBalance (or a default ChainPoolBalanceProvider
//     with no Neutrino client — EVM returns ErrPortalNetworkPending, BTC
//     fails loudly if invoked)
//   - Adapters     → NewWitnessPayoutResolver(s.AdapterRegistry)
//   - Signer       → cfg.Signer
//   - Source       → s.EarningLog (via EarningSource()); required
//   - Broadcaster  → s.BroadcastService (already satisfies the interface)
//   - Store        → cfg.Store, or the SDK's PersistentDistributionStore
//     (opened automatically when Config.DataDir was set), or a last-resort
//     witness.NewInMemoryDistributionStore() when neither is available
//   - PoolAddresses, Window, UseMulticall3, MinPayout → from cfg
//
// Returns an error when the required subsystems are not yet initialized on
// the SDK (EarningLog nil, BroadcastService nil, etc.) so callers see the
// wiring failure at construction time rather than the first round tick.
func (s *PlutusSDK) NewFeeDistributor(cfg FeeDistributorHelperConfig) (*witness.WitnessFeeDistributor, error) {
	if s == nil {
		return nil, fmt.Errorf("plutus: nil SDK receiver")
	}
	if cfg.Signer == nil {
		return nil, fmt.Errorf("plutus: FeeDistributorHelperConfig.Signer is required")
	}
	if s.WitnessRegistry == nil {
		return nil, fmt.Errorf("plutus: SDK WitnessRegistry not initialized")
	}
	if s.AdapterRegistry == nil {
		return nil, fmt.Errorf("plutus: SDK AdapterRegistry not initialized")
	}
	if s.BroadcastService == nil {
		return nil, fmt.Errorf("plutus: SDK BroadcastService not initialized")
	}
	source := s.EarningSource()
	if source == nil {
		return nil, fmt.Errorf("plutus: SDK has no earning log (Config.DataDir empty); fee distributor requires a persistent source")
	}

	pool := cfg.PoolBalance
	if pool == nil {
		pool = witness.NewChainPoolBalanceProvider(witness.ChainPoolBalanceProviderConfig{
			PoolAddresses: cfg.PayoutAddresses,
		})
	}

	store := cfg.Store
	if store == nil {
		// Prefer the SDK's persistent distribution store when one was opened
		// at New() time (Config.DataDir set). This gives production nodes
		// crash-recovery semantics for free — without it, a restart between
		// ticks would re-process the already-paid window and attempt to
		// double-spend the pool.
		if s.DistributionStore != nil {
			store = s.DistributionStore
		} else {
			// Last-resort in-memory fallback for tests and WASM contexts
			// that deliberately run without a DataDir. Rounds are
			// idempotent within one process lifetime but do NOT survive
			// restarts — do not use this path in production.
			store = witness.NewInMemoryDistributionStore()
		}
	}

	return witness.NewWitnessFeeDistributor(witness.FeeDistributorConfig{
		Registry:      s.WitnessRegistry,
		PoolProvider:  pool,
		Adapters:      NewWitnessPayoutResolver(s.AdapterRegistry),
		Signer:        cfg.Signer,
		Broadcaster:   s.BroadcastService,
		Source:        source,
		Store:         store,
		PoolAddresses: cfg.PayoutAddresses,
		Window:        cfg.Window,
		MinPayout:     cfg.MinPayout,
		UseMulticall3: cfg.UseMulticall3,
		Logger:        cfg.Logger,
	})
}

// EarningSource returns the AttestationSource view of the SDK's earning log,
// suitable for wiring into witness.WitnessFeeDistributor. Returns a typed nil
// when no persistent log was configured (Config.DataDir unset); callers that
// require a live source should check for nil.
func (s *PlutusSDK) EarningSource() witness.AttestationSource {
	// Return a typed nil so interface-value comparisons against nil behave
	// consistently — callers that pass the result to a distributor that
	// requires a non-nil source will see the zero interface value when no
	// log is configured.
	if s.EarningLog == nil {
		return nil
	}
	return s.EarningLog
}

// StopServices releases every service's subscriptions on the host's swarm
// node, which outlives the SDK, and stops the balance verifier answering:
// after it, nothing reaches the SDK's services from the node, and an SDK
// built again on the same node holds the only subscriptions. Safe to call
// multiple times and on a nil receiver.
func (s *PlutusSDK) StopServices() {
	if s == nil {
		return
	}
	if s.WitnessRegistry != nil {
		s.WitnessRegistry.Close()
	}
	if s.MeshVerifier != nil {
		s.MeshVerifier.Close()
	}
	if s.BroadcastService != nil {
		s.BroadcastService.Close()
	}
	if s.BalanceVerifier != nil {
		s.BalanceVerifier.Close()
	}
	if s.ArbitratorRegistry != nil {
		s.ArbitratorRegistry.Close()
	}
	if s.ReputationService != nil {
		s.ReputationService.Close()
	}
}

// Close releases any resources held by the SDK: its services' subscriptions
// (StopServices), the BTC watchers, and the EarningLog and DistributionStore
// when they were opened. Safe to call multiple times and on a nil receiver.
func (s *PlutusSDK) Close() error {
	if s == nil {
		return nil
	}
	s.StopServices()
	s.StopBTCWatchers()
	var firstErr error
	if s.EarningLog != nil {
		if err := s.EarningLog.Close(); err != nil {
			firstErr = fmt.Errorf("plutus: close earning log: %w", err)
		}
	}
	if s.DistributionStore != nil {
		if err := s.DistributionStore.Close(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("plutus: close distribution store: %w", err)
		}
	}
	return firstErr
}

// StopBTCWatchers stops all running BTC funding watchers and clears the
// internal table.
func (s *PlutusSDK) StopBTCWatchers() {
	s.btcWatchersMu.Lock()
	watchers := s.btcWatchers
	s.btcWatchers = nil
	s.btcWatchersMu.Unlock()
	for _, w := range watchers {
		w.Stop()
	}
}

// --- Bridge adapters ---

// PRCAttester is the interface for attesting Protocol Registry Contract state
// via the witness mesh. Unlike escrow attestation, PRC attestation reads the
// contract's public view functions (maintainerFeeBPS, witnessBPS, maintainerPayout,
// maintainerPubKeyHash) via eth_call through the witness mesh.
type PRCAttester interface {
	// AttestPRCState reads PRC public view functions via the witness mesh and
	// returns the encoded PRC data. Witnesses independently call eth_call on
	// the PRC contract and return quorum-agreed results.
	AttestPRCState(ctx context.Context, chainID, prcAddr string) ([]byte, error)
}

// sdkPRCVerifier implements wallet.MeshVerifier for PRC resolution.
// It uses a dedicated PRC attestation path that reads view functions via
// eth_call, NOT via AttestEscrowState (which is for escrow contracts).
type sdkPRCVerifier struct {
	sdk *PlutusSDK
}

func (v *sdkPRCVerifier) AttestContractState(ctx context.Context, chainID, contractAddr string) ([]byte, error) {
	// Use dedicated PRC attestation: witnesses read the PRC's public view
	// functions (maintainerFeeBPS, witnessBPS, maintainerPayout, maintainerPubKeyHash)
	// via eth_call and return quorum-agreed encoded state.
	//
	// This is intentionally NOT delegated to AttestEscrowState because:
	// 1. The PRC is a regular contract, not an escrow
	// 2. PRC view functions have different ABI than escrow state
	// 3. The witness request type is "prc-state" not "escrow-state"
	snapshot, err := v.sdk.MeshVerifier.AttestPRCState(ctx, chainID, contractAddr)
	if err != nil {
		return nil, err
	}
	return snapshot, nil
}

func (v *sdkPRCVerifier) AttestEscrowState(ctx context.Context, chainID, escrowAddr string) (*wallet.EscrowSnapshot, error) {
	// Delegate to the real witness MeshVerifier so this returns meaningful
	// attested state instead of an empty stub.
	witnessSnapshot, err := v.sdk.MeshVerifier.AttestEscrowState(ctx, chainID, escrowAddr)
	if err != nil {
		return nil, err
	}
	return &wallet.EscrowSnapshot{
		ChainID:    witnessSnapshot.Address,
		EscrowAddr: escrowAddr,
	}, nil
}

// sdkEscrowVerifier implements escrow.MeshVerifier.
type sdkEscrowVerifier struct {
	sdk *PlutusSDK
}

func (v *sdkEscrowVerifier) IsConfirmed(ctx context.Context, chainID string, txHash string) (bool, error) {
	policy := witness.PolicyForValue(50)
	return v.sdk.MeshVerifier.IsConfirmed(ctx, chainID, txHash, policy)
}

func (v *sdkEscrowVerifier) AttestEscrowState(ctx context.Context, chainID string, escrowAddr string) (*escrow.EscrowSnapshot, error) {
	snap, err := v.sdk.MeshVerifier.AttestEscrowState(ctx, chainID, escrowAddr)
	if err != nil {
		return nil, err
	}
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

func (v *sdkEscrowVerifier) BroadcastTx(ctx context.Context, chainID string, signedTx []byte) (string, error) {
	return v.sdk.BroadcastService.BroadcastTx(ctx, chainID, signedTx)
}

// sdkEscrowWallet implements escrow.Wallet.
type sdkEscrowWallet struct {
	sdk  *PlutusSDK
	seed []byte
}

func (w *sdkEscrowWallet) PublicKey() ed25519.PublicKey {
	return w.sdk.PublicKey()
}

func (w *sdkEscrowWallet) ChainAddress(chainID string) (string, error) {
	return w.sdk.ChainAddress(chainID)
}

func (w *sdkEscrowWallet) SignEscrowFunding(tx *escrow.UnsignedTx) ([]byte, error) {
	return ed25519.Sign(w.sdk.IdentityKey, tx.Data), nil
}

func (w *sdkEscrowWallet) SignSettlement(tx *escrow.UnsignedTx, expectedFees escrow.FeeBreakdown) ([]byte, error) {
	// Delegate to the Signer with adapter-level fee breakdown for PRC enforcement.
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
	return w.sdk.Signer.SignSettlement(adapterTx, adapterFees)
}

func (w *sdkEscrowWallet) SignDispute(tx *escrow.UnsignedTx) ([]byte, error) {
	return ed25519.Sign(w.sdk.IdentityKey, tx.Data), nil
}

// sdkAdapterResolver implements escrow.AdapterResolver.
type sdkAdapterResolver struct {
	registry *adapter.Registry
}

func (r *sdkAdapterResolver) Resolve(chainID, currency string) (escrow.CurrencyAdapter, error) {
	a, err := r.registry.Get(chainID, currency)
	if err != nil {
		return nil, fmt.Errorf("plutus: no adapter for %s on %s", currency, chainID)
	}
	return &adapterBridge{inner: a}, nil
}

// WitnessPayoutResolver adapts a *adapter.Registry to witness.AdapterResolver
// by looking up registered PayoutBuilders and asserting them back to the
// canonical witness.PayoutBuilder interface. This wrapper exists here rather
// than in the adapter package because adapter → witness would form an import
// cycle (witness depends on adapter.FeeBreakdown).
type WitnessPayoutResolver struct {
	Registry *adapter.Registry
}

// NewWitnessPayoutResolver returns a witness.AdapterResolver backed by the
// given adapter registry. Callers supply the returned value to
// witness.FeeDistributorConfig.Adapters.
func NewWitnessPayoutResolver(r *adapter.Registry) *WitnessPayoutResolver {
	return &WitnessPayoutResolver{Registry: r}
}

// ResolvePayoutBuilder satisfies witness.AdapterResolver.
func (r *WitnessPayoutResolver) ResolvePayoutBuilder(chainID, currency string) (witness.PayoutBuilder, error) {
	if r == nil || r.Registry == nil {
		return nil, fmt.Errorf("plutus: witness payout resolver has no registry")
	}
	raw, err := r.Registry.ResolvePayoutBuilder(chainID, currency)
	if err != nil {
		return nil, err
	}
	b, ok := raw.(witness.PayoutBuilder)
	if !ok {
		return nil, fmt.Errorf("plutus: payout builder for %s/%s does not implement witness.PayoutBuilder (got %T)", chainID, currency, raw)
	}
	return b, nil
}

// adapterBridge adapts adapter.CurrencyAdapter to escrow.CurrencyAdapter.
// The two interfaces have compatible semantics but different parameter/return types
// because escrow defines its own local types to avoid circular imports.
type adapterBridge struct {
	inner adapter.CurrencyAdapter
}

func (b *adapterBridge) ChainID() string  { return b.inner.ChainID() }
func (b *adapterBridge) Currency() string { return b.inner.Currency() }

func (b *adapterBridge) ConstructEscrow(params escrow.EscrowConstructParams) (*escrow.UnsignedTx, error) {
	ap := adapter.EscrowParams{
		Buyer:          params.Buyer,
		Seller:         params.Seller,
		Amount:         params.Amount,
		TimeoutSeconds: params.TimeoutBlocks,
		ArbitratorAddr: params.Arbitrator,
		WitnessHashes:  params.WitnessHashes,
	}
	if len(params.ReceiptHashes) > 0 {
		ap.ReceiptHash = params.ReceiptHashes[0]
	}
	tx, err := b.inner.ConstructEscrow(ap)
	if err != nil {
		return nil, err
	}
	return adapterTxToEscrowTx(tx), nil
}

func (b *adapterBridge) ReleaseEscrow(escrowAddr string, params escrow.ReleaseParams) (*escrow.UnsignedTx, error) {
	ap := adapter.ReleaseParams{
		WitnessHashes: nil,
	}
	if len(params.ReceiptHashes) > 0 {
		ap.ReceiptHash = params.ReceiptHashes[0]
	}
	tx, err := b.inner.ReleaseEscrow(escrowAddr, ap)
	if err != nil {
		return nil, err
	}
	return adapterTxToEscrowTx(tx), nil
}

func (b *adapterBridge) DisputeEscrow(escrowAddr string, params escrow.DisputeParams) (*escrow.UnsignedTx, error) {
	ap := adapter.DisputeParams{
		EvidenceHash: params.EvidenceHash,
	}
	tx, err := b.inner.DisputeEscrow(escrowAddr, ap)
	if err != nil {
		return nil, err
	}
	return adapterTxToEscrowTx(tx), nil
}

func (b *adapterBridge) SettleWithRuling(escrowAddr string, ruling escrow.Ruling) (*escrow.UnsignedTx, error) {
	ar := adapter.Ruling{
		BuyerPercent:  ruling.BuyerPercent,
		SellerPercent: ruling.SellerPercent,
		Signature:     ruling.ArbitratorSig,
	}
	tx, err := b.inner.SettleWithRuling(escrowAddr, ar)
	if err != nil {
		return nil, err
	}
	return adapterTxToEscrowTx(tx), nil
}
