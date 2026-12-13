/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package plutus

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"math/big"
	"sync"
	"time"

	"github.com/bbmumford/plutus/adapter"
	"github.com/bbmumford/plutus/adapter/btc"
	"github.com/bbmumford/plutus/arbitrator"
	"github.com/bbmumford/plutus/escrow"
	"github.com/bbmumford/plutus/internal/swarmtopic"
	"github.com/bbmumford/plutus/receipt"
	"github.com/bbmumford/plutus/reputation"
	"github.com/bbmumford/plutus/settle"
	"github.com/bbmumford/plutus/wallet"
	"github.com/bbmumford/plutus/witness"

	"github.com/bbmumford/ledger/cache"
)

// Node is the part of the host's swarm node plutus uses: Broadcast for its
// request and answer topics, PublishKeyed and Subscribe for its registries.
// The node swarm.New returns implements it.
type Node = swarmtopic.Node

// Config configures the PlutusSDK at creation time.
type Config struct {
	// Mnemonic is an optional BIP39 mnemonic to restore a wallet.
	// If empty, a new mnemonic is generated.
	Mnemonic string

	// Passphrase is the optional BIP39 passphrase for seed derivation.
	Passphrase string

	// PRCAddresses maps chain IDs to their Protocol Registry Contract addresses.
	PRCAddresses map[string]string

	// Node is the swarm node the host composes and shares with the rest of
	// the marketplace; every plutus topic is carried on it. Nil keeps the SDK
	// local: registries and verifiers hold their own state and nothing
	// reaches a peer.
	Node Node

	// DirectoryCache is the Ledger directory cache. If nil, a new one is created.
	DirectoryCache *cache.DirectoryCache

	// BalanceProviders maps chain_id to the ChainBalanceProvider this node
	// will use when acting as a balance-witness. Leave nil for client-only
	// nodes (WASM clients, typical wallet users).
	BalanceProviders map[string]witness.ChainBalanceProvider

	// WitnessRoles lists additional witness roles this SDK should run.
	// Supported: "balance" — starts BalanceVerifier.Run() in a background
	// goroutine. Other roles are accepted but ignored by this package (they
	// may be consumed by higher layers like mercury-node).
	WitnessRoles []string

	// BalanceCacheTTL overrides the default 30s client-side balance cache TTL.
	// Zero (or unset) uses the default.
	BalanceCacheTTL time.Duration

	// DataDir is the root directory where the SDK persists local state
	// (earning log, future ledger shards, etc). Empty disables persistence
	// and only volatile in-memory components are wired — intended for tests
	// and WASM contexts.
	DataDir string

	// Reserved for future collusion detector configuration.
}

// PlutusSDK is the top-level entry point that wires together all Plutus
// subsystems: wallet, escrow, settlement, witness, arbitrator, and reputation.
type PlutusSDK struct {
	// Wallet
	Mnemonic    string
	IdentityKey ed25519.PrivateKey
	Signer      *wallet.Signer
	PRCResolver *wallet.PRCResolver

	// Adapters
	AdapterRegistry *adapter.Registry

	// Escrow
	EscrowManager *escrow.EscrowManager

	// Settlement
	FeeCalculator      *settle.FeeCalculator
	SettlementExecutor *settle.SettlementExecutor

	// Witness
	WitnessRegistry   *witness.WitnessRegistry
	MeshVerifier      *witness.MeshVerifier
	BroadcastService  *witness.BroadcastService
	CollusionDetector *witness.CollusionDetector
	BalanceVerifier   *witness.BalanceVerifier

	// EarningLog is the durable per-witness earnings record that feeds the
	// fee distributor. Nil when Config.DataDir is empty.
	EarningLog *witness.EarningLog

	// DistributionStore is the durable per-round dedup log consumed by the
	// fee distributor to survive process restarts without double-paying.
	// Nil when Config.DataDir is empty; NewFeeDistributor falls back to an
	// in-memory store in that case (acceptable for tests and WASM only).
	DistributionStore *witness.PersistentDistributionStore

	// Arbitrator
	ArbitratorRegistry *arbitrator.ArbitratorRegistry

	// Reputation
	ReputationService *reputation.ReputationService
	AntiGaming        *reputation.AntiGamingService

	// Receipts
	Receipts *receipt.ReceiptManager

	// Infrastructure
	Node           Node
	DirectoryCache *cache.DirectoryCache

	// btcWatchers tracks the BTCEscrowWatcher started for each registered
	// BTC adapter (keyed by chainID). Set by StartBTCWatchers.
	btcWatchersMu sync.Mutex
	btcWatchers   map[string]*escrow.BTCEscrowWatcher

	// relayNonces holds the wallet's own nonce counter per chain and sender
	// for relayed escrow transactions (RelayStorageEscrow), so every client
	// built for one sender on one chain advances the same counter.
	relayNoncesMu sync.Mutex
	relayNonces   map[string]*relayNonce
}

// New creates and wires a fully initialized PlutusSDK from the given config.
// All subsystems are created, connected, and ready to use.
func New(cfg Config) (*PlutusSDK, error) {
	sdk := &PlutusSDK{}

	// --- Infrastructure ---

	sdk.Node = cfg.Node

	if cfg.DirectoryCache != nil {
		sdk.DirectoryCache = cfg.DirectoryCache
	} else {
		sdk.DirectoryCache = cache.NewDirectoryCache(nil)
	}

	// --- Wallet ---

	mnemonic := cfg.Mnemonic
	if mnemonic == "" {
		var err error
		mnemonic, err = wallet.GenerateMnemonic()
		if err != nil {
			return nil, fmt.Errorf("plutus: generate mnemonic: %w", err)
		}
	}
	sdk.Mnemonic = mnemonic

	seed, err := wallet.MnemonicToSeed(mnemonic, cfg.Passphrase)
	if err != nil {
		return nil, fmt.Errorf("plutus: derive seed: %w", err)
	}

	identityKey, err := wallet.DeriveProtocolIdentity(seed)
	if err != nil {
		return nil, fmt.Errorf("plutus: derive identity key: %w", err)
	}
	sdk.IdentityKey = identityKey

	// PRC resolver for fee verification
	prcVerifier := &sdkPRCVerifier{sdk: sdk}
	prcAddrs := cfg.PRCAddresses
	if prcAddrs == nil {
		prcAddrs = make(map[string]string)
	}
	sdk.PRCResolver = wallet.NewPRCResolver(prcVerifier, prcAddrs)
	sdk.Signer = wallet.NewSigner(identityKey, sdk.PRCResolver)

	// --- Adapters ---

	sdk.AdapterRegistry = adapter.NewRegistry()

	// --- Witness ---

	sdk.CollusionDetector = witness.NewCollusionDetector()
	sdk.WitnessRegistry = witness.NewWitnessRegistry(sdk.Node, sdk.DirectoryCache)
	sdk.MeshVerifier = witness.NewMeshVerifier(sdk.Node, sdk.WitnessRegistry, sdk.CollusionDetector)
	sdk.BroadcastService = witness.NewBroadcastService(sdk.Node, sdk.WitnessRegistry)
	// A broadcast this node requests records a signed observation of the
	// witness it named or that answered. Its chain check is another
	// witness's receipt over the same relay, so a node with no chain RPC
	// still confirms what landed and the witness never confirms itself.
	sdk.BroadcastService.ObserveWitnesses(sdk.IdentityKey, sdk.BroadcastService.ConfirmByReceipt)

	// BalanceVerifier is the witness-mesh balance-query subsystem. It runs
	// client-side by default (QueryBalance). When cfg.WitnessRoles contains
	// "balance", higher layers (mercury-node) should call Run() in a goroutine.
	sdk.BalanceVerifier = witness.NewBalanceVerifier(sdk.Node, witness.BalanceVerifierConfig{
		Providers:      cfg.BalanceProviders,
		CacheTTL:       cfg.BalanceCacheTTL,
		WitnessPrivKey: identityKey,
	})

	// --- Settlement (fee calculator needed by escrow) ---

	sdk.FeeCalculator = settle.NewFeeCalculator()

	// --- Escrow ---

	escrowVerifier := &sdkEscrowVerifier{sdk: sdk}
	escrowWallet := &sdkEscrowWallet{sdk: sdk, seed: seed}
	escrowAdapters := &sdkAdapterResolver{registry: sdk.AdapterRegistry}
	sdk.EscrowManager = escrow.NewEscrowManager(escrowAdapters, escrowWallet, escrowVerifier,
		escrow.WithFeeCalculator(&sdkFeeCalcBridge{calc: sdk.FeeCalculator}),
	)
	settleSigner := &sdkSettleSigner{signer: sdk.Signer}
	settleBroadcaster := &sdkSettleBroadcaster{sdk: sdk}
	executor, err := settle.NewSettlementExecutor(sdk.FeeCalculator, settleSigner, settleBroadcaster)
	if err != nil {
		return nil, fmt.Errorf("plutus: create settlement executor: %w", err)
	}
	sdk.SettlementExecutor = executor

	// --- Earning log + distribution store (optional, only when DataDir is set) ---

	if cfg.DataDir != "" {
		// One witness journal store in DataDir holds both the earning log and
		// the distribution store, so an operator configuring a single
		// --data-dir picks up both durability guarantees in one file
		// (witness.db) to back up.
		el, ds, err := witness.OpenJournals(cfg.DataDir)
		if err != nil {
			return nil, fmt.Errorf("plutus: open witness journals: %w", err)
		}
		sdk.EarningLog = el
		sdk.SettlementExecutor.SetEarningRecorder(el)
		sdk.DistributionStore = ds
	}

	// --- Arbitrator ---

	sdk.ArbitratorRegistry = arbitrator.NewArbitratorRegistry(sdk.Node, sdk.DirectoryCache)

	// Witness reputation observations count only from registered witnesses
	// and available arbitrators, so the registry hears them once both
	// registries exist (their replayed registrations are then known).
	sdk.WitnessRegistry.StartReputation(sdk.isAvailableArbitrator)

	// --- Reputation ---

	sdk.ReputationService = reputation.NewReputationService(sdk.Node, sdk.DirectoryCache)
	antiGamingVerifier := &sdkAntiGamingVerifier{sdk: sdk}
	sdk.AntiGaming = reputation.NewAntiGamingService(sdk.ReputationService, antiGamingVerifier)

	// --- Receipts ---

	sdk.Receipts = receipt.NewReceiptManager(identityKey)

	return sdk, nil
}

// PublicKey returns the protocol identity public key.
func (s *PlutusSDK) PublicKey() ed25519.PublicKey {
	return s.IdentityKey.Public().(ed25519.PublicKey)
}

// ChainAddress derives the chain address for a given chain ID.
func (s *PlutusSDK) ChainAddress(chainID string) (string, error) {
	seed, err := wallet.MnemonicToSeed(s.Mnemonic, "")
	if err != nil {
		return "", err
	}
	coinType := chainIDToCoinType(chainID)
	chainKey, err := wallet.DeriveChainKey(seed, coinType, 0)
	if err != nil {
		return "", err
	}
	return wallet.ChainAddress(chainKey), nil
}

// SignReceipt signs a service receipt with the protocol identity key.
func (s *PlutusSDK) SignReceipt(r *receipt.ServiceReceipt) error {
	return receipt.SignReceipt(r, s.IdentityKey)
}

// FindArbitrators returns arbitrators matching the criteria, scored by reputation.
func (s *PlutusSDK) FindArbitrators(criteria arbitrator.SelectionCriteria) []arbitrator.ScoredArbitrator {
	return arbitrator.FindBest(s.ArbitratorRegistry, s.ReputationService, criteria)
}

// isAvailableArbitrator reports whether pub is an arbitrator registered and
// not withdrawn (a withdrawal is a newer profile with Availability false).
func (s *PlutusSDK) isAvailableArbitrator(pub ed25519.PublicKey) bool {
	p, ok := s.ArbitratorRegistry.Get(pub)
	return ok && p.Availability
}

// StartBTCWatchers scans the AdapterRegistry for any registered BTCAdapter
// instances and starts a BTCEscrowWatcher for each. Returns the number of
// watchers started. Safe to call multiple times — already-running watchers
// are not duplicated. The given context controls watcher lifetime; cancel it
// or call StopBTCWatchers to terminate them.
//
// Wire-up note: callers register their BTC adapters via
// btc.RegisterBitcoinAdapters (or directly on AdapterRegistry) BEFORE calling
// StartBTCWatchers. The watcher uses the adapter itself as both the UTXO
// source (via its mesh-routed BTCClient.ListUnspent) and the funding recorder.
func (s *PlutusSDK) StartBTCWatchers(ctx context.Context) int {
	s.btcWatchersMu.Lock()
	if s.btcWatchers == nil {
		s.btcWatchers = make(map[string]*escrow.BTCEscrowWatcher)
	}
	s.btcWatchersMu.Unlock()

	started := 0
	for _, info := range s.AdapterRegistry.List() {
		if info.Symbol != "BTC" {
			continue
		}
		raw, err := s.AdapterRegistry.Get(info.ChainID, info.Symbol)
		if err != nil {
			continue
		}
		btcAdapter, ok := raw.(*btc.BTCAdapter)
		if !ok {
			continue
		}
		s.btcWatchersMu.Lock()
		if _, exists := s.btcWatchers[info.ChainID]; exists {
			s.btcWatchersMu.Unlock()
			continue
		}
		watcher := escrow.NewBTCEscrowWatcher(btcAdapter, btcAdapter)
		s.btcWatchers[info.ChainID] = watcher
		s.btcWatchersMu.Unlock()
		watcher.Start(ctx)
		started++
	}
	return started
}

// WatchBTCEscrow registers a BTC escrow address with the watcher for the
// given chain so funding will be recorded automatically once it confirms
// on-chain. Returns an error if no watcher has been started for the chain
// (call StartBTCWatchers first).
func (s *PlutusSDK) WatchBTCEscrow(chainID, address string, handler escrow.EventHandler) error {
	s.btcWatchersMu.Lock()
	w, ok := s.btcWatchers[chainID]
	s.btcWatchersMu.Unlock()
	if !ok {
		return fmt.Errorf("plutus: no BTC watcher running for chain %q (call StartBTCWatchers first)", chainID)
	}
	w.Watch(address, handler)
	return nil
}

// FeeDistributorHelperConfig configures NewFeeDistributor. It captures the
// caller-supplied parameters that the SDK cannot derive from its own
// subsystems (pool addresses, signer, window, etc.).
type FeeDistributorHelperConfig struct {
	// PayoutAddresses maps chainID → on-chain maintainer-pool address. The
	// distributor uses these both as the "from" address the PayoutBuilder
	// spends from and as the address whose balance the PoolBalanceProvider
	// queries for the cap check.
	PayoutAddresses map[string]string

	// Signer is the FeeDistributionSigner that proves ownership of the pool
	// keys. Typically a *witness.WalletSigner constructed by the caller from
	// encrypted keyfiles on disk.
	Signer witness.FeeDistributionSigner

	// Window is the rolling distribution cadence. Zero means "use the
	// distributor default" (24 hours).
	Window time.Duration

	// UseMulticall3 enables batch payouts through Multicall3 for EVM groups.
	UseMulticall3 bool

	// MinPayout is the dust-equivalent threshold in the smallest chain unit
	// (satoshis / wei). Zero means "pay every non-zero witness".
	MinPayout *big.Int

	// PoolBalance is the optional PoolBalanceProvider. When nil, the SDK
	// wires a ChainPoolBalanceProvider whose BTC branch is disabled (no
	// Neutrino client) and whose EVM branch returns ErrPortalNetworkPending.
	// Production deployments should construct their own provider with a live
	// NeutrinoClient and pass it here.
	PoolBalance witness.PoolBalanceProvider

	// Store is the optional DistributionStore. When nil, the SDK's
	// persistent distribution store (DataDir/distributions) is used when
	// one was opened at SDK construction time; otherwise an in-memory
	// store is used as a last-resort fallback (intended only for tests
	// and WASM deployments that deliberately run without a DataDir).
	Store witness.DistributionStore

	// Logger is the optional distributor-level logger.
	Logger witness.Logger
}
