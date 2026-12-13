//go:build js && wasm

/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"syscall/js"
	"time"

	"github.com/bbmumford/plutus/arbitrator"
	"github.com/bbmumford/plutus/escrow"
	"github.com/bbmumford/plutus/reputation"
	"github.com/bbmumford/plutus/wallet"
	"github.com/bbmumford/plutus/witness"

	"github.com/bbmumford/ledger/cache"
)

// jsBridge holds the WASM-side state for the JS bridge.
type jsBridge struct {
	mu sync.RWMutex

	// Handle counters
	nextWalletHandle atomic.Int64
	nextEscrowHandle atomic.Int64

	// Handle maps
	wallets    map[int64]*walletState
	escrowMgrs map[int64]*escrowState

	// Shared services
	dirCache     *cache.DirectoryCache
	witnessReg   *witness.WitnessRegistry
	verifier     *witness.MeshVerifier
	balanceVerif *witness.BalanceVerifier
	broadcast    *witness.BroadcastService
	arbRegistry  *arbitrator.ArbitratorRegistry
	repService   *reputation.ReputationService

	// In-memory wallet transaction log for getTransactions(). Kept simple:
	// no persistence, cleared on page reload.
	txLog []txRecord
}

// walletState holds per-wallet state on the WASM side. It holds no
// mnemonic: createWallet hands the mnemonic to the page once, and the only
// copy the bridge keeps is exportCopy, sealed under the page's passphrase.
type walletState struct {
	seed        []byte
	identityKey ed25519.PrivateKey
	signer      *wallet.Signer
	accounts    map[string][]wallet.WalletAccount // chainID -> accounts

	// exportCopy is the mnemonic sealed under the exportPassphrase the page
	// passed to createWallet (wallet.SealMnemonic), read only by
	// exportIdentity; nil when the page passed none, and then exportIdentity
	// has nothing to return.
	exportCopy *wallet.SealedMnemonic
}

// createdWallet is createWallet's answer: the new wallet's handle and its
// mnemonic, handed to the page this once.
type createdWallet struct {
	Handle   int64  `json:"handle"`
	Mnemonic string `json:"mnemonic"`
}

// errNoExportCopy is exportIdentity's answer for a wallet created without an
// export passphrase.
var errNoExportCopy = errors.New("exportIdentity: the wallet was created without an export passphrase, so no copy of its mnemonic is kept")

// escrowState holds per-escrow state on the WASM side.
type escrowState struct {
	walletHandle int64
	manager      *escrow.EscrowManager
	lastInstance *escrow.EscrowInstance
}

func newJSBridge() *jsBridge {
	// The standalone plutus bridge has no swarm node: its registries and
	// verifiers keep their state in the page and reach no peer, as a
	// bridge with no transport did before. A networked browser node is
	// composed by the marketplace bridge, which shares one node across
	// minerva, plutus and mercury.
	dirCache := cache.NewDirectoryCache(nil)
	collusionDetector := witness.NewCollusionDetector()
	witnessReg := witness.NewWitnessRegistry(nil, dirCache)
	meshVerifier := witness.NewMeshVerifier(nil, witnessReg, collusionDetector)
	balanceVerifier := witness.NewBalanceVerifier(nil, witness.BalanceVerifierConfig{})
	broadcastSvc := witness.NewBroadcastService(nil, witnessReg)
	arbReg := arbitrator.NewArbitratorRegistry(nil, dirCache)
	witnessReg.StartReputation(func(pub ed25519.PublicKey) bool {
		p, ok := arbReg.Get(pub)
		return ok && p.Availability
	})
	repSvc := reputation.NewReputationService(nil, dirCache)

	return &jsBridge{
		wallets:      make(map[int64]*walletState),
		escrowMgrs:   make(map[int64]*escrowState),
		dirCache:     dirCache,
		witnessReg:   witnessReg,
		verifier:     meshVerifier,
		balanceVerif: balanceVerifier,
		broadcast:    broadcastSvc,
		arbRegistry:  arbReg,
		repService:   repSvc,
	}
}

// promiseWrapper wraps an async Go operation as a JS Promise.
func promiseWrapper(fn func() (interface{}, error)) js.Value {
	handler := js.FuncOf(func(this js.Value, args []js.Value) interface{} {
		resolve := args[0]
		reject := args[1]
		go func() {
			result, err := fn()
			if err != nil {
				reject.Invoke(js.Global().Get("Error").New(err.Error()))
				return
			}
			resolve.Invoke(toJSValue(result))
		}()
		return nil
	})
	return js.Global().Get("Promise").New(handler)
}

// createWallet creates a new wallet from config. Config may contain
// "mnemonic" to restore from existing, or will generate a new one, and
// "exportPassphrase", under which the bridge keeps the one sealed copy of the
// mnemonic that exportIdentity can hand back. The mnemonic is returned here,
// once, for the page to show for backup; the bridge keeps no other copy.
// Plutus.createWallet(config) -> '{"handle": N, "mnemonic": "..."}'
func (b *jsBridge) createWallet(this js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		var mnemonic, passphrase string
		if len(args) > 0 && !args[0].IsNull() && !args[0].IsUndefined() {
			if v := args[0].Get("mnemonic"); v.Type() == js.TypeString {
				mnemonic = v.String()
			}
			if v := args[0].Get("exportPassphrase"); v.Type() == js.TypeString {
				passphrase = v.String()
			}
		}
		created, err := b.newWallet(mnemonic, passphrase)
		if err != nil {
			return nil, fmt.Errorf("createWallet: %w", err)
		}
		b.publishState()
		return created, nil
	})
}

// newWallet derives a wallet from mnemonic (a fresh one when empty) and
// keeps its keys under a new handle, with the mnemonic sealed under
// passphrase when one is given. It returns the handle and the mnemonic.
func (b *jsBridge) newWallet(mnemonic, passphrase string) (createdWallet, error) {
	var err error
	if mnemonic == "" {
		mnemonic, err = wallet.GenerateMnemonic()
		if err != nil {
			return createdWallet{}, err
		}
	}

	seed, err := wallet.MnemonicToSeed(mnemonic, "")
	if err != nil {
		return createdWallet{}, err
	}

	identityKey, err := wallet.DeriveProtocolIdentity(seed)
	if err != nil {
		return createdWallet{}, err
	}

	var exportCopy *wallet.SealedMnemonic
	if passphrase != "" {
		exportCopy, err = wallet.SealMnemonic(mnemonic, []byte(passphrase))
		if err != nil {
			return createdWallet{}, err
		}
	}

	prcResolver := wallet.NewPRCResolver(nil, nil)
	signer := wallet.NewSigner(identityKey, prcResolver)

	handle := b.nextWalletHandle.Add(1)

	b.mu.Lock()
	b.wallets[handle] = &walletState{
		seed:        seed,
		identityKey: identityKey,
		signer:      signer,
		exportCopy:  exportCopy,
	}
	b.mu.Unlock()

	return createdWallet{Handle: handle, Mnemonic: mnemonic}, nil
}

// walletAddress returns the chain address for a wallet on a specific chain.
// Plutus.walletAddress(handle, chainID)        -> default account address
// Plutus.walletAddress(handle, chainID, 1)     -> account 1 address
func (b *jsBridge) walletAddress(this js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 2 {
			return nil, fmt.Errorf("walletAddress: requires handle and chainID")
		}
		handle := int64(args[0].Float())
		chainID := args[1].String()

		account := uint32(0)
		if len(args) > 2 && !args[2].IsUndefined() && !args[2].IsNull() {
			account = uint32(args[2].Float())
		}

		b.mu.RLock()
		ws, ok := b.wallets[handle]
		b.mu.RUnlock()
		if !ok {
			return nil, fmt.Errorf("walletAddress: unknown handle %d", handle)
		}

		// Derive chain-specific key based on chain ID and account index
		coinType := chainIDToCoinType(chainID)
		chainKey, err := wallet.DeriveChainKey(ws.seed, coinType, account)
		if err != nil {
			return nil, fmt.Errorf("walletAddress: %w", err)
		}

		return wallet.ChainAddress(chainKey), nil
	})
}

// createAccount creates a new named account for a chain on a wallet.
// Plutus.createAccount(handle, chainID, name) -> account object (JSON)
func (b *jsBridge) createAccount(this js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 3 {
			return nil, fmt.Errorf("createAccount: requires handle, chainID, and name")
		}
		handle := int64(args[0].Float())
		chainID := args[1].String()
		name := args[2].String()

		b.mu.RLock()
		ws, ok := b.wallets[handle]
		b.mu.RUnlock()
		if !ok {
			return nil, fmt.Errorf("createAccount: unknown handle %d", handle)
		}

		// Determine next account index for this chain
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
			return nil, fmt.Errorf("createAccount: %w", err)
		}

		addr := wallet.ChainAddress(chainKey)
		acct := wallet.WalletAccount{
			Index:     idx,
			Name:      name,
			ChainID:   chainID,
			Address:   addr,
			CreatedAt: time.Now(),
		}
		ws.accounts[chainID] = append(ws.accounts[chainID], acct)
		b.mu.Unlock()

		data, err := json.Marshal(acct)
		if err != nil {
			return nil, fmt.Errorf("createAccount: marshal: %w", err)
		}
		return string(data), nil
	})
}

// listAccounts returns all accounts for a chain on a wallet.
// Plutus.listAccounts(handle, chainID) -> array of account objects (JSON)
// If chainID is empty, returns accounts across all chains.
func (b *jsBridge) listAccounts(this js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 2 {
			return nil, fmt.Errorf("listAccounts: requires handle and chainID")
		}
		handle := int64(args[0].Float())
		chainID := args[1].String()

		b.mu.RLock()
		ws, ok := b.wallets[handle]
		b.mu.RUnlock()
		if !ok {
			return nil, fmt.Errorf("listAccounts: unknown handle %d", handle)
		}

		b.mu.RLock()
		var result []wallet.WalletAccount
		if chainID != "" {
			if ws.accounts != nil {
				result = make([]wallet.WalletAccount, len(ws.accounts[chainID]))
				copy(result, ws.accounts[chainID])
			}
		} else {
			if ws.accounts != nil {
				for _, accts := range ws.accounts {
					result = append(result, accts...)
				}
			}
		}
		b.mu.RUnlock()

		if result == nil {
			result = []wallet.WalletAccount{}
		}

		data, err := json.Marshal(result)
		if err != nil {
			return nil, fmt.Errorf("listAccounts: marshal: %w", err)
		}
		return string(data), nil
	})
}

// exportIdentity is the one way to read a wallet's mnemonic back from the
// bridge, and the page calls it only after its own user-confirmation step.
// It opens the copy sealed under the exportPassphrase given to createWallet,
// so only that passphrase gets the mnemonic: a wrong one, or a wallet created
// without one, gets an error and no part of it.
// Plutus.exportIdentity(handle, passphrase) -> mnemonic
func (b *jsBridge) exportIdentity(this js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 2 || args[1].Type() != js.TypeString {
			return nil, fmt.Errorf("exportIdentity: requires handle and passphrase")
		}
		return b.exportMnemonic(int64(args[0].Float()), args[1].String())
	})
}

// exportMnemonic opens handle's sealed mnemonic with passphrase.
func (b *jsBridge) exportMnemonic(handle int64, passphrase string) (string, error) {
	b.mu.RLock()
	ws, ok := b.wallets[handle]
	b.mu.RUnlock()
	if !ok {
		return "", fmt.Errorf("exportIdentity: unknown handle %d", handle)
	}
	if ws.exportCopy == nil {
		return "", errNoExportCopy
	}
	mnemonic, err := ws.exportCopy.Open([]byte(passphrase))
	if err != nil {
		return "", fmt.Errorf("exportIdentity: %w", err)
	}
	return mnemonic, nil
}

// createEscrow creates an escrow manager bound to a wallet.
// Plutus.createEscrow(walletHandle, params) -> escrowHandle
func (b *jsBridge) createEscrow(this js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 2 {
			return nil, fmt.Errorf("createEscrow: requires walletHandle and params")
		}
		walletHandle := int64(args[0].Float())

		b.mu.RLock()
		_, ok := b.wallets[walletHandle]
		b.mu.RUnlock()
		if !ok {
			return nil, fmt.Errorf("createEscrow: unknown wallet handle %d", walletHandle)
		}

		// Create an escrow manager using a bridge adapter resolver and verifier
		bridgeVerifier := &wasmMeshVerifier{bridge: b}
		bridgeWallet := &wasmWallet{bridge: b, walletHandle: walletHandle}
		bridgeAdapters := &wasmAdapterResolver{}

		mgr := escrow.NewEscrowManager(bridgeAdapters, bridgeWallet, bridgeVerifier,
			escrow.WithFeeCalculator(&wasmFeeCalculator{}),
		)

		handle := b.nextEscrowHandle.Add(1)

		b.mu.Lock()
		b.escrowMgrs[handle] = &escrowState{
			walletHandle: walletHandle,
			manager:      mgr,
		}
		b.mu.Unlock()

		return handle, nil
	})
}
