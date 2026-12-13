// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package plutus

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"

	"github.com/bbmumford/plutus/adapter/evm"
	"github.com/bbmumford/plutus/blob"
	"github.com/bbmumford/plutus/evmsign"
	"github.com/bbmumford/plutus/wallet"
)

// RelayEscrowContracts names a chain's storage escrow factory and the token
// it is bound to, and the operator's ceiling on the gas price this node pays
// there (wei): a price read above it refuses the transaction.
type RelayEscrowContracts struct {
	Factory        string
	Token          string
	MaxGasPriceWei *big.Int
}

// ErrGasPriceAboveCeiling: the agreed gas price is over the operator's
// ceiling for the chain, so nothing is sent.
var ErrGasPriceAboveCeiling = errors.New("plutus: the chain's gas price is above the operator's ceiling")

// RelayStorageEscrow is chainID's storage escrow client and its factory
// client, built so this node needs no chain RPC of its own: reads go to
// registered broadcast witnesses over the relay (the BroadcastService as the
// EVM client's transport), and every transaction is signed with this
// wallet's key for the chain (the key ChainAddress derives, so the sender is
// the wallet's chain address) and sent through BroadcastTx. Every read the
// client acts on is agreed by two witnesses (BroadcastService.SendRPC): an
// eth_call names the block both witnesses have reached (the lower of their
// heads) and needs byte-equal answers; the gas price is the lower of their
// two answers and is refused above c.MaxGasPriceWei, which is required; the
// nonce is the wallet's own counter (relayNonce). Chains outside the EVM
// chain list are refused, and an SDK with no wallet mnemonic derives no key,
// so it builds nothing.
func (s *PlutusSDK) RelayStorageEscrow(chainID string, c RelayEscrowContracts) (*blob.StorageEscrowClient, *blob.StorageEscrowFactoryClient, error) {
	if s.BroadcastService == nil {
		return nil, nil, errors.New("plutus: relayed escrow needs the broadcast service")
	}
	if c.MaxGasPriceWei == nil || c.MaxGasPriceWei.Sign() <= 0 {
		return nil, nil, fmt.Errorf("plutus: relayed escrow on %q needs the operator's gas price ceiling", chainID)
	}
	ceiling := new(big.Int).Set(c.MaxGasPriceWei)
	chains, err := evm.LoadChains("")
	if err != nil {
		return nil, nil, fmt.Errorf("plutus: chain list: %w", err)
	}
	spec, ok := evm.ChainByName(chains, strings.ToLower(chainID))
	if !ok || spec.ID == 0 {
		return nil, nil, fmt.Errorf("plutus: %q is not an EVM chain this wallet signs for", chainID)
	}
	key, sender, err := s.chainSigningKey(chainID)
	if err != nil {
		return nil, nil, err
	}
	reader, err := evm.NewEVMClient(s.BroadcastService, chainID)
	if err != nil {
		return nil, nil, err
	}
	nonces := s.relayNonceFor(chainID, sender, func(ctx context.Context) (uint64, error) {
		head, err := reader.BlockNumber(ctx)
		if err != nil {
			return 0, err
		}
		return reader.TransactionCountAt(ctx, sender, head)
	})
	client, err := blob.NewStorageEscrowClient(blob.StorageEscrowClientConfig{
		ChainID:     chainID,
		EVMChainID:  spec.ID,
		Signer:      nonceReleasingSigner{signer: keySigner{key: key}, nonces: nonces},
		Broadcaster: nonceReleasingBroadcaster{broadcaster: s.BroadcastService, nonces: nonces},
		NonceFn:     nonces.take,
		GasPriceFn: func(ctx context.Context) (*big.Int, error) {
			price, err := reader.GasPrice(ctx)
			if err != nil {
				return nil, err
			}
			if price.Cmp(ceiling) > 0 {
				return nil, fmt.Errorf("%w: %s > %s wei on %s", ErrGasPriceAboveCeiling, price, ceiling, chainID)
			}
			return price, nil
		},
		Call: func(ctx context.Context, to string, data []byte) ([]byte, error) {
			head, err := reader.BlockNumber(ctx)
			if err != nil {
				return nil, err
			}
			return reader.Call(ctx, to, data, evm.BlockTag(head))
		},
	})
	if err != nil {
		return nil, nil, err
	}
	factory, err := blob.NewStorageEscrowFactoryClient(client, blob.StorageEscrowFactoryConfig{
		Factory: c.Factory, Token: c.Token, Sender: sender,
	})
	if err != nil {
		return nil, nil, err
	}
	return client, factory, nil
}

// chainSigningKey is the wallet's secp256k1 key for chainID, derived as
// ChainAddress derives it, and that key's address.
func (s *PlutusSDK) chainSigningKey(chainID string) ([]byte, string, error) {
	seed, err := wallet.MnemonicToSeed(s.Mnemonic, "")
	if err != nil {
		return nil, "", err
	}
	k, err := wallet.DeriveChainKey(seed, chainIDToCoinType(chainID), 0)
	if err != nil {
		return nil, "", err
	}
	return k.D.FillBytes(make([]byte, 32)), wallet.ChainAddress(k), nil
}

// keySigner signs EIP-155 legacy transactions with one secp256k1 key.
type keySigner struct{ key []byte }

func (k keySigner) SignLegacyTx(_ context.Context, tx evmsign.LegacyTx) ([]byte, error) {
	return evmsign.SignLegacyTxEIP155(tx, k.key)
}

// relayNonce is the wallet's own nonce counter for one sender on one chain.
// It is seeded from the sender's confirmed nonce at a named block, which two
// witnesses must answer alike (seed), then advanced locally for each
// transaction signed; it never reads a pending pool, which one witness's
// node reports alone. A failed signature or broadcast drops the seed, so
// the next transaction reseeds from the chain instead of leaving a gap.
type relayNonce struct {
	seed   func(ctx context.Context) (uint64, error)
	mu     sync.Mutex
	next   uint64
	seeded bool
}

// take returns the next nonce to sign with and advances the counter.
func (n *relayNonce) take(ctx context.Context) (uint64, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.seeded {
		v, err := n.seed(ctx)
		if err != nil {
			return 0, err
		}
		n.next, n.seeded = v, true
	}
	v := n.next
	n.next++
	return v, nil
}

// reset drops the seed after a transaction that took a nonce was not sent.
func (n *relayNonce) reset() {
	n.mu.Lock()
	n.seeded = false
	n.mu.Unlock()
}

// relayNonceFor returns the SDK's counter for sender on chainID, creating it
// with seed on first use.
func (s *PlutusSDK) relayNonceFor(chainID, sender string, seed func(ctx context.Context) (uint64, error)) *relayNonce {
	s.relayNoncesMu.Lock()
	defer s.relayNoncesMu.Unlock()
	if s.relayNonces == nil {
		s.relayNonces = make(map[string]*relayNonce)
	}
	k := chainID + "|" + strings.ToLower(sender)
	n, ok := s.relayNonces[k]
	if !ok {
		n = &relayNonce{seed: seed}
		s.relayNonces[k] = n
	}
	return n
}

// nonceReleasingSigner resets nonces when a signature fails.
type nonceReleasingSigner struct {
	signer blob.TxSigner
	nonces *relayNonce
}

func (s nonceReleasingSigner) SignLegacyTx(ctx context.Context, tx evmsign.LegacyTx) ([]byte, error) {
	signed, err := s.signer.SignLegacyTx(ctx, tx)
	if err != nil {
		s.nonces.reset()
	}
	return signed, err
}

// nonceReleasingBroadcaster resets nonces when a broadcast fails.
type nonceReleasingBroadcaster struct {
	broadcaster blob.TxBroadcaster
	nonces      *relayNonce
}

func (b nonceReleasingBroadcaster) BroadcastTx(ctx context.Context, chainID string, signed []byte) (string, error) {
	hash, err := b.broadcaster.BroadcastTx(ctx, chainID, signed)
	if err != nil {
		b.nonces.reset()
	}
	return hash, err
}
