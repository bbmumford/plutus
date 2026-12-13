/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package blob

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"sync"
	"testing"

	"github.com/bbmumford/plutus/evmsign"
)

// fakeSigner records calls and returns a deterministic signed-blob.
type fakeSigner struct {
	mu     sync.Mutex
	called []evmsign.LegacyTx
	out    []byte
	err    error
}

func (f *fakeSigner) SignLegacyTx(_ context.Context, tx evmsign.LegacyTx) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.called = append(f.called, tx)
	if f.err != nil {
		return nil, f.err
	}
	if f.out != nil {
		return f.out, nil
	}
	return []byte{0x01, 0x02, 0x03}, nil
}

// fakeBroadcaster records (chainID, signedTx) and returns a canned hash.
type fakeBroadcaster struct {
	mu       sync.Mutex
	chainIDs []string
	txs      [][]byte
	hashOut  string
	err      error
}

func (f *fakeBroadcaster) BroadcastTx(_ context.Context, chainID string, signedTx []byte) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.chainIDs = append(f.chainIDs, chainID)
	f.txs = append(f.txs, append([]byte(nil), signedTx...))
	if f.err != nil {
		return "", f.err
	}
	if f.hashOut != "" {
		return f.hashOut, nil
	}
	return "0xdeadbeef", nil
}

func newTestClient(t *testing.T, signer *fakeSigner, bc *fakeBroadcaster, reg EscrowRegistry) *StorageEscrowClient {
	t.Helper()
	c, err := NewStorageEscrowClient(StorageEscrowClientConfig{
		ChainID:     "polygon",
		EVMChainID:  137,
		Signer:      signer,
		Broadcaster: bc,
		NonceFn: func(context.Context) (uint64, error) {
			return 42, nil
		},
		GasPriceFn: func(context.Context) (*big.Int, error) {
			return big.NewInt(30_000_000_000), nil
		},
		Registry: reg,
	})
	if err != nil {
		t.Fatalf("NewStorageEscrowClient: %v", err)
	}
	return c
}

func TestOpenChallengeAt_EndToEnd(t *testing.T) {
	t.Parallel()
	sgn := &fakeSigner{out: []byte{0xAA, 0xBB}}
	bc := &fakeBroadcaster{hashOut: "0x1234"}
	c := newTestClient(t, sgn, bc, NoopRegistry{})

	hash, err := c.OpenChallengeAt(context.Background(), "0xcA11bde05977b3631167028862bE2a173976CA11")
	if err != nil {
		t.Fatalf("OpenChallengeAt: %v", err)
	}
	if hash != "0x1234" {
		t.Errorf("hash: got %s, want 0x1234", hash)
	}
	if got := len(sgn.called); got != 1 {
		t.Fatalf("signer calls: got %d, want 1", got)
	}
	tx := sgn.called[0]
	if tx.Nonce != 42 {
		t.Errorf("nonce: %d", tx.Nonce)
	}
	if tx.EVMChainID != 137 {
		t.Errorf("chainID: %d", tx.EVMChainID)
	}
	// Calldata should be our encoder's output byte-for-byte.
	if !bytes.Equal(tx.Data, EncodeOpenChallenge()) {
		t.Errorf("calldata mismatch:\n got: %s", hex.EncodeToString(tx.Data))
	}
	if !strings.EqualFold(tx.To, "0xcA11bde05977b3631167028862bE2a173976CA11") {
		t.Errorf("To: %s", tx.To)
	}
}

func TestOpenChallenge_MissingRegistryEntry(t *testing.T) {
	t.Parallel()
	sgn := &fakeSigner{}
	bc := &fakeBroadcaster{}
	c := newTestClient(t, sgn, bc, NoopRegistry{})
	var cid [32]byte
	_, err := c.OpenChallenge(context.Background(), cid)
	if !errors.Is(err, ErrNoEscrowForCID) {
		t.Fatalf("err: %v, want ErrNoEscrowForCID", err)
	}
	if len(sgn.called) != 0 {
		t.Errorf("signer should not have been called")
	}
}

func TestOpenChallenge_WithRegistry(t *testing.T) {
	t.Parallel()
	sgn := &fakeSigner{}
	bc := &fakeBroadcaster{hashOut: "0xfeed"}
	reg := NewMemoryRegistry()
	var cid [32]byte
	for i := range cid {
		cid[i] = byte(i)
	}
	reg.Set(cid, "0x000102030405060708090a0b0c0d0e0f10111213")
	c := newTestClient(t, sgn, bc, reg)

	_, err := c.OpenChallenge(context.Background(), cid)
	if err != nil {
		t.Fatalf("OpenChallenge: %v", err)
	}
	if len(sgn.called) != 1 {
		t.Fatalf("signer calls: %d", len(sgn.called))
	}
	if sgn.called[0].To != "0x000102030405060708090a0b0c0d0e0f10111213" {
		t.Errorf("To: %s", sgn.called[0].To)
	}
}

func TestExpireChallengeAt_CalldataOnly(t *testing.T) {
	t.Parallel()
	sgn := &fakeSigner{}
	bc := &fakeBroadcaster{hashOut: "0x5678"}
	c := newTestClient(t, sgn, bc, NoopRegistry{})

	hash, err := c.ExpireChallengeAt(context.Background(),
		"0x0000000000000000000000000000000000000001")
	if err != nil {
		t.Fatalf("ExpireChallengeAt: %v", err)
	}
	if hash != "0x5678" {
		t.Errorf("hash: %s", hash)
	}
	if len(sgn.called) != 1 {
		t.Fatalf("signer calls: %d", len(sgn.called))
	}
	if !bytes.Equal(sgn.called[0].Data, EncodeExpireChallenge()) {
		t.Errorf("calldata: %s", hex.EncodeToString(sgn.called[0].Data))
	}
}

func TestWithdrawBondFrom_Calldata(t *testing.T) {
	t.Parallel()
	sgn := &fakeSigner{}
	bc := &fakeBroadcaster{hashOut: "0xdef"}
	c := newTestClient(t, sgn, bc, NoopRegistry{})
	hash, err := c.WithdrawBondFrom(context.Background(),
		"0x0000000000000000000000000000000000000002")
	if err != nil {
		t.Fatalf("WithdrawBondFrom: %v", err)
	}
	if hash != "0xdef" {
		t.Errorf("hash: %s", hash)
	}
	if !bytes.Equal(sgn.called[0].Data, EncodeWithdrawBond()) {
		t.Errorf("calldata: %s", hex.EncodeToString(sgn.called[0].Data))
	}
}

func TestSendTx_MissingSignerReturnsErrNoSigner(t *testing.T) {
	t.Parallel()
	c, err := NewStorageEscrowClient(StorageEscrowClientConfig{
		ChainID:    "polygon",
		EVMChainID: 137,
	})
	if err != nil {
		t.Fatalf("NewStorageEscrowClient: %v", err)
	}
	_, err = c.ExpireChallengeAt(context.Background(),
		"0x0000000000000000000000000000000000000001")
	if !errors.Is(err, ErrNoSigner) {
		t.Errorf("err: %v, want ErrNoSigner", err)
	}
}

func TestSendTx_InvalidAddress(t *testing.T) {
	t.Parallel()
	sgn := &fakeSigner{}
	bc := &fakeBroadcaster{}
	c := newTestClient(t, sgn, bc, NoopRegistry{})
	_, err := c.ExpireChallengeAt(context.Background(), "not-an-address")
	if err == nil {
		t.Fatalf("expected invalid-address error")
	}
	if !strings.Contains(err.Error(), "invalid") {
		t.Errorf("err: %v", err)
	}
}

func TestSendTx_NonceFnError(t *testing.T) {
	t.Parallel()
	sgn := &fakeSigner{}
	bc := &fakeBroadcaster{}
	nonceErr := errors.New("rpc down")
	c, err := NewStorageEscrowClient(StorageEscrowClientConfig{
		ChainID:     "polygon",
		EVMChainID:  137,
		Signer:      sgn,
		Broadcaster: bc,
		NonceFn:     func(context.Context) (uint64, error) { return 0, nonceErr },
		GasPriceFn:  func(context.Context) (*big.Int, error) { return big.NewInt(1), nil },
	})
	if err != nil {
		t.Fatalf("NewStorageEscrowClient: %v", err)
	}
	_, err = c.ExpireChallengeAt(context.Background(),
		"0x0000000000000000000000000000000000000001")
	if err == nil || !strings.Contains(err.Error(), "nonce lookup") {
		t.Errorf("err: %v", err)
	}
}

func TestIsBenignChallengeExpireRevert(t *testing.T) {
	t.Parallel()
	cases := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New("execution reverted: ChallengeWindowNotExpired()"), true},
		{errors.New("execution reverted: NoOpenChallenge()"), true},
		{errors.New("execution reverted: OnlyReplicator()"), false},
		{errors.New("nonce too low"), false},
	}
	for _, tc := range cases {
		got := IsBenignChallengeExpireRevert(tc.err)
		if got != tc.want {
			t.Errorf("IsBenignChallengeExpireRevert(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}
