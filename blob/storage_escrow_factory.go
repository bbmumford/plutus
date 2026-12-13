/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package blob

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/bbmumford/diststore/onchain"
)

// StorageEscrowFactoryClient drives one chain's PlutusStorageEscrowFactory:
// the seller's side authorises it and has it create and fund escrows, and a
// replicator's side checks an awarded address against it before bonding.
// It sends and reads through a StorageEscrowClient on the same chain, so it
// signs with that client's key: Sender must be that key's address, since
// the factory derives each escrow's address from its caller.
type StorageEscrowFactoryClient struct {
	escrow  *StorageEscrowClient
	factory string
	token   string
	sender  string

	// CreateEscrow polls the factory every pollEvery, for at most
	// confirmWithin, until it records the new escrow.
	pollEvery     time.Duration
	confirmWithin time.Duration
}

// Defaults for waiting on a createPin: a witness's answer means the
// transaction was submitted, not that it was included or did not revert.
const (
	defaultCreatePoll    = 5 * time.Second
	defaultCreateConfirm = 3 * time.Minute
)

// StorageEscrowFactoryConfig names the factory, the token it is bound to
// and the sending address.
type StorageEscrowFactoryConfig struct {
	Factory string
	Token   string
	Sender  string
}

// NewStorageEscrowFactoryClient checks cfg's addresses and binds them to
// escrow's signing and call plumbing.
func NewStorageEscrowFactoryClient(escrow *StorageEscrowClient, cfg StorageEscrowFactoryConfig) (*StorageEscrowFactoryClient, error) {
	if escrow == nil {
		return nil, errors.New("plutus/blob: factory client needs an escrow client")
	}
	for name, a := range map[string]string{"Factory": cfg.Factory, "Token": cfg.Token, "Sender": cfg.Sender} {
		if !isHexAddress(a) {
			return nil, fmt.Errorf("plutus/blob: factory client %s %q is not an address", name, a)
		}
	}
	return &StorageEscrowFactoryClient{escrow: escrow, factory: cfg.Factory, token: cfg.Token, sender: cfg.Sender,
		pollEvery: defaultCreatePoll, confirmWithin: defaultCreateConfirm}, nil
}

var (
	_ onchain.EscrowFactory  = (*StorageEscrowFactoryClient)(nil)
	_ onchain.EscrowVerifier = (*StorageEscrowFactoryClient)(nil)
)

// termsWords ABI-encodes the factory's PinTerms tuple for p.
func termsWords(p onchain.CreateEscrowParams) ([]byte, error) {
	if !isHexAddress(p.Replicator) {
		return nil, fmt.Errorf("plutus/blob: replicator payout %q is not an address", p.Replicator)
	}
	if p.FeePerReplicator == nil || p.FeePerReplicator.Sign() <= 0 {
		return nil, errors.New("plutus/blob: fee must be positive")
	}
	if p.ContentRoot == ([32]byte{}) || p.ContentSize == 0 {
		return nil, errors.New("plutus/blob: the escrow commits a content root and size, both required")
	}
	cid := CIDHashForString(p.CID)
	out := addressWord(p.Replicator)
	out = append(out, cid[:]...)
	out = append(out, uintWord(big.NewInt(int64(p.Duration/time.Second)))...)
	out = append(out, uintWord(big.NewInt(int64(p.ReplicationFactor)))...)
	out = append(out, uintWord(p.FeePerReplicator)...)
	out = append(out, uintWord(big.NewInt(p.BondDeadline.Unix()))...)
	out = append(out, p.ContentRoot[:]...)
	return append(out, uintWord(new(big.Int).SetUint64(p.ContentSize))...), nil
}

// EncodeCreatePin returns createPin(salt, terms) calldata.
func EncodeCreatePin(p onchain.CreateEscrowParams) ([]byte, error) {
	terms, err := termsWords(p)
	if err != nil {
		return nil, err
	}
	out := append(append([]byte(nil), selCreatePin...), p.Salt[:]...)
	return append(out, terms...), nil
}

// AuthoriseFactory approves the factory to take amount of the seller's
// token: one approval covers every escrow of an award.
func (f *StorageEscrowFactoryClient) AuthoriseFactory(ctx context.Context, amount *big.Int) (string, error) {
	if amount == nil || amount.Sign() <= 0 {
		return "", errors.New("plutus/blob: authorisation must be positive")
	}
	return f.escrow.sendTx(ctx, f.token, EncodeApprove(f.factory, amount), f.escrow.gasApprove, new(big.Int))
}

// CreateEscrow reads the address the factory will deploy the escrow at
// (predictEscrow, for this sender), sends createPin, and returns that address
// only once the factory records it as its escrow (isEscrow): the factory
// reverts unless the escrow lands exactly there, and a createPin that reverts
// or is never included leaves isEscrow false, so the seller never awards an
// escrow that does not exist.
func (f *StorageEscrowFactoryClient) CreateEscrow(ctx context.Context, p onchain.CreateEscrowParams) (string, error) {
	terms, err := termsWords(p)
	if err != nil {
		return "", err
	}
	if f.escrow.call == nil {
		return "", ErrNoCaller
	}
	q := append(append(append([]byte(nil), selPredictEscrow...), addressWord(f.sender)...), p.Salt[:]...)
	out, err := f.escrow.call(ctx, f.factory, append(q, terms...))
	if err != nil {
		return "", fmt.Errorf("plutus/blob: predictEscrow: %w", err)
	}
	if len(out) < 32 {
		return "", errors.New("plutus/blob: predictEscrow returned no address")
	}
	var w [32]byte
	copy(w[:], out[:32])
	addr := wordAddress(w)
	data, _ := EncodeCreatePin(p)
	if _, err := f.escrow.sendTx(ctx, f.factory, data, f.escrow.gasCreatePin, new(big.Int)); err != nil {
		return "", fmt.Errorf("plutus/blob: createPin: %w", err)
	}
	wait, cancel := context.WithTimeout(ctx, f.confirmWithin)
	defer cancel()
	tick := time.NewTicker(f.pollEvery)
	defer tick.Stop()
	for {
		made, err := f.isEscrow(wait, addr)
		if err == nil && made {
			return addr, nil
		}
		select {
		case <-wait.Done():
			return "", fmt.Errorf("plutus/blob: escrow %s not created within %s (last read: %v)", addr, f.confirmWithin, err)
		case <-tick.C:
		}
	}
}

// isEscrow reads the factory's record of addr.
func (f *StorageEscrowFactoryClient) isEscrow(ctx context.Context, addr string) (bool, error) {
	out, err := f.escrow.call(ctx, f.factory, append(append([]byte(nil), selIsEscrow...), addressWord(addr)...))
	if err != nil {
		return false, fmt.Errorf("plutus/blob: isEscrow: %w", err)
	}
	return len(out) >= 32 && new(big.Int).SetBytes(out[:32]).Cmp(big.NewInt(1)) == 0, nil
}

// Bonded reports whether the escrow at addr is Active (its replicator has
// bonded): status() reads 1.
func (f *StorageEscrowFactoryClient) Bonded(ctx context.Context, addr string) (bool, error) {
	if f.escrow.call == nil {
		return false, ErrNoCaller
	}
	w, err := f.escrow.readWord(ctx, addr, selStatus)
	if err != nil {
		return false, err
	}
	return new(big.Int).SetBytes(w[:]).Cmp(big.NewInt(1)) == 0, nil
}

// VerifyEscrow checks that addr is an escrow this factory created and that
// its replicator, CID, fee, duration, committed content root and size, and
// token are want's and the factory's: a replicator approves an awarded
// address to take its bond, so a contract any seller deployed itself must
// never pass, and it holds content to answer challenges on that root only.
func (f *StorageEscrowFactoryClient) VerifyEscrow(ctx context.Context, addr string, want onchain.CreateEscrowParams) error {
	if !isHexAddress(addr) {
		return fmt.Errorf("plutus/blob: invalid escrow address %q", addr)
	}
	if f.escrow.call == nil {
		return ErrNoCaller
	}
	made, err := f.isEscrow(ctx, addr)
	if err != nil {
		return err
	}
	if !made {
		return fmt.Errorf("plutus/blob: %s is not an escrow of factory %s", addr, f.factory)
	}
	cid := CIDHashForString(want.CID)
	checks := []struct {
		name string
		sel  []byte
		want []byte
	}{
		{"replicator", selReplicator, addressWord(want.Replicator)},
		{"cidHash", selCIDHash, cid[:]},
		{"totalFee", selTotalFee, uintWord(want.FeePerReplicator)},
		{"duration", selDuration, uintWord(big.NewInt(int64(want.Duration / time.Second)))},
		{"token", selToken, addressWord(f.token)},
		{"contentRoot", selContentRoot, want.ContentRoot[:]},
		{"contentSize", selContentSize, uintWord(new(big.Int).SetUint64(want.ContentSize))},
	}
	for _, c := range checks {
		got, err := f.escrow.readWord(ctx, addr, c.sel)
		if err != nil {
			return fmt.Errorf("plutus/blob: read %s: %w", c.name, err)
		}
		if !bytes.Equal(got[:], c.want) {
			return fmt.Errorf("plutus/blob: escrow %s has %s %x, want %x", addr, c.name, got, c.want)
		}
	}
	return nil
}
