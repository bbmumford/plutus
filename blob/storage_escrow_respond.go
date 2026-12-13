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

// StorageChallenge is an escrow's open storage challenge, as its public
// currentChallenge() getter returns it.
type StorageChallenge struct {
	Challenger string
	SeedBlock  uint64
	OpenedAt   time.Time
}

// ChallengeLeaf is the escrow's challengeLeaf(): Ready once the seed block is
// mined and its hash readable, Index the challenged leaf, Stale once the seed
// block's hash has left the EVM's 256-block horizon (a reseed moves it).
type ChallengeLeaf struct {
	Ready bool
	Index uint64
	Stale bool
}

// ErrChallengeUnanswerable: the content offered is not the file the escrow
// committed to (another root or size), so no answer from it can verify. The
// caller reports it; nothing is sent.
var ErrChallengeUnanswerable = errors.New("plutus/blob: the held content is not the file the escrow committed to")

// ErrChallengeWindowClosed: the open challenge is past its response window;
// the escrow refuses a response, so nothing is sent.
var ErrChallengeWindowClosed = errors.New("plutus/blob: the open challenge's response window has closed")

// ErrChallengeLeafNotReady: the challenged leaf was not readable within the
// answer's wait; the next run tries again inside the response window.
var ErrChallengeLeafNotReady = errors.New("plutus/blob: the challenged leaf is not ready yet")

// How long AnswerChallengeAt waits for the challenged leaf (the seed block,
// or after a reseed the next one, to be mined), and how often it reads.
var (
	leafWaitWithin = 3 * time.Minute
	leafPollEvery  = 5 * time.Second
)

var selCurrentChallenge = mustKeccakSelector("currentChallenge()")

// ChallengeAt reads the escrow's current challenge; open is false when none
// is outstanding.
func (c *StorageEscrowClient) ChallengeAt(ctx context.Context, escrowAddress string) (ch StorageChallenge, open bool, err error) {
	out, err := c.readWords(ctx, escrowAddress, selCurrentChallenge, 4, "currentChallenge")
	if err != nil {
		return StorageChallenge{}, false, err
	}
	var w [32]byte
	copy(w[:], out[:32])
	ch.Challenger = wordAddress(w)
	ch.SeedBlock = new(big.Int).SetBytes(out[32:64]).Uint64()
	ch.OpenedAt = time.Unix(new(big.Int).SetBytes(out[64:96]).Int64(), 0)
	return ch, new(big.Int).SetBytes(out[96:128]).Sign() != 0, nil
}

// ChallengeLeafAt reads the escrow's challengeLeaf().
func (c *StorageEscrowClient) ChallengeLeafAt(ctx context.Context, escrowAddress string) (ChallengeLeaf, error) {
	out, err := c.readWords(ctx, escrowAddress, selChallengeLeaf, 3, "challengeLeaf")
	if err != nil {
		return ChallengeLeaf{}, err
	}
	return ChallengeLeaf{
		Ready: new(big.Int).SetBytes(out[:32]).Sign() != 0,
		Index: new(big.Int).SetBytes(out[32:64]).Uint64(),
		Stale: new(big.Int).SetBytes(out[64:96]).Sign() != 0,
	}, nil
}

// readWords eth_calls a no-argument getter and checks it returned n words.
func (c *StorageEscrowClient) readWords(ctx context.Context, to string, selector []byte, n int, name string) ([]byte, error) {
	if c.call == nil {
		return nil, ErrNoCaller
	}
	if !isHexAddress(to) {
		return nil, fmt.Errorf("plutus/blob: invalid escrow address %q", to)
	}
	out, err := c.call(ctx, to, append([]byte(nil), selector...))
	if err != nil {
		return nil, fmt.Errorf("plutus/blob: read %s: %w", name, err)
	}
	if len(out) < n*32 {
		return nil, fmt.Errorf("plutus/blob: %s returned %d bytes, want %d", name, len(out), n*32)
	}
	return out, nil
}

// AnswerChallengeAt answers the escrow's open challenge from content, the
// file the replicator holds for it. Nothing is sent when no challenge is open
// ("" and no error), when the window has closed, or when content is not the
// file the escrow committed to (its root and size). It waits up to
// leafWaitWithin for the challenged leaf, sending reseedChallenge() once when
// the seed block's hash has left the horizon, then responds with that leaf
// and its Merkle path.
func (c *StorageEscrowClient) AnswerChallengeAt(ctx context.Context, escrowAddress string, content []byte) (string, error) {
	ch, open, err := c.ChallengeAt(ctx, escrowAddress)
	if err != nil || !open {
		return "", err
	}
	if time.Since(ch.OpenedAt) > ProofWindow() {
		return "", ErrChallengeWindowClosed
	}
	root, err := onchain.ContentRoot(content)
	if err != nil {
		return "", errors.Join(ErrChallengeUnanswerable, err)
	}
	committed, err := c.readWord(ctx, escrowAddress, selContentRoot)
	if err != nil {
		return "", fmt.Errorf("plutus/blob: read contentRoot: %w", err)
	}
	size, err := c.readWord(ctx, escrowAddress, selContentSize)
	if err != nil {
		return "", fmt.Errorf("plutus/blob: read contentSize: %w", err)
	}
	if !bytes.Equal(committed[:], root[:]) || new(big.Int).SetBytes(size[:]).Cmp(big.NewInt(int64(len(content)))) != 0 {
		return "", ErrChallengeUnanswerable
	}
	leaf, err := c.awaitLeaf(ctx, escrowAddress)
	if err != nil {
		return "", err
	}
	piece, path, err := onchain.ContentProof(content, int(leaf.Index))
	if err != nil {
		return "", err
	}
	return c.RespondAt(ctx, escrowAddress, leaf.Index, piece, path)
}

// awaitLeaf reads challengeLeaf() until it is ready, reseeding once when it
// reads stale, for at most leafWaitWithin.
func (c *StorageEscrowClient) awaitLeaf(ctx context.Context, escrowAddress string) (ChallengeLeaf, error) {
	wait, cancel := context.WithTimeout(ctx, leafWaitWithin)
	defer cancel()
	reseeded := false
	for {
		leaf, err := c.ChallengeLeafAt(wait, escrowAddress)
		switch {
		case err != nil && wait.Err() != nil:
			return ChallengeLeaf{}, ErrChallengeLeafNotReady
		case err != nil:
			return ChallengeLeaf{}, err
		case leaf.Ready:
			return leaf, nil
		case leaf.Stale && !reseeded:
			if _, err := c.ReseedChallengeAt(wait, escrowAddress); err != nil {
				return ChallengeLeaf{}, fmt.Errorf("plutus/blob: reseed challenge: %w", err)
			}
			reseeded = true
		}
		select {
		case <-wait.Done():
			return ChallengeLeaf{}, ErrChallengeLeafNotReady
		case <-time.After(leafPollEvery):
		}
	}
}
