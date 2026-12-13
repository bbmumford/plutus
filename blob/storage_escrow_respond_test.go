/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package blob

import (
	"bytes"
	"context"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/bbmumford/diststore/onchain"
)

const respondEscrow = "0x00000000000000000000000000000000000000c1"

// heldFile is a five-leaf file whose last leaf is short.
func heldFile() []byte {
	b := make([]byte, 4*onchain.ContentLeafSize+100)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

func flagWord(on bool) []byte {
	w := make([]byte, 32)
	if on {
		w[31] = 1
	}
	return w
}

// challengeWords is currentChallenge()'s ABI result.
func challengeWords(challenger string, seedBlock uint64, openedAt time.Time, open bool) []byte {
	out := append([]byte(nil), addressWord(challenger)...)
	out = append(out, uintWord(new(big.Int).SetUint64(seedBlock))...)
	out = append(out, uintWord(big.NewInt(openedAt.Unix()))...)
	return append(out, flagWord(open)...)
}

// leafWords is challengeLeaf()'s ABI result.
func leafWords(ready bool, index uint64, stale bool) []byte {
	out := append(flagWord(ready), uintWord(new(big.Int).SetUint64(index))...)
	return append(out, flagWord(stale)...)
}

// newRespondRig serves an escrow committed to file with an open (or closed)
// challenge and the given leaf state.
func newRespondRig(t *testing.T, file []byte, challenge, leaf []byte) (*StorageEscrowClient, *fakeSigner, *fakeChain) {
	t.Helper()
	sgn, chain := &fakeSigner{}, &fakeChain{}
	c := newTestClient(t, sgn, &fakeBroadcaster{}, NoopRegistry{})
	c.call = chain.call
	root, _ := onchain.ContentRoot(file)
	chain.set(respondEscrow, selCurrentChallenge, challenge)
	chain.set(respondEscrow, selContentRoot, root[:])
	chain.set(respondEscrow, selContentSize, uintWord(big.NewInt(int64(len(file)))))
	chain.set(respondEscrow, selChallengeLeaf, leaf)
	return c, sgn, chain
}

func quickLeafWait(t *testing.T) {
	t.Helper()
	within, every := leafWaitWithin, leafPollEvery
	leafWaitWithin, leafPollEvery = 50*time.Millisecond, time.Millisecond
	t.Cleanup(func() { leafWaitWithin, leafPollEvery = within, every })
}

// TestAHeldFileAnswersTheChallengedLeaf: the response is the leaf the escrow
// names and its Merkle path, sent with respond() to the challenged escrow.
func TestAHeldFileAnswersTheChallengedLeaf(t *testing.T) {
	file, opened := heldFile(), time.Now().Add(-time.Hour)
	c, sgn, _ := newRespondRig(t, file, challengeWords(testSender, 100, opened, true), leafWords(true, 2, false))
	ch, open, err := c.ChallengeAt(context.Background(), respondEscrow)
	if err != nil || !open || ch.SeedBlock != 100 || ch.OpenedAt.Unix() != opened.Unix() ||
		!bytes.EqualFold([]byte(ch.Challenger), []byte(testSender)) {
		t.Fatalf("challenge %+v open %v err %v", ch, open, err)
	}
	if _, err := c.AnswerChallengeAt(context.Background(), respondEscrow, file); err != nil {
		t.Fatal(err)
	}
	leaf, path, _ := onchain.ContentProof(file, 2)
	if len(sgn.called) != 1 || !bytes.Equal(sgn.called[0].Data, EncodeRespond(2, leaf, path)) || sgn.called[0].To != respondEscrow {
		t.Fatalf("sent %+v, want respond(2, leaf 2, its path) to the escrow", sgn.called)
	}
}

// TestNoChallengeNoResponse: with no open challenge nothing is sent.
func TestNoChallengeNoResponse(t *testing.T) {
	c, sgn, _ := newRespondRig(t, heldFile(), challengeWords(testSender, 1, time.Now(), false), leafWords(false, 0, false))
	if hash, err := c.AnswerChallengeAt(context.Background(), respondEscrow, heldFile()); err != nil || hash != "" {
		t.Fatalf("hash %q err %v", hash, err)
	}
	if len(sgn.called) != 0 {
		t.Fatal("a response was sent with no open challenge")
	}
}

// TestContentThatIsNotTheCommittedFileSendsNothing: other bytes, a file of
// another size, a committed size the file does not have, and a challenge past
// its window are reported, never answered.
func TestContentThatIsNotTheCommittedFileSendsNothing(t *testing.T) {
	open := challengeWords(testSender, 1, time.Now(), true)
	other := heldFile()
	other[3] ^= 1
	for name, held := range map[string][]byte{"other bytes": other, "a longer file": append(heldFile(), 0)} {
		c, sgn, _ := newRespondRig(t, heldFile(), open, leafWords(true, 0, false))
		if _, err := c.AnswerChallengeAt(context.Background(), respondEscrow, held); !errors.Is(err, ErrChallengeUnanswerable) {
			t.Fatalf("%s: err %v, want ErrChallengeUnanswerable", name, err)
		}
		if len(sgn.called) != 0 {
			t.Fatalf("%s: answered", name)
		}
	}
	// The held file is the committed root's, but the escrow states another size
	// (so another leaf count): its challenges name leaves the file lacks.
	sized, sgn, chain := newRespondRig(t, heldFile(), open, leafWords(true, 0, false))
	chain.set(respondEscrow, selContentSize, uintWord(big.NewInt(int64(len(heldFile())+onchain.ContentLeafSize))))
	if _, err := sized.AnswerChallengeAt(context.Background(), respondEscrow, heldFile()); !errors.Is(err, ErrChallengeUnanswerable) {
		t.Fatalf("a committed size the file does not have: err %v, want ErrChallengeUnanswerable", err)
	}
	if len(sgn.called) != 0 {
		t.Fatal("a challenge on a committed size the file does not have was answered")
	}
	late, sgn, _ := newRespondRig(t, heldFile(), challengeWords(testSender, 1, time.Now().Add(-ProofWindow()-time.Minute), true),
		leafWords(true, 0, false))
	if _, err := late.AnswerChallengeAt(context.Background(), respondEscrow, heldFile()); !errors.Is(err, ErrChallengeWindowClosed) {
		t.Fatalf("err %v, want ErrChallengeWindowClosed", err)
	}
	if len(sgn.called) != 0 {
		t.Fatal("a closed challenge was answered")
	}
}

// TestAStaleSeedIsReseededOnceThenAnswered: a seed past the hash horizon is
// moved with one reseedChallenge(), and the leaf it then names is answered.
func TestAStaleSeedIsReseededOnceThenAnswered(t *testing.T) {
	quickLeafWait(t)
	file := heldFile()
	c, sgn, chain := newRespondRig(t, file, challengeWords(testSender, 1, time.Now(), true), leafWords(false, 0, true))
	read := c.call
	staleAfterReseed := 0
	c.call = func(ctx context.Context, to string, data []byte) ([]byte, error) {
		// The reseed lands only after two more reads still show the old,
		// stale seed: one reseed is waited for, never repeated.
		if bytes.Equal(data[:4], selChallengeLeaf) && len(sgn.called) > 0 {
			if staleAfterReseed++; staleAfterReseed > 2 {
				chain.set(respondEscrow, selChallengeLeaf, leafWords(true, 4, false))
			}
		}
		return read(ctx, to, data)
	}
	if _, err := c.AnswerChallengeAt(context.Background(), respondEscrow, file); err != nil {
		t.Fatal(err)
	}
	leaf, path, _ := onchain.ContentProof(file, 4)
	if len(sgn.called) != 2 || !bytes.Equal(sgn.called[0].Data, EncodeReseedChallenge()) ||
		!bytes.Equal(sgn.called[1].Data, EncodeRespond(4, leaf, path)) {
		t.Fatalf("sent %d txs, want reseedChallenge() then respond(4, ...)", len(sgn.called))
	}
}

// TestALeafThatNeverBecomesReadySendsNoAnswer: within the wait, a seed block
// not yet mined sends nothing, and a seed that stays stale is reseeded once.
func TestALeafThatNeverBecomesReadySendsNoAnswer(t *testing.T) {
	quickLeafWait(t)
	for name, tc := range map[string]struct {
		leaf  []byte
		sends int
	}{
		"not mined": {leafWords(false, 0, false), 0},
		"stale":     {leafWords(false, 0, true), 1},
	} {
		c, sgn, _ := newRespondRig(t, heldFile(), challengeWords(testSender, 1, time.Now(), true), tc.leaf)
		if _, err := c.AnswerChallengeAt(context.Background(), respondEscrow, heldFile()); !errors.Is(err, ErrChallengeLeafNotReady) {
			t.Fatalf("%s: err %v, want ErrChallengeLeafNotReady", name, err)
		}
		if len(sgn.called) != tc.sends {
			t.Fatalf("%s: sent %d txs, want %d", name, len(sgn.called), tc.sends)
		}
	}
}
