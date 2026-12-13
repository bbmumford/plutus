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
	"strings"
	"testing"
	"time"

	"github.com/bbmumford/diststore/onchain"
)

const (
	testFactory   = "0x00000000000000000000000000000000000000fa"
	testToken     = "0x00000000000000000000000000000000000000c0"
	testSender    = "0x00000000000000000000000000000000000000e5"
	testEscrow    = "0x00000000000000000000000000000000000000e1"
	testPayout    = "0x00000000000000000000000000000000000000b0"
	testStrangeID = "0x00000000000000000000000000000000000000dd"
)

// fakeChain answers eth_calls from a table keyed by the target address and
// the call's first four bytes, and records every call.
type fakeChain struct {
	words map[string][]byte
	calls [][]byte
	// isEscrowLate answers isEscrow with false this many times first, as a
	// chain does before a createPin is included.
	isEscrowLate int
}

func (f *fakeChain) call(_ context.Context, to string, data []byte) ([]byte, error) {
	f.calls = append(f.calls, append([]byte(nil), data...))
	if bytes.Equal(data[:4], selIsEscrow) && f.isEscrowLate > 0 {
		f.isEscrowLate--
		return make([]byte, 32), nil
	}
	w, ok := f.words[strings.ToLower(to)+string(data[:4])]
	if !ok {
		return nil, errors.New("execution reverted")
	}
	return w, nil
}

func (f *fakeChain) set(to string, sel []byte, word []byte) {
	if f.words == nil {
		f.words = map[string][]byte{}
	}
	f.words[strings.ToLower(to)+string(sel)] = word
}

func testTerms() onchain.CreateEscrowParams {
	return onchain.CreateEscrowParams{ChainID: "polygon", Salt: [32]byte{7}, CID: "bafy-good", Replicator: testPayout,
		Duration: 28 * 24 * time.Hour, ReplicationFactor: 2, FeePerReplicator: big.NewInt(400_000),
		BondDeadline: time.Unix(1_800_003_600, 0), ContentRoot: [32]byte{0xc0, 0x17}, ContentSize: 5 << 20}
}

func newFactoryRig(t *testing.T) (*StorageEscrowFactoryClient, *fakeSigner, *fakeChain) {
	t.Helper()
	sgn, chain := &fakeSigner{}, &fakeChain{}
	c := newTestClient(t, sgn, &fakeBroadcaster{}, NoopRegistry{})
	c.call = chain.call
	f, err := NewStorageEscrowFactoryClient(c, StorageEscrowFactoryConfig{Factory: testFactory, Token: testToken, Sender: testSender})
	if err != nil {
		t.Fatal(err)
	}
	f.pollEvery, f.confirmWithin = time.Millisecond, 200*time.Millisecond
	return f, sgn, chain
}

// TestEncodeCreatePinMatchesTheFactorysABI: createPin's selector is the
// factory's signature with PinTerms as a tuple, followed by the salt and the
// eight static words in the struct's order; terms with no content root or
// size are refused.
func TestEncodeCreatePinMatchesTheFactorysABI(t *testing.T) {
	p := testTerms()
	data, err := EncodeCreatePin(p)
	if err != nil {
		t.Fatal(err)
	}
	want := referenceKeccakSelector("createPin(bytes32,(address,bytes32,uint256,uint256,uint256,uint256,bytes32,uint256))")
	if !bytes.Equal(data[:4], want) || len(data) != 4+9*32 {
		t.Fatalf("selector %x len %d", data[:4], len(data))
	}
	cid := CIDHashForString(p.CID)
	words := [][]byte{p.Salt[:], addressWord(testPayout), cid[:], uintWord(big.NewInt(28 * 24 * 3600)),
		uintWord(big.NewInt(2)), uintWord(big.NewInt(400_000)), uintWord(big.NewInt(1_800_003_600)), p.ContentRoot[:],
		uintWord(big.NewInt(5 << 20))}
	for i, w := range words {
		if !bytes.Equal(data[4+32*i:4+32*(i+1)], w) {
			t.Fatalf("word %d = %x, want %x", i, data[4+32*i:4+32*(i+1)], w)
		}
	}
	for name, edit := range map[string]func(*onchain.CreateEscrowParams){
		"payout":       func(q *onchain.CreateEscrowParams) { q.Replicator = "not-an-address" },
		"content root": func(q *onchain.CreateEscrowParams) { q.ContentRoot = [32]byte{} },
		"content size": func(q *onchain.CreateEscrowParams) { q.ContentSize = 0 },
	} {
		q := testTerms()
		edit(&q)
		if _, err := EncodeCreatePin(q); err == nil {
			t.Fatalf("terms with no %s were encoded", name)
		}
	}
}

// TestCreateEscrowSendsCreatePinAndReturnsThePredictedAddress: the address
// comes from the factory's predictEscrow for this sender and salt, and the
// transaction is createPin to the factory.
func TestCreateEscrowSendsCreatePinAndReturnsThePredictedAddress(t *testing.T) {
	f, sgn, chain := newFactoryRig(t)
	chain.set(testFactory, selPredictEscrow, addressWord(testEscrow))
	chain.set(testFactory, selIsEscrow, uintWord(big.NewInt(1)))
	addr, err := f.CreateEscrow(context.Background(), testTerms())
	if err != nil || addr != testEscrow {
		t.Fatalf("CreateEscrow = %q, %v", addr, err)
	}
	q := chain.calls[0]
	if !bytes.Equal(q[:4], selPredictEscrow) || !bytes.Equal(q[4:36], addressWord(testSender)) || q[36] != 7 {
		t.Fatalf("predictEscrow call %x", q[:68])
	}
	want, _ := EncodeCreatePin(testTerms())
	if len(sgn.called) != 1 || !strings.EqualFold(sgn.called[0].To, testFactory) || !bytes.Equal(sgn.called[0].Data, want) {
		t.Fatalf("sent %+v", sgn.called)
	}
}

// TestAuthoriseFactoryApprovesTheFactoryOnTheToken: the seller's approval is
// ERC-20 approve(factory, amount) sent to the factory's token.
func TestAuthoriseFactoryApprovesTheFactoryOnTheToken(t *testing.T) {
	f, sgn, _ := newFactoryRig(t)
	if _, err := f.AuthoriseFactory(context.Background(), big.NewInt(800_000)); err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(sgn.called[0].To, testToken) || !bytes.Equal(sgn.called[0].Data, EncodeApprove(testFactory, big.NewInt(800_000))) {
		t.Fatalf("sent %+v", sgn.called[0])
	}
}

// TestVerifyEscrowAdmitsOnlyTheFactorysEscrowOnTheOfferedTerms: an address
// the factory did not create, and an escrow whose replicator, CID, fee,
// duration or token differ from the offer, are each refused.
func TestVerifyEscrowAdmitsOnlyTheFactorysEscrowOnTheOfferedTerms(t *testing.T) {
	p := testTerms()
	cid := CIDHashForString(p.CID)
	good := func(chain *fakeChain) {
		chain.set(testFactory, selIsEscrow, uintWord(big.NewInt(1)))
		chain.set(testEscrow, selReplicator, addressWord(testPayout))
		chain.set(testEscrow, selCIDHash, cid[:])
		chain.set(testEscrow, selTotalFee, uintWord(big.NewInt(400_000)))
		chain.set(testEscrow, selDuration, uintWord(big.NewInt(28*24*3600)))
		chain.set(testEscrow, selToken, addressWord(testToken))
		chain.set(testEscrow, selContentRoot, append([]byte{0xc0, 0x17}, make([]byte, 30)...))
		chain.set(testEscrow, selContentSize, uintWord(big.NewInt(5<<20)))
	}
	f, _, chain := newFactoryRig(t)
	good(chain)
	if err := f.VerifyEscrow(context.Background(), testEscrow, p); err != nil {
		t.Fatalf("the factory's escrow was refused: %v", err)
	}
	for name, spoil := range map[string]func(*fakeChain){
		"not the factory's": func(c *fakeChain) { c.set(testFactory, selIsEscrow, uintWord(big.NewInt(0))) },
		"replicator":        func(c *fakeChain) { c.set(testEscrow, selReplicator, addressWord(testStrangeID)) },
		"cid":               func(c *fakeChain) { c.set(testEscrow, selCIDHash, make([]byte, 32)) },
		"fee":               func(c *fakeChain) { c.set(testEscrow, selTotalFee, uintWord(big.NewInt(1))) },
		"duration":          func(c *fakeChain) { c.set(testEscrow, selDuration, uintWord(big.NewInt(7*24*3600))) },
		"token":             func(c *fakeChain) { c.set(testEscrow, selToken, addressWord(testStrangeID)) },
		"content root":      func(c *fakeChain) { c.set(testEscrow, selContentRoot, make([]byte, 32)) },
		"content size":      func(c *fakeChain) { c.set(testEscrow, selContentSize, uintWord(big.NewInt(5<<20+1))) },
	} {
		f, _, chain := newFactoryRig(t)
		good(chain)
		spoil(chain)
		if err := f.VerifyEscrow(context.Background(), testEscrow, p); err == nil {
			t.Fatalf("%s: verified", name)
		}
	}
}

// TestPostBondApprovesTheEscrowForItsBondThenBonds: the bond and token come
// from the escrow; the approval goes to the token first, the bond second;
// with no call source nothing is sent.
func TestPostBondApprovesTheEscrowForItsBondThenBonds(t *testing.T) {
	f, sgn, chain := newFactoryRig(t)
	chain.set(testEscrow, selBondAmount, uintWord(big.NewInt(40_000)))
	chain.set(testEscrow, selToken, addressWord(testToken))
	if _, err := f.escrow.PostBond(context.Background(), testEscrow); err != nil {
		t.Fatal(err)
	}
	if len(sgn.called) != 2 || !strings.EqualFold(sgn.called[0].To, testToken) ||
		!bytes.Equal(sgn.called[0].Data, EncodeApprove(testEscrow, big.NewInt(40_000))) ||
		!strings.EqualFold(sgn.called[1].To, testEscrow) || !bytes.Equal(sgn.called[1].Data, EncodeBondReplicator()) {
		t.Fatalf("sent %+v", sgn.called)
	}
	bare := newTestClient(t, &fakeSigner{}, &fakeBroadcaster{}, NoopRegistry{})
	if _, err := bare.PostBond(context.Background(), testEscrow); !errors.Is(err, ErrNoCaller) {
		t.Fatalf("PostBond without a call source: %v", err)
	}
}

// TestReleaseWeeklySendsReleaseWeekly: the keeper's call is releaseWeekly()
// to the escrow.
func TestReleaseWeeklySendsReleaseWeekly(t *testing.T) {
	f, sgn, _ := newFactoryRig(t)
	if _, err := f.escrow.ReleaseWeekly(context.Background(), testEscrow); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sgn.called[0].Data, referenceKeccakSelector("releaseWeekly()")) || !strings.EqualFold(sgn.called[0].To, testEscrow) {
		t.Fatalf("sent %+v", sgn.called[0])
	}
}

// TestCreateEscrowReturnsOnlyAnEscrowTheFactoryRecorded: a createPin included
// late is waited for; one that never lands (reverted or dropped) is an
// error, so no award names it.
func TestCreateEscrowReturnsOnlyAnEscrowTheFactoryRecorded(t *testing.T) {
	f, _, chain := newFactoryRig(t)
	chain.set(testFactory, selPredictEscrow, addressWord(testEscrow))
	chain.set(testFactory, selIsEscrow, uintWord(big.NewInt(1)))
	chain.isEscrowLate = 3
	if addr, err := f.CreateEscrow(context.Background(), testTerms()); err != nil || addr != testEscrow {
		t.Fatalf("late inclusion: %q, %v", addr, err)
	}
	f, _, chain = newFactoryRig(t)
	chain.set(testFactory, selPredictEscrow, addressWord(testEscrow))
	chain.set(testFactory, selIsEscrow, uintWord(big.NewInt(0)))
	if addr, err := f.CreateEscrow(context.Background(), testTerms()); err == nil {
		t.Fatalf("a createPin the factory never recorded returned %q", addr)
	}
}

// TestBondedReadsTheEscrowsStatus: Active (1) is bonded; Created (0) is not.
func TestBondedReadsTheEscrowsStatus(t *testing.T) {
	f, _, chain := newFactoryRig(t)
	for status, want := range map[int64]bool{0: false, 1: true, 4: false} {
		chain.set(testEscrow, selStatus, uintWord(big.NewInt(status)))
		if got, err := f.Bonded(context.Background(), testEscrow); err != nil || got != want {
			t.Fatalf("status %d: %t, %v", status, got, err)
		}
	}
}
