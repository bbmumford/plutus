/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package blob

import (
	"bytes"
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/sha3"
)

// referenceKeccakSelector computes the 4-byte selector from scratch.
// Standalone — does NOT touch mustKeccakSelector.
func referenceKeccakSelector(signature string) []byte {
	h := sha3.NewLegacyKeccak256()
	h.Write([]byte(signature))
	sum := h.Sum(nil)
	out := make([]byte, 4)
	copy(out, sum[:4])
	return out
}

// The following 4-byte hex constants are the reference selectors — they
// were computed INDEPENDENTLY by running
//
//	h := sha3.NewLegacyKeccak256(); h.Write([]byte(SIG)); h.Sum(nil)[:4]
//
// and cross-checked against Remix's auto-generated ABI (which uses the
// same primitive). Any divergence here means EITHER the canonical
// signature string has drifted from the contract OR the encoder is
// broken — both are load-bearing invariants.
const (
	expectedSelOpenChallenge   = "665cee09"
	expectedSelExpireChallenge = "ec0f2a67"
	expectedSelRespond         = "c751ac2b"
	expectedSelReseed          = "18c2b3b7"
	expectedSelChallengeLeaf   = "0a44537b"
	expectedSelWithdrawBond    = "66eb9cec"
	expectedSelBondReplicator  = "9edb6fc1"
)

func TestSelectors_MatchReferenceKeccak(t *testing.T) {
	t.Parallel()
	cases := []struct {
		signature string
		want      string
	}{
		{"openChallenge()", expectedSelOpenChallenge},
		{"expireChallenge()", expectedSelExpireChallenge},
		{"respond(uint256,bytes,bytes32[])", expectedSelRespond},
		{"reseedChallenge()", expectedSelReseed},
		{"challengeLeaf()", expectedSelChallengeLeaf},
		{"withdrawBond()", expectedSelWithdrawBond},
		{"bondReplicator()", expectedSelBondReplicator},
	}
	for _, tc := range cases {
		ref := referenceKeccakSelector(tc.signature)
		refHex := hex.EncodeToString(ref)
		if refHex != tc.want {
			t.Errorf("reference selector for %s: got %s, want %s",
				tc.signature, refHex, tc.want)
		}
	}
}

func TestSelectors_MatchProductionImpl(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		got  []byte
		want string
	}{
		{"openChallenge", selOpenChallenge, expectedSelOpenChallenge},
		{"expireChallenge", selExpireChallenge, expectedSelExpireChallenge},
		{"respond", selRespond, expectedSelRespond},
		{"reseedChallenge", selReseed, expectedSelReseed},
		{"challengeLeaf", selChallengeLeaf, expectedSelChallengeLeaf},
		{"withdrawBond", selWithdrawBond, expectedSelWithdrawBond},
		{"bondReplicator", selBondReplicator, expectedSelBondReplicator},
	}
	for _, tc := range cases {
		gotHex := hex.EncodeToString(tc.got)
		if gotHex != tc.want {
			t.Errorf("%s selector: impl=%s, reference=%s", tc.name, gotHex, tc.want)
		}
		if len(tc.got) != 4 {
			t.Errorf("%s selector: length %d, want 4", tc.name, len(tc.got))
		}
	}
}

func TestEncodeOpenChallenge_Shape(t *testing.T) {
	t.Parallel()
	// openChallenge() names no hash: the calldata is the selector alone.
	got := EncodeOpenChallenge()
	if want := referenceKeccakSelector("openChallenge()"); !bytes.Equal(got, want) {
		t.Errorf("EncodeOpenChallenge: got %s, want %s", hex.EncodeToString(got), hex.EncodeToString(want))
	}
	if got := EncodeReseedChallenge(); !bytes.Equal(got, referenceKeccakSelector("reseedChallenge()")) {
		t.Errorf("EncodeReseedChallenge: got %s", hex.EncodeToString(got))
	}
}

func TestEncodeExpireChallenge_Shape(t *testing.T) {
	t.Parallel()
	got := EncodeExpireChallenge()
	if len(got) != 4 {
		t.Fatalf("calldata length: got %d, want 4", len(got))
	}
	want := referenceKeccakSelector("expireChallenge()")
	if !bytes.Equal(got, want) {
		t.Errorf("EncodeExpireChallenge byte mismatch: got %s, want %s",
			hex.EncodeToString(got), hex.EncodeToString(want))
	}
}

// TestEncodeRespond_Shape compares respond(uint256,bytes,bytes32[]) calldata
// with foundry's 'cast calldata' for the same arguments: a leaf shorter than
// a word and two siblings, and a leaf longer than a word and no siblings.
func TestEncodeRespond_Shape(t *testing.T) {
	t.Parallel()
	var p1, p2 [32]byte
	for i := range p1 {
		p1[i], p2[i] = 0x11, 0x22
	}
	const castShort = "c751ac2b" +
		"0000000000000000000000000000000000000000000000000000000000000003" +
		"0000000000000000000000000000000000000000000000000000000000000060" +
		"00000000000000000000000000000000000000000000000000000000000000a0" +
		"0000000000000000000000000000000000000000000000000000000000000005" +
		"0102030405000000000000000000000000000000000000000000000000000000" +
		"0000000000000000000000000000000000000000000000000000000000000002" +
		"1111111111111111111111111111111111111111111111111111111111111111" +
		"2222222222222222222222222222222222222222222222222222222222222222"
	if got := hex.EncodeToString(EncodeRespond(3, []byte{1, 2, 3, 4, 5}, [][32]byte{p1, p2})); got != castShort {
		t.Errorf("EncodeRespond(3, 5 bytes, 2 siblings):\n got: %s\nwant: %s", got, castShort)
	}
	long := bytes.Repeat([]byte{0xab}, 33)
	const castLong = "c751ac2b" +
		"0000000000000000000000000000000000000000000000000000000000000007" +
		"0000000000000000000000000000000000000000000000000000000000000060" +
		"00000000000000000000000000000000000000000000000000000000000000c0" +
		"0000000000000000000000000000000000000000000000000000000000000021" +
		"abababababababababababababababababababababababababababababababab" +
		"ab00000000000000000000000000000000000000000000000000000000000000" +
		"0000000000000000000000000000000000000000000000000000000000000000"
	if got := hex.EncodeToString(EncodeRespond(7, long, nil)); got != castLong {
		t.Errorf("EncodeRespond(7, 33 bytes, no siblings):\n got: %s\nwant: %s", got, castLong)
	}
}

func TestEncodeWithdrawBond_Shape(t *testing.T) {
	t.Parallel()
	got := EncodeWithdrawBond()
	if len(got) != 4 {
		t.Fatalf("calldata length: got %d, want 4", len(got))
	}
	want := referenceKeccakSelector("withdrawBond()")
	if !bytes.Equal(got, want) {
		t.Errorf("EncodeWithdrawBond byte mismatch: got %s, want %s",
			hex.EncodeToString(got), hex.EncodeToString(want))
	}
}

func TestEncodeBondReplicator_Shape(t *testing.T) {
	t.Parallel()
	got := EncodeBondReplicator()
	if len(got) != 4 {
		t.Fatalf("calldata length: got %d, want 4", len(got))
	}
	want := referenceKeccakSelector("bondReplicator()")
	if !bytes.Equal(got, want) {
		t.Errorf("EncodeBondReplicator byte mismatch: got %s, want %s",
			hex.EncodeToString(got), hex.EncodeToString(want))
	}
}

func TestCIDHashForString_MatchesContract(t *testing.T) {
	t.Parallel()
	// Contract sets cidHash = keccak256(cid-ASCII) at construction.
	// Our helper MUST produce the same bytes.
	cid := "bafyreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy"
	got := CIDHashForString(cid)

	h := sha3.NewLegacyKeccak256()
	h.Write([]byte(cid))
	var want [32]byte
	copy(want[:], h.Sum(nil))

	if got != want {
		t.Errorf("CIDHashForString mismatch:\n got: %x\nwant: %x", got[:], want[:])
	}
}

// ─── End-to-end mutating path tests ───────────────────────────────────
