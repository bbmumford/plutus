/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package blob

import (
	"encoding/hex"
	"math/big"
	"strings"

	"golang.org/x/crypto/sha3"
)

// Function selectors for PlutusStorageEscrow.sol. These are the first 4
// bytes of keccak256(signature). Kept as package-private vars so the
// test file can cross-check them against a reference-derived keccak
// without sharing code.
//
// | Signature                         | Selector   |
// | --------------------------------- | ---------- |
// | openChallenge()                   | 0x665cee09 |
// | expireChallenge()                 | 0xec0f2a67 |
// | respond(uint256,bytes,bytes32[])  | 0xc751ac2b |
// | withdrawBond()                    | 0x66eb9cec |
// | bondReplicator()                  | 0x9edb6fc1 |
var (
	selOpenChallenge   = mustKeccakSelector("openChallenge()")
	selExpireChallenge = mustKeccakSelector("expireChallenge()")
	selRespond         = mustKeccakSelector("respond(uint256,bytes,bytes32[])")
	selReseed          = mustKeccakSelector("reseedChallenge()")
	selChallengeLeaf   = mustKeccakSelector("challengeLeaf()")
	selWithdrawBond    = mustKeccakSelector("withdrawBond()")
	selBondReplicator  = mustKeccakSelector("bondReplicator()")
	selReleaseWeekly   = mustKeccakSelector("releaseWeekly()")

	// The escrow's public getters PostBond and VerifyEscrow read.
	selBondAmount  = mustKeccakSelector("bondAmount()")
	selToken       = mustKeccakSelector("token()")
	selReplicator  = mustKeccakSelector("replicator()")
	selCIDHash     = mustKeccakSelector("cidHash()")
	selTotalFee    = mustKeccakSelector("totalFee()")
	selDuration    = mustKeccakSelector("duration()")
	selStatus      = mustKeccakSelector("status()")
	selContentRoot = mustKeccakSelector("contentRoot()")
	selContentSize = mustKeccakSelector("contentSize()")
	selERC20Approv = mustKeccakSelector("approve(address,uint256)")

	// PlutusStorageEscrowFactory: PinTerms is a static tuple, so its fields
	// encode inline.
	selCreatePin     = mustKeccakSelector("createPin(bytes32,(address,bytes32,uint256,uint256,uint256,uint256,bytes32,uint256))")
	selPredictEscrow = mustKeccakSelector("predictEscrow(address,bytes32,(address,bytes32,uint256,uint256,uint256,uint256,bytes32,uint256))")
	selIsEscrow      = mustKeccakSelector("isEscrow(address)")
)

// addressWord left-pads a 0x-prefixed 20-byte hex address to an ABI word.
// The caller has checked it with isHexAddress.
func addressWord(addr string) []byte {
	b, _ := hex.DecodeString(strings.TrimPrefix(strings.TrimPrefix(addr, "0x"), "0X"))
	w := make([]byte, 32)
	copy(w[32-len(b):], b)
	return w
}

// uintWord encodes v (non-negative, at most 256 bits) as an ABI word.
func uintWord(v *big.Int) []byte {
	w := make([]byte, 32)
	v.FillBytes(w)
	return w
}

// wordAddress reads an ABI address word as a 0x-prefixed lowercase address.
func wordAddress(w [32]byte) string {
	return "0x" + hex.EncodeToString(w[12:])
}

// EncodeApprove returns ERC-20 approve(spender, amount) calldata.
func EncodeApprove(spender string, amount *big.Int) []byte {
	out := append([]byte(nil), selERC20Approv...)
	out = append(out, addressWord(spender)...)
	return append(out, uintWord(amount)...)
}

// EncodeOpenChallenge returns the 4-byte calldata for openChallenge(): a
// challenge names no hash, the escrow picks its leaf from a later block.
func EncodeOpenChallenge() []byte {
	return append([]byte(nil), selOpenChallenge...)
}

// EncodeReseedChallenge returns the 4-byte calldata for reseedChallenge().
func EncodeReseedChallenge() []byte {
	return append([]byte(nil), selReseed...)
}

// EncodeExpireChallenge returns the 4-byte calldata for expireChallenge().
func EncodeExpireChallenge() []byte {
	out := make([]byte, 4)
	copy(out, selExpireChallenge)
	return out
}

// EncodeRespond returns the calldata for respond(uint256 index, bytes leaf,
// bytes32[] proof): the index word, the two dynamic arguments' offsets, then
// the leaf (length word, bytes padded to a word) and the proof (count word,
// one word per sibling).
func EncodeRespond(index uint64, leaf []byte, proof [][32]byte) []byte {
	padded := (len(leaf) + 31) / 32 * 32
	out := append([]byte(nil), selRespond...)
	out = append(out, uintWord(new(big.Int).SetUint64(index))...)
	out = append(out, uintWord(big.NewInt(3*32))...)
	out = append(out, uintWord(big.NewInt(int64(3*32+32+padded)))...)
	out = append(out, uintWord(big.NewInt(int64(len(leaf))))...)
	out = append(out, leaf...)
	out = append(out, make([]byte, padded-len(leaf))...)
	out = append(out, uintWord(big.NewInt(int64(len(proof))))...)
	for _, h := range proof {
		out = append(out, h[:]...)
	}
	return out
}

// EncodeWithdrawBond returns the 4-byte calldata for withdrawBond().
func EncodeWithdrawBond() []byte {
	out := make([]byte, 4)
	copy(out, selWithdrawBond)
	return out
}

// EncodeBondReplicator returns the 4-byte calldata for bondReplicator().
func EncodeBondReplicator() []byte {
	out := make([]byte, 4)
	copy(out, selBondReplicator)
	return out
}

// ─── Mutating methods ─────────────────────────────────────────────────

// mustKeccakSelector computes the 4-byte Keccak-256 selector for a
// canonical Solidity function signature. Called once at package init
// for each selector constant.
func mustKeccakSelector(signature string) []byte {
	h := sha3.NewLegacyKeccak256()
	h.Write([]byte(signature))
	sum := h.Sum(nil)
	out := make([]byte, 4)
	copy(out, sum[:4])
	return out
}

// cidHashForString returns keccak256(cid-ASCII) — the same value the
// PlutusStorageEscrow constructor computed as the immutable cidHash.
// Exposed so callers with a Go-side CID string can derive the registry
// key without re-implementing the hash themselves.
func CIDHashForString(cid string) [32]byte {
	h := sha3.NewLegacyKeccak256()
	h.Write([]byte(cid))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
