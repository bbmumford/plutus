/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package blob

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/bbmumford/diststore/onchain"
	"github.com/bbmumford/plutus/evmsign"
)

// ─── ABI constants ────────────────────────────────────────────────────

// ErrNoSigner is returned when the client needs to produce a signed
// transaction but no signer is wired. High-level users of EscrowClient
// whose only function is to READ state may legitimately leave the signer
// unset; any call that mutates chain state fails with this error.
var ErrNoSigner = errors.New("plutus/blob: no signer configured")

// ErrNoBroadcaster mirrors ErrNoSigner for the send path.
var ErrNoBroadcaster = errors.New("plutus/blob: no broadcaster configured")

// ─── Interfaces ───────────────────────────────────────────────────────

// TxSigner signs an unsigned legacy transaction and returns the raw
// wire-format bytes for eth_sendRawTransaction. The concrete WalletSigner
// in plutus/witness satisfies a richer API (FeeDistributionSigner); this
// narrower interface lets tests inject a fake signer without dragging the
// whole witness infra in.
type TxSigner interface {
	SignLegacyTx(ctx context.Context, tx evmsign.LegacyTx) ([]byte, error)
}

// TxBroadcaster is the send-side interface. The canonical implementation
// in production is witness.BroadcastService.BroadcastTx; this narrower
// interface lets tests inject a fake broadcaster. Kept identical to the
// witness.FeeDistributionBroadcaster signature so production code can
// just pass the BroadcastService directly.
type TxBroadcaster interface {
	BroadcastTx(ctx context.Context, chainID string, signedTx []byte) (string, error)
}

// NonceFn returns the next usable nonce for the client's sender address
// on the target chain. Typical implementation wraps
// EVMClient.GetTransactionCount. If nil at construction time, the client
// cannot sign — every send path needs a fresh nonce.
type NonceFn func(ctx context.Context) (uint64, error)

// GasPriceFn returns the legacy EIP-155 gas price (wei) to stamp into
// the envelope. Typical implementation wraps a suggested-gas-price query
// or a fixed operator override.
type GasPriceFn func(ctx context.Context) (*big.Int, error)

// CallFn performs an eth_call of data against to at the latest block and
// returns the raw result; adapter/evm's EVMClient.Call with block "latest"
// matches it.
type CallFn func(ctx context.Context, to string, data []byte) ([]byte, error)

// ErrNoCaller is returned by a method that reads chain state when no Call
// source is configured.
var ErrNoCaller = errors.New("plutus/blob: no call source configured")

// ─── StorageEscrowClient ──────────────────────────────────────────────

// StorageEscrowClient is the concrete EscrowClient implementation that
// drives PlutusStorageEscrow.sol instances on a chosen EVM chain.
//
// The client is intentionally small: it builds calldata, wraps it in an
// evmsign.LegacyTx, hands that to the TxSigner, then publishes the
// signed bytes through the TxBroadcaster. It does not maintain any
// internal state beyond its configuration — callers track CID →
// contract address mappings through EscrowRegistry.
//
// A zero-value StorageEscrowClient is NOT usable; construct via
// NewStorageEscrowClient.
type StorageEscrowClient struct {
	// Identity of the chain (used by the broadcaster to route the tx).
	chainID    string
	evmChainID uint64 // e.g. 137 / 1 / 42161 / 56

	// Signing + broadcast plumbing.
	signer      TxSigner
	broadcaster TxBroadcaster
	nonceFn     NonceFn
	gasPriceFn  GasPriceFn

	// Optional registry for high-level CID→address resolution.
	registry EscrowRegistry

	// Read side: eth_call.
	call CallFn

	// Default gas limits for each method. Conservative; callers can
	// override per-call via WithGas if needed in a future extension.
	gasOpenChallenge   uint64
	gasExpireChallenge uint64
	gasRespond         uint64
	gasWithdrawBond    uint64
	gasPostBond        uint64
	gasApprove         uint64
	gasReleaseWeekly   uint64
	gasCreatePin       uint64
	gasReseed          uint64
}

// StorageEscrowClientConfig configures a new StorageEscrowClient.
type StorageEscrowClientConfig struct {
	// ChainID is the logical chain name used by the broadcaster (e.g.
	// "polygon", "ethereum"). Required.
	ChainID string
	// EVMChainID is the numeric chain ID used in EIP-155 signing. Required.
	EVMChainID uint64
	// Signer produces raw bytes for eth_sendRawTransaction. Required for
	// any method that mutates chain state.
	Signer TxSigner
	// Broadcaster pushes the signed tx to the chain. Required for any
	// method that mutates chain state.
	Broadcaster TxBroadcaster
	// NonceFn returns the next usable nonce for the sender. Required for
	// mutating calls.
	NonceFn NonceFn
	// GasPriceFn returns the legacy gas price. Required for mutating calls.
	GasPriceFn GasPriceFn
	// Registry is optional. When nil, the high-level per-CID methods
	// return ErrNoEscrowForCID.
	Registry EscrowRegistry

	// Call reads contract state (eth_call at the latest block). Required
	// by PostBond, which reads the escrow's bond and token, and by the
	// factory client's CreateEscrow and VerifyEscrow.
	Call CallFn
}

// Default per-method gas limits. PlutusStorageEscrow is a small
// state-machine contract; these ceilings cover the worst-case branch
// (slash path on the second missed response, which performs two
// safeTransfer calls). Callers with a tighter ceiling can fork this
// struct — we keep the field package-private for now.
const (
	defaultGasOpenChallenge   uint64 = 120000
	defaultGasExpireChallenge uint64 = 180000 // slash path transfers
	defaultGasRespond         uint64 = 250000 // a leaf, its path and the proof's hashing
	defaultGasReseed          uint64 = 60000
	defaultGasWithdrawBond    uint64 = 80000
	defaultGasPostBond        uint64 = 100000
	defaultGasApprove         uint64 = 60000
	defaultGasReleaseWeekly   uint64 = 90000
	defaultGasCreatePin       uint64 = 2500000 // deploys a whole escrow
)

// NewStorageEscrowClient validates cfg and returns a ready client. A
// nil Signer or Broadcaster is permitted at construction — mutating
// calls will fail with ErrNoSigner / ErrNoBroadcaster, which lets a
// read-only caller (e.g. a UI status page) still use the client for
// calldata building via the EncodeXxx helpers.
func NewStorageEscrowClient(cfg StorageEscrowClientConfig) (*StorageEscrowClient, error) {
	if cfg.ChainID == "" {
		return nil, errors.New("plutus/blob: ChainID is required")
	}
	if cfg.EVMChainID == 0 {
		return nil, errors.New("plutus/blob: EVMChainID is required")
	}
	c := &StorageEscrowClient{
		chainID:            cfg.ChainID,
		evmChainID:         cfg.EVMChainID,
		signer:             cfg.Signer,
		broadcaster:        cfg.Broadcaster,
		nonceFn:            cfg.NonceFn,
		gasPriceFn:         cfg.GasPriceFn,
		registry:           cfg.Registry,
		gasOpenChallenge:   defaultGasOpenChallenge,
		gasExpireChallenge: defaultGasExpireChallenge,
		gasRespond:         defaultGasRespond,
		gasWithdrawBond:    defaultGasWithdrawBond,
		gasPostBond:        defaultGasPostBond,
		gasApprove:         defaultGasApprove,
		gasReleaseWeekly:   defaultGasReleaseWeekly,
		gasCreatePin:       defaultGasCreatePin,
		gasReseed:          defaultGasReseed,
		call:               cfg.Call,
	}
	if c.registry == nil {
		c.registry = NoopRegistry{}
	}
	return c, nil
}

// ─── Calldata builders (pure, exported for testability) ───────────────

// OpenChallenge submits openChallenge() to the PlutusStorageEscrow
// contract bound to `cid` by the registry. The returned txHash identifies
// the on-chain record; the 24h window begins at that tx's block timestamp,
// and the escrow picks the challenged leaf from the next block's hash.
func (c *StorageEscrowClient) OpenChallenge(ctx context.Context, cid [32]byte) (string, error) {
	addr, ok := c.registry.EscrowAddressForCID(cid)
	if !ok {
		return "", ErrNoEscrowForCID
	}
	return c.OpenChallengeAt(ctx, addr)
}

// OpenChallengeAt is the low-level form that takes the contract address
// directly. The proof-of-storage loop uses this when it already knows
// which contract a CID lives in (skipping the registry lookup avoids a
// lock on every tick).
func (c *StorageEscrowClient) OpenChallengeAt(ctx context.Context, escrowAddr string) (string, error) {
	return c.sendTx(ctx, escrowAddr, EncodeOpenChallenge(), c.gasOpenChallenge, new(big.Int))
}

// ReseedChallengeAt sends reseedChallenge(): once an open challenge's seed
// block is past the EVM's 256-block hash horizon, its leaf moves to the
// next block's hash. Anyone may send it.
func (c *StorageEscrowClient) ReseedChallengeAt(ctx context.Context, escrowAddr string) (string, error) {
	return c.sendTx(ctx, escrowAddr, EncodeReseedChallenge(), c.gasReseed, new(big.Int))
}

// ExpireChallenge submits expireChallenge() on the contract bound to
// cid. Callable only after the 24h challenge window has elapsed
// (otherwise the contract reverts with ChallengeWindowNotExpired,
// which the caller should treat as a benign "replicator responded in
// time" outcome — see the IsBenignChallengeExpireRevert helper).
func (c *StorageEscrowClient) ExpireChallenge(ctx context.Context, cid [32]byte) (string, error) {
	addr, ok := c.registry.EscrowAddressForCID(cid)
	if !ok {
		return "", ErrNoEscrowForCID
	}
	return c.ExpireChallengeAt(ctx, addr)
}

// ExpireChallengeAt is the low-level form. See ExpireChallenge for
// revert semantics.
func (c *StorageEscrowClient) ExpireChallengeAt(ctx context.Context, escrowAddr string) (string, error) {
	calldata := EncodeExpireChallenge()
	return c.sendTx(ctx, escrowAddr, calldata, c.gasExpireChallenge, new(big.Int))
}

// WithdrawBond submits withdrawBond() from the REPLICATOR'S wallet (not
// the challenger's) against the contract bound to cid. Only legal when
// the contract has transitioned to Status.Completed; earlier calls
// revert. This is the flip-side of the challenger path — the same
// client instance can serve both roles when a node is pinning its own
// content and also acting as a challenger on someone else's.
func (c *StorageEscrowClient) WithdrawBond(ctx context.Context, cid [32]byte) (string, error) {
	addr, ok := c.registry.EscrowAddressForCID(cid)
	if !ok {
		return "", ErrNoEscrowForCID
	}
	return c.WithdrawBondFrom(ctx, addr)
}

// WithdrawBondFrom is the low-level form.
func (c *StorageEscrowClient) WithdrawBondFrom(ctx context.Context, escrowAddr string) (string, error) {
	calldata := EncodeWithdrawBond()
	return c.sendTx(ctx, escrowAddr, calldata, c.gasWithdrawBond, new(big.Int))
}

// Respond submits respond(bytes32 response) on the contract bound to
// cid. Only callable by the replicator who posted the bond; other
// senders get OnlyReplicator(). Provided so that a replicator who is
// watching the mesh for open challenges can short-circuit the 24h
// window by answering on-chain directly — useful when the off-chain
// gossip path is congested.
func (c *StorageEscrowClient) Respond(ctx context.Context, cid [32]byte, index uint64, leaf []byte, proof [][32]byte) (string, error) {
	addr, ok := c.registry.EscrowAddressForCID(cid)
	if !ok {
		return "", ErrNoEscrowForCID
	}
	return c.RespondAt(ctx, addr, index, leaf, proof)
}

// RespondAt is the low-level form: leaf index of the committed file and its
// Merkle path (onchain.ContentProof).
func (c *StorageEscrowClient) RespondAt(ctx context.Context, escrowAddr string, index uint64, leaf []byte, proof [][32]byte) (string, error) {
	return c.sendTx(ctx, escrowAddr, EncodeRespond(index, leaf, proof), c.gasRespond, new(big.Int))
}

// ─── onchain.EscrowClient satisfaction ────────────────────────────────

// Compile-time assertion that StorageEscrowClient satisfies the
// pin-side EscrowClient interface declared in diststore/onchain.
var _ onchain.EscrowClient = (*StorageEscrowClient)(nil)

// PostBond posts the replicator's bond on the escrow at escrowAddress: it
// reads the escrow's bondAmount and token, approves the escrow to take the
// bond, then sends bondReplicator(). The escrow's constructor pulls its bond
// by transferFrom, so a bond sent without the approval reverts. Needs a
// Call source. Returns the bondReplicator tx hash.
func (c *StorageEscrowClient) PostBond(ctx context.Context, escrowAddress string) (string, error) {
	if !isHexAddress(escrowAddress) {
		return "", fmt.Errorf("plutus/blob: invalid escrow address %q", escrowAddress)
	}
	bond, err := c.readWord(ctx, escrowAddress, selBondAmount)
	if err != nil {
		return "", fmt.Errorf("plutus/blob: read bondAmount: %w", err)
	}
	tokenWord, err := c.readWord(ctx, escrowAddress, selToken)
	if err != nil {
		return "", fmt.Errorf("plutus/blob: read token: %w", err)
	}
	if _, err := c.sendTx(ctx, wordAddress(tokenWord), EncodeApprove(escrowAddress, new(big.Int).SetBytes(bond[:])), c.gasApprove, new(big.Int)); err != nil {
		return "", fmt.Errorf("plutus/blob: approve bond: %w", err)
	}
	return c.sendTx(ctx, escrowAddress, EncodeBondReplicator(), c.gasPostBond, new(big.Int))
}

// ReleaseWeekly sends releaseWeekly() to the escrow at escrowAddress, paying
// its replicator one week's fee once the week has ended. Anyone may send it;
// the seller's keeper does. Returns the tx hash.
func (c *StorageEscrowClient) ReleaseWeekly(ctx context.Context, escrowAddress string) (string, error) {
	return c.sendTx(ctx, escrowAddress, append([]byte(nil), selReleaseWeekly...), c.gasReleaseWeekly, new(big.Int))
}

// readWord eth_calls a no-argument getter at to and returns its 32-byte
// result.
func (c *StorageEscrowClient) readWord(ctx context.Context, to string, selector []byte) ([32]byte, error) {
	var w [32]byte
	if c.call == nil {
		return w, ErrNoCaller
	}
	out, err := c.call(ctx, to, append([]byte(nil), selector...))
	if err != nil {
		return w, err
	}
	if len(out) < 32 {
		return w, fmt.Errorf("plutus/blob: short result (%d bytes) from %s", len(out), to)
	}
	copy(w[:], out[:32])
	return w, nil
}

// ─── Internal tx plumbing ─────────────────────────────────────────────

// sendTx populates a legacy tx, signs it, and broadcasts. Factored out
// so every mutating method is a one-liner over this helper.
func (c *StorageEscrowClient) sendTx(ctx context.Context, to string, calldata []byte, gas uint64, value *big.Int) (string, error) {
	if c.signer == nil {
		return "", ErrNoSigner
	}
	if c.broadcaster == nil {
		return "", ErrNoBroadcaster
	}
	if c.nonceFn == nil {
		return "", errors.New("plutus/blob: no nonce source configured")
	}
	if c.gasPriceFn == nil {
		return "", errors.New("plutus/blob: no gas price source configured")
	}
	if !isHexAddress(to) {
		return "", fmt.Errorf("plutus/blob: invalid escrow address %q", to)
	}

	// The gas price is read first: a price refused (above a ceiling, not
	// positive) must not consume a nonce from a counter that advances on
	// every nonceFn call.
	gasPrice, err := c.gasPriceFn(ctx)
	if err != nil {
		return "", fmt.Errorf("plutus/blob: gas price lookup: %w", err)
	}
	if gasPrice == nil || gasPrice.Sign() <= 0 {
		return "", errors.New("plutus/blob: gas price must be positive")
	}
	nonce, err := c.nonceFn(ctx)
	if err != nil {
		return "", fmt.Errorf("plutus/blob: nonce lookup: %w", err)
	}

	tx := evmsign.LegacyTx{
		Nonce:      nonce,
		GasPrice:   gasPrice,
		GasLimit:   gas,
		To:         to,
		Value:      value,
		Data:       calldata,
		EVMChainID: c.evmChainID,
	}
	signed, err := c.signer.SignLegacyTx(ctx, tx)
	if err != nil {
		return "", fmt.Errorf("plutus/blob: sign tx: %w", err)
	}
	txHash, err := c.broadcaster.BroadcastTx(ctx, c.chainID, signed)
	if err != nil {
		return "", fmt.Errorf("plutus/blob: broadcast tx: %w", err)
	}
	return txHash, nil
}

// ─── Revert classification helpers ────────────────────────────────────

// IsBenignChallengeExpireRevert returns true when the given error from
// ExpireChallenge / ExpireChallengeAt is the contract's
// ChallengeWindowNotExpired / NoOpenChallenge revert — both indicate
// the replicator responded in time (either via Respond or by closing
// the challenge before expireChallenge fired), so the caller should
// treat the result as "no slashing needed" rather than a hard error.
//
// This is a best-effort substring match; the witness broadcaster wraps
// the revert reason in its error message. Callers that need precise
// classification (e.g. for metrics) should parse the revert-data hex
// themselves.
func IsBenignChallengeExpireRevert(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "ChallengeWindowNotExpired") ||
		strings.Contains(msg, "NoOpenChallenge") ||
		strings.Contains(msg, "0xec0f2a67") // rare: revert selector echoed by some rpcs
}

// ─── Helpers ──────────────────────────────────────────────────────────

// isHexAddress validates a 20-byte 0x-prefixed hex address.
func isHexAddress(s string) bool {
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	if len(s) != 40 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// ProofWindow returns the contract's CHALLENGE_WINDOW_SECONDS as a
// Go duration. Re-exported so callers that schedule an ExpireChallenge
// goroutine don't have to duplicate the magic number from the contract.
func ProofWindow() time.Duration { return 24 * time.Hour }
