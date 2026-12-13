/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package witness

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"math/big"
	"sort"
	"sync"
	"time"

	"github.com/bbmumford/plutus/canonical"
	"github.com/bbmumford/plutus/internal/swarmtopic"
)

// ErrNoQuorum is returned when a balance query collects responses but fewer
// than policy.MinAgreement witnesses agreed on the same (balance, block_number).
var ErrNoQuorum = errors.New("witness/balance: no quorum on balance query")

// BalanceSnapshot is the raw chain-side reading returned by a
// ChainBalanceProvider. Witnesses use this to assemble a signed
// BalanceAttestation.
type BalanceSnapshot struct {
	Balance     *big.Int
	Decimals    uint64
	BlockHash   string
	BlockNumber uint64
	Timestamp   time.Time
}

// ChainBalanceProvider is the chain-specific adapter that a witness uses to
// read an address's balance. Implementations live in adapter/evm/balance.go
// and adapter/btc/balance.go. A provider is registered per chain_id on the
// BalanceVerifier via its Config; witnesses only serve queries for chains
// they have a registered provider for.
type ChainBalanceProvider interface {
	// QueryBalance returns the current balance for (addr, token) on the
	// provider's chain. token is empty for the chain's native asset (ETH,
	// POL, BTC...) and a contract address for ERC20-style tokens.
	QueryBalance(ctx context.Context, addr, token string) (BalanceSnapshot, error)
}

// BalanceQuery is the client-side request for a quorum-verified balance.
// Mirrors proto/plutus.BalanceQuery but kept as a native Go type for ergonomic
// internal use; the wire format is JSON-marshaled from this struct (matching
// the existing verifier.go attestRequest pattern).
type BalanceQuery struct {
	ChainID             string `json:"chainId"`
	Address             string `json:"address"`
	Token               string `json:"token,omitempty"`
	MaxAgeSeconds       uint64 `json:"maxAgeSeconds"`
	RequestNonce        []byte `json:"requestNonce"`
	ProtocolFingerprint string `json:"protocolFingerprint"`
	// OrderContext is a caller-chosen correlation string used to credit the
	// attesting witnesses at settlement time. When empty, attesters are
	// credited under the queried address. Not sent on the wire — witnesses
	// never see this, it only drives local bookkeeping.
	OrderContext string `json:"-"`
}

// BalanceAttestation is a witness's signed balance observation.
type BalanceAttestation struct {
	ChainID             string `json:"chainId"`
	Address             string `json:"address"`
	Token               string `json:"token,omitempty"`
	Balance             []byte `json:"balance"`
	Decimals            uint64 `json:"decimals"`
	BlockHash           string `json:"blockHash"`
	BlockNumber         uint64 `json:"blockNumber"`
	Timestamp           int64  `json:"timestamp"`
	RequestNonce        []byte `json:"requestNonce"`
	WitnessPubKey       []byte `json:"witnessPubkey"`
	Signature           []byte `json:"signature"`
	ProtocolFingerprint string `json:"protocolFingerprint"`
}

// BalanceResult is the outcome of a client-side balance query, once the
// verifier has collected and bucketed enough attestations.
type BalanceResult struct {
	ChainID        string
	Address        string
	Token          string
	Balance        *big.Int
	Decimals       uint64
	BlockNumber    uint64
	QuorumCount    uint64
	QuorumRequired uint64
	QuorumTotal    uint64
	Attestations   []BalanceAttestation
}

// balanceResponse is the wire envelope combining a request_id with the
// attestation. Witnesses publish one of these per query on the response topic.
type balanceResponse struct {
	RequestID   string              `json:"requestId"`
	Attestation *BalanceAttestation `json:"attestation"`
	Error       string              `json:"error,omitempty"`
}

// balanceRequestEnvelope carries a BalanceQuery with a request_id so client
// and witnesses can correlate responses to the originating request. Not to be
// confused with the wire BalanceQuery itself — the request_id is transport
// metadata that never reaches the witness's signed attestation.
type balanceRequestEnvelope struct {
	RequestID string       `json:"requestId"`
	Query     BalanceQuery `json:"query"`
}

// balancePendingRequest holds the in-flight state for one client-side query.
type balancePendingRequest struct {
	query     BalanceQuery
	responses []BalanceAttestation
	done      chan struct{}
}

// BalanceVerifierConfig configures a BalanceVerifier. All fields are optional;
// zero values produce sensible defaults.
type BalanceVerifierConfig struct {
	// Policy is the K-of-N quorum for balance queries. Defaults to BalancePolicy.
	Policy VerificationPolicy

	// CacheTTL is the TTL for the client-side balance cache. Defaults to 30s.
	CacheTTL time.Duration

	// Providers maps chain_id to the ChainBalanceProvider a witness will use
	// to serve queries. Leaving this nil or empty is valid for client-only
	// verifiers (they still publish queries and collect responses).
	Providers map[string]ChainBalanceProvider

	// WitnessPrivKey is the Ed25519 private key witnesses sign attestations
	// with. Required for Run() (witness side); unused by QueryBalance().
	WitnessPrivKey ed25519.PrivateKey
}

// BalanceVerifier implements witness-mesh balance queries. A single instance
// serves both roles: as a client it publishes queries and collects attestations
// via QueryBalance; as a witness it subscribes to requests, reads the chain via
// its registered providers, and publishes signed attestations via Run.
//
// PRIVACY NOTE: the verifier does NOT implement query mixing or
// dummy-address batching. Every witness sees every queried (address, token).
// Layer-B per-order keys cover transaction privacy but main-wallet balance
// queries are observable. Callers who care should use short-lived derived
// addresses for the queries they want to hide.
type BalanceVerifier struct {
	node      swarmtopic.Node
	subs      swarmtopic.Subscriptions
	policy    VerificationPolicy
	providers map[string]ChainBalanceProvider
	privKey   ed25519.PrivateKey
	cache     *balanceCache

	mu      sync.Mutex
	pending map[string]*balancePendingRequest
	runCtx  context.Context // set by Run; used for provider QueryBalance calls

	// life ends at Close (stopLife), which cancels every request still
	// being answered; serving holds one token per request being answered.
	life     context.Context
	stopLife context.CancelFunc
	serving  chan struct{}

	// attestLog tracks recent successful BalanceAttestations so a subsequent
	// settlement can credit the witnesses that produced them. Keyed by
	// orderContext (caller-supplied correlation — typically order ID or
	// address); each entry is a bounded FIFO of witness pubkeys (hex).
	attestLog map[string]*attestationWindow
}

// attestationWindow is a bounded FIFO of recent balance attesters for one
// order context. Both a count and a time cap apply.
type attestationWindow struct {
	entries []attestationEntry
}

type attestationEntry struct {
	witnessHex string
	at         time.Time
}

const (
	// balanceAttestWindowSize bounds the number of attestations remembered per
	// order context. Matches the "last 100 queries" cap in the task brief.
	balanceAttestWindowSize = 100
	// balanceAttestWindowTTL bounds the age of attestations eligible for
	// settlement credit. Matches the 24h cap in the task brief.
	balanceAttestWindowTTL = 24 * time.Hour
)

// NewBalanceVerifier constructs a BalanceVerifier on the host's swarm
// engine. It subscribes to the balance.response topic immediately so client
// QueryBalance calls can collect responses.
func NewBalanceVerifier(node swarmtopic.Node, cfg BalanceVerifierConfig) *BalanceVerifier {
	policy := cfg.Policy
	if policy.MinAgreement == 0 {
		policy = BalancePolicy
	}
	providers := cfg.Providers
	if providers == nil {
		providers = make(map[string]ChainBalanceProvider)
	}
	v := &BalanceVerifier{
		node:      node,
		policy:    policy,
		providers: providers,
		privKey:   cfg.WitnessPrivKey,
		cache:     newBalanceCache(cfg.CacheTTL),
		pending:   make(map[string]*balancePendingRequest),
		attestLog: make(map[string]*attestationWindow),
		serving:   make(chan struct{}, maxConcurrentBalanceRequests),
	}
	v.life, v.stopLife = context.WithCancel(context.Background())
	// A fresh Subscriptions is open, so the only refusal is the node's own,
	// and a service that hears nothing still works locally.
	_ = v.subs.Subscribe(node, canonical.BalanceResponseTopic(), &balanceResponseSubscriber{v: v})
	// Register the request subscriber unconditionally; handleRequest is a
	// no-op when no provider serves the queried chain. Doing it here rather
	// than in Run avoids a startup race where the client publishes before
	// witnesses finish goroutine scheduling.
	_ = v.subs.Subscribe(node, canonical.BalanceRequestTopic(), &balanceRequestSubscriber{v: v})
	return v
}

// maxConcurrentBalanceRequests bounds the balance requests a witness answers
// at once. Each holds a chain query open, and requests arrive from any peer.
const maxConcurrentBalanceRequests = 16

// Close releases the verifier's subscriptions on the host's node, which
// outlives the verifier, and cancels every request still being answered:
// after Close nothing reaches the verifier from the node and it answers
// nothing more. It is safe to call more than once.
func (v *BalanceVerifier) Close() {
	v.stopLife()
	v.subs.Close()
}

// serveRequest answers one balance request on its own goroutine: the node
// delivers records on its delivery goroutine, which a subscriber must not
// block, while the answer waits on a chain query. The answer is broadcast
// when the query completes. A request beyond maxConcurrentBalanceRequests
// is dropped (other witnesses answer it), and none is served after Close.
func (v *BalanceVerifier) serveRequest(payload []byte) {
	if v.life.Err() != nil {
		return
	}
	select {
	case v.serving <- struct{}{}:
	default:
		return
	}
	body := append([]byte(nil), payload...)
	go func() {
		defer func() { <-v.serving }()
		ctx, cancel := context.WithCancel(v.getRunCtx())
		defer cancel()
		stop := context.AfterFunc(v.life, cancel)
		defer stop()
		v.handleRequest(ctx, body)
	}()
}

// RegisterProvider adds or replaces the ChainBalanceProvider for a chain.
// Safe to call after Run has started.
func (v *BalanceVerifier) RegisterProvider(chainID string, provider ChainBalanceProvider) {
	v.mu.Lock()
	v.providers[chainID] = provider
	v.mu.Unlock()
}

// RecordBalanceAttestation credits the given witness for a successful balance
// attestation served in the context of orderContext. The attestation is held
// in a bounded per-context FIFO (size balanceAttestWindowSize, TTL
// balanceAttestWindowTTL); subsequent settlement of orderContext can fetch
// the attesters via RecentBalanceAttesters and split the witness fee among
// them. orderContext is a caller-chosen correlation string — typically the
// order ID or the queried address — and may be empty, in which case the
// call is a no-op (i.e. the caller is opting out of settlement credit).
func (v *BalanceVerifier) RecordBalanceAttestation(witnessPubkey ed25519.PublicKey, orderContext string) {
	if orderContext == "" || len(witnessPubkey) != ed25519.PublicKeySize {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	win, ok := v.attestLog[orderContext]
	if !ok {
		win = &attestationWindow{}
		v.attestLog[orderContext] = win
	}
	win.entries = append(win.entries, attestationEntry{
		witnessHex: hex.EncodeToString(witnessPubkey),
		at:         time.Now(),
	})
	// Trim to window size.
	if over := len(win.entries) - balanceAttestWindowSize; over > 0 {
		win.entries = win.entries[over:]
	}
}

// RecentBalanceAttesters returns the distinct hex-encoded witness pubkeys that
// have attested balance queries for orderContext within the most recent
// balanceAttestWindowSize entries and balanceAttestWindowTTL time window.
// Entries that exceed the TTL are pruned as a side effect. Returns an empty
// slice (never nil-check required at call sites) if no attestations match.
func (v *BalanceVerifier) RecentBalanceAttesters(orderContext string) []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	win, ok := v.attestLog[orderContext]
	if !ok {
		return nil
	}
	cutoff := time.Now().Add(-balanceAttestWindowTTL)
	// Drop expired entries from the front (entries appended in time order).
	i := 0
	for i < len(win.entries) && win.entries[i].at.Before(cutoff) {
		i++
	}
	if i > 0 {
		win.entries = win.entries[i:]
	}
	if len(win.entries) == 0 {
		delete(v.attestLog, orderContext)
		return nil
	}
	seen := make(map[string]struct{}, len(win.entries))
	out := make([]string, 0, len(win.entries))
	for _, e := range win.entries {
		if _, dup := seen[e.witnessHex]; dup {
			continue
		}
		seen[e.witnessHex] = struct{}{}
		out = append(out, e.witnessHex)
	}
	return out
}

// SplitWitnessFee produces a per-witness distribution map over the given
// attesters such that the values sum to witnessFee exactly. The split is equal,
// and the remainder integer truncation leaves goes to the attester whose name
// sorts first, so no wei/sats are lost and every node computes the same split
// whatever order its attesters arrived in (RecentBalanceAttesters returns them
// in the order this node received them). An attester named more than once is one recipient: the shares
// are counted over distinct attesters, because the map holds one entry per
// attester and a repeated name would otherwise overwrite its own share and
// leave the rest of the fee unassigned. Returns nil when attesters is empty
// (the caller pays the whole fee to a single recipient) or when witnessFee is
// non-positive.
func SplitWitnessFee(witnessFee *big.Int, attesters []string) map[string]*big.Int {
	if witnessFee == nil || witnessFee.Sign() <= 0 || len(attesters) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(attesters))
	distinct := make([]string, 0, len(attesters))
	for _, k := range attesters {
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		distinct = append(distinct, k)
	}
	sort.Strings(distinct)
	attesters = distinct
	n := big.NewInt(int64(len(attesters)))
	share := new(big.Int).Quo(witnessFee, n)
	remainder := new(big.Int).Sub(witnessFee, new(big.Int).Mul(share, n))
	out := make(map[string]*big.Int, len(attesters))
	for i, k := range attesters {
		amt := new(big.Int).Set(share)
		if i == 0 {
			amt.Add(amt, remainder) // absorb truncation dust
		}
		out[k] = amt
	}
	return out
}

// QueryCached returns the cached BalanceResult for (chainID, address, token)
// or nil if none exists / it has expired. Non-blocking; safe to call from UI
// paths like publishState that must not issue a mesh roundtrip.
func (v *BalanceVerifier) QueryCached(chainID, address, token string) *BalanceResult {
	return v.cache.Get(chainID, address, token)
}
