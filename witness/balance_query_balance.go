/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package witness

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/bbmumford/plutus/canonical"
	"github.com/bbmumford/plutus/internal/swarmtopic"
)

// QueryBalance asks the mesh for a balance on (q.ChainID, q.Address, q.Token)
// and applies a K-of-N quorum to the returned attestations. On cache hit
// within BalanceVerifierConfig.CacheTTL, returns immediately without mesh
// traffic.
func (v *BalanceVerifier) QueryBalance(ctx context.Context, q BalanceQuery) (*BalanceResult, error) {
	if q.ChainID == "" {
		return nil, errors.New("witness/balance: chainID required")
	}
	if q.Address == "" {
		return nil, errors.New("witness/balance: address required")
	}

	if cached := v.cache.Get(q.ChainID, q.Address, q.Token); cached != nil {
		return cached, nil
	}

	if len(q.RequestNonce) == 0 {
		q.RequestNonce = make([]byte, 16)
		if _, err := rand.Read(q.RequestNonce); err != nil {
			return nil, fmt.Errorf("witness/balance: generate nonce: %w", err)
		}
	}
	if q.MaxAgeSeconds == 0 {
		q.MaxAgeSeconds = 60
	}
	q.ProtocolFingerprint = canonical.ProtocolFingerprint()

	reqID := fmt.Sprintf("bal-%d", time.Now().UnixNano())
	pr := &balancePendingRequest{
		query: q,
		done:  make(chan struct{}, v.policy.MinWitnesses),
	}

	v.mu.Lock()
	v.pending[reqID] = pr
	v.mu.Unlock()
	defer func() {
		v.mu.Lock()
		delete(v.pending, reqID)
		v.mu.Unlock()
	}()

	envelope, err := json.Marshal(balanceRequestEnvelope{RequestID: reqID, Query: q})
	if err != nil {
		return nil, fmt.Errorf("witness/balance: marshal request: %w", err)
	}
	if err := swarmtopic.Broadcast(v.node, canonical.BalanceRequestTopic(), envelope); err != nil {
		return nil, fmt.Errorf("witness/balance: publish request: %w", err)
	}

	deadline := time.After(v.policy.Timeout)
	for {
		v.mu.Lock()
		count := len(pr.responses)
		v.mu.Unlock()
		if count >= v.policy.MinWitnesses {
			break
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("witness/balance: context cancelled: %w", ctx.Err())
		case <-deadline:
			goto evaluate
		case <-pr.done:
		}
	}

evaluate:
	v.mu.Lock()
	collected := make([]BalanceAttestation, len(pr.responses))
	copy(collected, pr.responses)
	v.mu.Unlock()

	result, err := v.applyQuorum(q, collected)
	if err != nil {
		return nil, err
	}
	v.cache.Put(q.ChainID, q.Address, q.Token, result)

	// Record each winning attester against the caller-supplied order context
	// (or the queried address as fallback) so the next settlement can credit
	// a share of the witness fee to them.
	orderKey := q.OrderContext
	if orderKey == "" {
		orderKey = q.ChainID + ":" + q.Address
	}
	for _, att := range result.Attestations {
		v.RecordBalanceAttestation(ed25519.PublicKey(att.WitnessPubKey), orderKey)
	}
	return result, nil
}

// applyQuorum buckets attestations by (balance, block_number) and returns the
// bucket with the most agreement — provided it clears policy.MinAgreement.
func (v *BalanceVerifier) applyQuorum(q BalanceQuery, atts []BalanceAttestation) (*BalanceResult, error) {
	type bucketKey struct {
		balance     string
		blockNumber uint64
	}
	buckets := make(map[bucketKey][]BalanceAttestation)
	for _, a := range atts {
		balStr := new(big.Int).SetBytes(a.Balance).String()
		key := bucketKey{balance: balStr, blockNumber: a.BlockNumber}
		buckets[key] = append(buckets[key], a)
	}

	var bestKey bucketKey
	var bestCount int
	for k, bucket := range buckets {
		if len(bucket) > bestCount {
			bestKey = k
			bestCount = len(bucket)
		}
	}

	if bestCount < v.policy.MinAgreement {
		return nil, fmt.Errorf("%w: got %d responses, %d agreed, need %d",
			ErrNoQuorum, len(atts), bestCount, v.policy.MinAgreement)
	}

	winning := buckets[bestKey]
	first := winning[0]
	return &BalanceResult{
		ChainID:        q.ChainID,
		Address:        q.Address,
		Token:          q.Token,
		Balance:        new(big.Int).SetBytes(first.Balance),
		Decimals:       first.Decimals,
		BlockNumber:    first.BlockNumber,
		QuorumCount:    uint64(bestCount),
		QuorumRequired: uint64(v.policy.MinAgreement),
		QuorumTotal:    uint64(len(atts)),
		Attestations:   atts,
	}, nil
}

// Run starts the witness-side loop: handles balance.request messages with the
// given ctx for provider-call cancellation. Returns when ctx is cancelled.
// Requires WitnessPrivKey and at least one Provider to be configured.
//
// Note: subscription to the request topic is performed by NewBalanceVerifier
// at construction time (provided WitnessPrivKey was set) so that subscribers
// are registered synchronously. Run exists to bind provider-side context and
// block until shutdown.
func (v *BalanceVerifier) Run(ctx context.Context) error {
	if len(v.privKey) != ed25519.PrivateKeySize {
		return errors.New("witness/balance: WitnessPrivKey not configured")
	}
	v.mu.Lock()
	if len(v.providers) == 0 {
		v.mu.Unlock()
		return errors.New("witness/balance: no ChainBalanceProviders registered")
	}
	v.mu.Unlock()

	// Bind the run-ctx to the already-registered request subscriber.
	v.setRunCtx(ctx)
	<-ctx.Done()
	return ctx.Err()
}

// setRunCtx swaps the request subscriber's context. Called by Run.
func (v *BalanceVerifier) setRunCtx(ctx context.Context) {
	v.mu.Lock()
	v.runCtx = ctx
	v.mu.Unlock()
}

// getRunCtx returns the current run context (or Background if none).
func (v *BalanceVerifier) getRunCtx() context.Context {
	v.mu.Lock()
	ctx := v.runCtx
	v.mu.Unlock()
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// handleRequest is called by the request-topic subscriber for each incoming
// query. It validates the fingerprint, calls the registered provider, signs
// the attestation, and publishes it on the response topic.
func (v *BalanceVerifier) handleRequest(ctx context.Context, payload []byte) {
	var env balanceRequestEnvelope
	if err := json.Unmarshal(payload, &env); err != nil {
		return
	}
	if env.Query.ProtocolFingerprint != "" &&
		env.Query.ProtocolFingerprint != canonical.ProtocolFingerprint() {
		return
	}

	v.mu.Lock()
	provider, ok := v.providers[env.Query.ChainID]
	v.mu.Unlock()
	if !ok {
		return // we don't serve this chain; silently ignore
	}

	queryCtx, cancel := context.WithTimeout(ctx, v.policy.Timeout)
	defer cancel()
	snap, err := provider.QueryBalance(queryCtx, env.Query.Address, env.Query.Token)
	if err != nil {
		return // let other witnesses respond; don't publish negative attestations
	}
	if snap.Balance == nil {
		snap.Balance = new(big.Int)
	}

	att := BalanceAttestation{
		ChainID:             env.Query.ChainID,
		Address:             env.Query.Address,
		Token:               env.Query.Token,
		Balance:             snap.Balance.Bytes(),
		Decimals:            snap.Decimals,
		BlockHash:           snap.BlockHash,
		BlockNumber:         snap.BlockNumber,
		Timestamp:           snap.Timestamp.Unix(),
		RequestNonce:        env.Query.RequestNonce,
		WitnessPubKey:       v.privKey.Public().(ed25519.PublicKey),
		ProtocolFingerprint: canonical.ProtocolFingerprint(),
	}
	if att.Timestamp == 0 {
		att.Timestamp = time.Now().Unix()
	}
	att.Signature = ed25519.Sign(v.privKey, balanceAttestationDigest(&att))

	// A verifier closed while the query ran answers nothing. ctx is
	// cancelled by an AfterFunc on its own goroutine, so it can still read
	// live just after Close returns; life is cancelled by Close itself.
	if ctx.Err() != nil || v.life.Err() != nil {
		return
	}
	resp := balanceResponse{RequestID: env.RequestID, Attestation: &att}
	data, err := json.Marshal(resp)
	if err != nil {
		return
	}
	_ = swarmtopic.Broadcast(v.node, canonical.BalanceResponseTopic(), data)
}

// handleResponse is called by the response-topic subscriber. It validates the
// attestation and delivers it to the matching pending request.
func (v *BalanceVerifier) handleResponse(payload []byte) {
	var resp balanceResponse
	if err := json.Unmarshal(payload, &resp); err != nil {
		return
	}
	if resp.Attestation == nil || resp.Error != "" {
		return
	}
	att := resp.Attestation

	// Reject attestations from a different fingerprint (fork isolation).
	localFP := canonical.ProtocolFingerprint()
	if localFP != "" && att.ProtocolFingerprint != localFP {
		return
	}
	if !verifyBalanceAttestation(att) {
		return
	}

	v.mu.Lock()
	pr, ok := v.pending[resp.RequestID]
	if !ok {
		v.mu.Unlock()
		return
	}

	// Replay guard: nonce must match the originating query.
	if len(pr.query.RequestNonce) > 0 &&
		!bytesEqual(att.RequestNonce, pr.query.RequestNonce) {
		v.mu.Unlock()
		return
	}

	// Stale guard: reject snapshots older than MaxAgeSeconds.
	if pr.query.MaxAgeSeconds > 0 {
		age := time.Now().Unix() - att.Timestamp
		if age > int64(pr.query.MaxAgeSeconds) {
			v.mu.Unlock()
			return
		}
	}

	// Duplicate-witness guard: only one attestation per witness pubkey.
	for _, existing := range pr.responses {
		if bytesEqual(existing.WitnessPubKey, att.WitnessPubKey) {
			v.mu.Unlock()
			return
		}
	}

	pr.responses = append(pr.responses, *att)
	v.mu.Unlock()

	select {
	case pr.done <- struct{}{}:
	default:
	}
}

// balanceAttestationDigest computes the canonical SHA-256 covering proto fields
// 1-10 of BalanceAttestation (everything except signature + fingerprint). The
// fingerprint is included via the Layer-4 fork-isolation check in
// handleResponse, not the signed digest.
func balanceAttestationDigest(a *BalanceAttestation) []byte {
	h := sha256.New()
	h.Write([]byte(a.ChainID))
	h.Write([]byte{0})
	h.Write([]byte(a.Address))
	h.Write([]byte{0})
	h.Write([]byte(a.Token))
	h.Write([]byte{0})
	h.Write(a.Balance)
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], a.Decimals)
	h.Write(u64[:])
	h.Write([]byte(a.BlockHash))
	h.Write([]byte{0})
	binary.BigEndian.PutUint64(u64[:], a.BlockNumber)
	h.Write(u64[:])
	binary.BigEndian.PutUint64(u64[:], uint64(a.Timestamp))
	h.Write(u64[:])
	h.Write(a.RequestNonce)
	h.Write(a.WitnessPubKey)
	return h.Sum(nil)
}

// verifyBalanceAttestation checks signature validity.
func verifyBalanceAttestation(a *BalanceAttestation) bool {
	if len(a.WitnessPubKey) != ed25519.PublicKeySize {
		return false
	}
	if len(a.Signature) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(a.WitnessPubKey, balanceAttestationDigest(a), a.Signature)
}

// bytesEqual is a tiny stdlib-free equality helper.
func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// balanceRequestSubscriber dispatches request-topic messages to handleRequest.
// The context is read lazily via v.getRunCtx() so late changes from Run take
// effect without requiring unsubscribe/resubscribe.
type balanceRequestSubscriber struct {
	v *BalanceVerifier
}

func (s *balanceRequestSubscriber) OnBroadcast(topic string, from string, payload []byte) {
	// Witness-side: only respond if we have a private key (configured by Run
	// caller or SDK wiring). Client-only deployments set no privKey and
	// silently ignore incoming requests.
	if len(s.v.privKey) != ed25519.PrivateKeySize {
		return
	}
	s.v.serveRequest(payload)
}

// balanceResponseSubscriber dispatches response-topic messages to handleResponse.
type balanceResponseSubscriber struct {
	v *BalanceVerifier
}

func (s *balanceResponseSubscriber) OnBroadcast(topic string, from string, payload []byte) {
	s.v.handleResponse(payload)
}
