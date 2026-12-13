/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package witness

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/bbmumford/plutus/internal/swarmtopic"
)

// publishAndCollect publishes an attestation request and collects responses
// until the policy quorum is met or the timeout expires.
func (v *MeshVerifier) publishAndCollect(ctx context.Context, reqID string, req attestRequest, policy VerificationPolicy) ([]*ChainWitnessAttestation, error) {
	pr := &pendingRequest{
		done: make(chan struct{}, policy.MinWitnesses),
	}

	v.mu.Lock()
	v.pending[reqID] = pr
	v.mu.Unlock()

	defer func() {
		v.mu.Lock()
		delete(v.pending, reqID)
		v.mu.Unlock()
	}()

	payload, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("witness: marshal attest request: %w", err)
	}

	if err := swarmtopic.Broadcast(v.node, topicAttestRequest, payload); err != nil {
		return nil, fmt.Errorf("witness: publish attest request: %w", err)
	}

	// Derive a deadline from the policy timeout
	deadline := time.After(policy.Timeout)

	for {
		v.mu.Lock()
		count := len(pr.responses)
		v.mu.Unlock()

		if count >= policy.MinWitnesses {
			break
		}

		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("witness: attestation cancelled: %w", ctx.Err())
		case <-deadline:
			// Return what we have — caller decides if it's enough
			v.mu.Lock()
			result := make([]*ChainWitnessAttestation, len(pr.responses))
			copy(result, pr.responses)
			v.mu.Unlock()
			return result, nil
		case <-pr.done:
			// New response arrived, loop to check count
		}
	}

	v.mu.Lock()
	result := make([]*ChainWitnessAttestation, len(pr.responses))
	copy(result, pr.responses)
	v.mu.Unlock()

	// Record pairwise agreements for collusion detection
	for i := 0; i < len(result); i++ {
		for j := i + 1; j < len(result); j++ {
			if attestationsAgree(result[i], result[j]) {
				v.detector.RecordAgreement(
					string(result[i].WitnessPubKey),
					string(result[j].WitnessPubKey),
				)
			}
		}
	}

	return result, nil
}

// attestationsAgree returns true if two attestations report the same state
// for the same query. Agreement is determined by matching chain ID, tx hash,
// confirmation status, balance, and escrow state.
func attestationsAgree(a, b *ChainWitnessAttestation) bool {
	if a.ChainID != b.ChainID {
		return false
	}
	if a.TxHash != b.TxHash {
		return false
	}
	if a.Confirmed != b.Confirmed {
		return false
	}

	// Balance agreement
	if a.Balance != nil && b.Balance != nil {
		if a.Balance.Cmp(b.Balance) != 0 {
			return false
		}
	} else if (a.Balance == nil) != (b.Balance == nil) {
		return false
	}

	// Escrow state agreement (both nil = agree, both non-nil must match)
	if a.EscrowState != nil && b.EscrowState != nil {
		if !escrowSnapshotsMatch(a.EscrowState, b.EscrowState) {
			return false
		}
	} else if (a.EscrowState == nil) != (b.EscrowState == nil) {
		return false
	}

	return true
}

// escrowSnapshotsMatch returns true if two escrow snapshots describe the
// same state.
func escrowSnapshotsMatch(a, b *EscrowSnapshot) bool {
	if a.Address != b.Address || a.Buyer != b.Buyer || a.Seller != b.Seller {
		return false
	}
	if a.Status != b.Status {
		return false
	}
	if a.TimeoutAt != b.TimeoutAt {
		return false
	}

	// Amount comparison
	if a.Amount != nil && b.Amount != nil {
		return a.Amount.Cmp(b.Amount) == 0
	}
	return (a.Amount == nil) == (b.Amount == nil)
}
