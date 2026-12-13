/*
 * Copyright (c) 2026 Brandon Miller-Mumford. Licensed under the MIT License; see LICENSE.
 */
package reputation

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"
)

// Two nodes that each applied one different record must not report the
// same fingerprint, or a digest comparison would skip the exchange that
// brings them together.
func TestReputationStateStore_FingerprintDiffersForDifferentRecords(t *testing.T) {
	t.Parallel()
	subject := newKeyPair(t)
	recorder := newKeyPair(t)
	fingerprintAfter := func(tx string) uint64 {
		svc := newIntegrationService(t)
		cfg := svc.stores[topicRepTrades]
		data, _ := json.Marshal(signed(t, subject, recorder, TradeComplete, 1, "app", tx))
		if err := cfg.Apply(data); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		return cfg.Fingerprint()
	}
	if fingerprintAfter("0xfp-a") == fingerprintAfter("0xfp-b") {
		t.Error("nodes holding different records reported the same fingerprint")
	}
}

func TestReputationStateStore_Apply(t *testing.T) {
	t.Parallel()
	svc := newIntegrationService(t)
	subject := newKeyPair(t)
	recorder := newKeyPair(t)
	rec := signed(t, subject, recorder, Review, 1, "app", "0xapply-1")
	data, _ := json.Marshal(rec)

	cfg := svc.stores[topicRepReviews]
	if err := cfg.Apply(data); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	// Score should reflect the applied record.
	s := svc.Score(subject.pub)
	if s.AvgRating == 0 {
		t.Error("Apply should have introduced rated record")
	}
}

func TestReputationStateStore_Apply_Malformed(t *testing.T) {
	t.Parallel()
	svc := newIntegrationService(t)
	cfg := svc.stores[topicRepTrades]
	if err := cfg.Apply([]byte("not-json")); err == nil {
		t.Error("expected unmarshal error")
	}
	// Short subject pubkey.
	rec := ReputationRecord{SubjectPubKey: []byte{1, 2}, Timestamp: time.Now()}
	data, _ := json.Marshal(rec)
	if err := cfg.Apply(data); err == nil {
		t.Error("expected short subject-key error")
	}
}

func TestTopicForType(t *testing.T) {
	t.Parallel()
	if topicForType(Review) != topicRepReviews {
		t.Error("Review must route to reviews topic")
	}
	if topicForType(TradeComplete) != topicRepTrades {
		t.Error("TradeComplete must route to trades topic")
	}
	if topicForType(Dispute) != topicRepTrades {
		t.Error("Dispute must route to trades topic (default)")
	}
}

func TestValidateRecord_EmptyTimestamp(t *testing.T) {
	t.Parallel()
	subject, _, _ := ed25519.GenerateKey(rand.Reader)
	recorder, recorderPriv, _ := ed25519.GenerateKey(rand.Reader)
	rec := &ReputationRecord{
		SubjectPubKey:  subject,
		RecorderPubKey: recorder,
		Score:          0,
		// Timestamp zero.
	}
	_ = SignRecord(rec, recorderPriv)
	if err := validateRecord(rec); err == nil {
		t.Error("expected timestamp required")
	}
}

func TestValidateRecord_LongComment(t *testing.T) {
	t.Parallel()
	subject, _, _ := ed25519.GenerateKey(rand.Reader)
	recorder, recorderPriv, _ := ed25519.GenerateKey(rand.Reader)
	rec := &ReputationRecord{
		SubjectPubKey:  subject,
		RecorderPubKey: recorder,
		Score:          0,
		Comment:        string(make([]byte, maxCommentLength+1)),
		Timestamp:      time.Now(),
	}
	_ = SignRecord(rec, recorderPriv)
	if err := validateRecord(rec); err == nil {
		t.Error("expected long comment error")
	}
}
