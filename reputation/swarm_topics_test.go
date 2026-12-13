/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package reputation

import (
	"encoding/hex"
	"testing"

	"github.com/bbmumford/plutus/internal/swarmtopic"
	"github.com/bbmumford/swarm"
)

// Each record is published into its own slot (its signed digest) on its
// type's topic, so one recorder's records on one subject never replace each
// other on a peer.
func TestRecordPublishesEachRecordIntoItsOwnSlot(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	s := NewReputationService(n, nil)
	seller, buyer := newKeyPair(t), newKeyPair(t)
	recs := []ReputationRecord{
		signed(t, seller, buyer, TradeComplete, 1, "app1", "0xtx1"),
		signed(t, seller, buyer, TradeComplete, 1, "app1", "0xtx2"),
		signed(t, seller, buyer, Review, 1, "app1", "0xtx3"),
	}
	for _, r := range recs {
		if err := s.Record(r); err != nil {
			t.Fatal(err)
		}
	}
	sent := n.Sent()
	if len(sent) != len(recs) {
		t.Fatalf("sent %d messages, want %d", len(sent), len(recs))
	}
	for i, r := range recs {
		want := hex.EncodeToString(recordDigest(&r))
		if sent[i].Broadcast || sent[i].Key != want || sent[i].Topic != swarm.Topic(topicForType(r.Type)) {
			t.Fatalf("record %d sent as %+v, want key %s on %s", i, sent[i], want, topicForType(r.Type))
		}
	}
	if sent[0].Key == sent[1].Key {
		t.Fatal("two records of one recorder on one subject share a slot")
	}
}
