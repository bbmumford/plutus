/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package plutus

import (
	"testing"

	"github.com/bbmumford/plutus/canonical"
	"github.com/bbmumford/plutus/internal/swarmtopic"
	"github.com/bbmumford/plutus/witness"
	"github.com/bbmumford/swarm"
)

// plutusTopics are the topics the SDK's services subscribe on the host node.
func plutusTopics() []swarm.Topic {
	return []swarm.Topic{
		swarm.Topic(canonical.WitnessTopic()),
		swarm.Topic(witness.ReputationObservationTopic()),
		swarm.Topic(canonical.AttestResponseTopic()),
		swarm.Topic(canonical.BroadcastResponseTopic()),
		swarm.Topic(canonical.BalanceRequestTopic()),
		swarm.Topic(canonical.BalanceResponseTopic()),
		swarm.Topic(canonical.ArbitratorTopic()),
		swarm.Topic(canonical.RepTradesTopic()),
		swarm.Topic(canonical.RepReviewsTopic()),
	}
}

// StopServices releases every service's subscription on the host node, and
// an SDK built again on the same node is each topic's only subscriber.
func TestStopServicesReleasesEverySubscription(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	first, err := New(Config{Node: n})
	if err != nil {
		t.Fatal(err)
	}
	for _, topic := range plutusTopics() {
		if got := n.Subscribers(topic); got != 1 {
			t.Fatalf("%s has %d subscribers, want 1", topic, got)
		}
	}
	first.StopServices()
	first.StopServices()
	for _, topic := range plutusTopics() {
		if got := n.Subscribers(topic); got != 0 {
			t.Fatalf("%s has %d subscribers after StopServices, want 0", topic, got)
		}
	}
	second, err := New(Config{Node: n})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := second.Close(); err != nil {
			t.Errorf("Close of the rebuilt SDK: %v", err)
		}
	})
	for _, topic := range plutusTopics() {
		if got := n.Subscribers(topic); got != 1 {
			t.Fatalf("%s has %d subscribers after a rebuild, want 1", topic, got)
		}
	}
}

// Close releases the subscriptions too.
func TestCloseReleasesEverySubscription(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	sdk, err := New(Config{Node: n})
	if err != nil {
		t.Fatal(err)
	}
	if err := sdk.Close(); err != nil {
		t.Fatal(err)
	}
	for _, topic := range plutusTopics() {
		if got := n.Subscribers(topic); got != 0 {
			t.Fatalf("%s has %d subscribers after Close, want 0", topic, got)
		}
	}
}
