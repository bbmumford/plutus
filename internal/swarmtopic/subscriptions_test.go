/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package swarmtopic

import (
	"errors"
	"testing"

	"github.com/bbmumford/swarm"
)

// capturingNode keeps the subscriber function the node was handed, so a test
// can run a delivery the node had already dispatched when Unsubscribe ran.
type capturingNode struct {
	*Loopback
	sub     swarm.Subscriber
	unsubed int
}

func (c *capturingNode) Subscribe(topic swarm.Topic, sub swarm.Subscriber) (swarm.Unsubscribe, error) {
	c.sub = sub
	return func() { c.unsubed++ }, nil
}

// A delivery the node dispatched before Unsubscribe ran reaches nothing, and
// a second Unsubscribe does not release the node's subscription again.
func TestUnsubscribeDropsADeliveryAlreadyDispatched(t *testing.T) {
	n := &capturingNode{Loopback: NewLoopback("self")}
	var r recv
	unsub, err := Subscribe(n, "plutus.t", &r)
	if err != nil || n.sub == nil {
		t.Fatalf("Subscribe = %v, captured %v", err, n.sub != nil)
	}
	unsub()
	unsub()
	_ = n.sub(swarm.Record{Topic: "plutus.t", NodeID: "peer-1", Body: []byte("late")})
	if len(r.got) != 0 {
		t.Fatalf("after Unsubscribe the receiver got %v", r.got)
	}
	if n.unsubed != 1 {
		t.Fatalf("the node's subscription was released %d times, want 1", n.unsubed)
	}
}

// Close releases every topic a service subscribed: nothing is delivered after
// it, the node keeps no subscriber, and a later Subscribe is refused.
func TestSubscriptionsCloseReleasesEveryTopic(t *testing.T) {
	n := NewLoopback("self")
	var r recv
	var s Subscriptions
	for _, topic := range []string{"plutus.a", "plutus.b"} {
		if err := s.Subscribe(n, topic, &r); err != nil {
			t.Fatal(err)
		}
	}
	kept := false
	s.Keep(func() { kept = true })
	if n.Subscribers("plutus.a") != 1 || n.Subscribers("plutus.b") != 1 {
		t.Fatal("Subscribe did not subscribe both topics")
	}
	s.Close()
	s.Close()
	n.Deliver(swarm.Record{Topic: "plutus.a", NodeID: "peer-1", Body: []byte("x")})
	if len(r.got) != 0 || n.Subscribers("plutus.a") != 0 || n.Subscribers("plutus.b") != 0 || !kept {
		t.Fatalf("after Close: got %v, subscribers %d/%d, kept handle released %v", r.got,
			n.Subscribers("plutus.a"), n.Subscribers("plutus.b"), kept)
	}
	if err := s.Subscribe(n, "plutus.a", &r); !errors.Is(err, ErrClosed) || n.Subscribers("plutus.a") != 0 {
		t.Fatalf("Subscribe after Close = %v with %d subscribers, want ErrClosed and none", err, n.Subscribers("plutus.a"))
	}
	late := false
	s.Keep(func() { late = true })
	if !late {
		t.Fatal("a handle kept after Close was not released at once")
	}
}

// A typed-nil node is no node: nothing is subscribed or sent, and nothing
// dereferences it.
func TestATypedNilNodeIsNoNode(t *testing.T) {
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("a typed-nil node was used: %v", p)
		}
	}()
	var lb *Loopback
	var r recv
	if _, err := Subscribe(lb, "plutus.t", &r); err != nil {
		t.Fatalf("Subscribe on a typed-nil node = %v", err)
	}
	if err := Broadcast(lb, "plutus.t", nil); !errors.Is(err, ErrNoNode) {
		t.Fatalf("Broadcast on a typed-nil node = %v, want ErrNoNode", err)
	}
	if err := Publish(lb, "plutus.t", "k", nil); !errors.Is(err, ErrNoNode) {
		t.Fatalf("Publish on a typed-nil node = %v, want ErrNoNode", err)
	}
}
