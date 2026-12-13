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

type recv struct{ got [][3]string }

func (r *recv) OnBroadcast(topic, from string, payload []byte) {
	r.got = append(r.got, [3]string{topic, from, string(payload)})
}

// A peer's record reaches the receiver with from set to the sending node's
// NodeID, which the services key their per-peer state on.
func TestSubscribeDeliversThePeersNodeIDAsFrom(t *testing.T) {
	n := NewLoopback("self")
	var r recv
	if _, err := Subscribe(n, "plutus.t", &r); err != nil {
		t.Fatal(err)
	}
	n.Deliver(swarm.Record{Topic: "plutus.t", NodeID: "peer-1", Body: []byte("hi")})
	if len(r.got) != 1 || r.got[0] != [3]string{"plutus.t", "peer-1", "hi"} {
		t.Fatalf("delivered %v, want one (plutus.t, peer-1, hi)", r.got)
	}
}

// A tombstone carries no payload for a receiver to decode.
func TestSubscribeSkipsATombstone(t *testing.T) {
	n := NewLoopback("self")
	var r recv
	_, _ = Subscribe(n, "plutus.t", &r)
	n.Deliver(swarm.Record{Topic: "plutus.t", NodeID: "peer-1", Tombstone: true})
	if len(r.got) != 0 {
		t.Fatalf("a tombstone was delivered: %v", r.got)
	}
}

// Broadcast and Publish reach the node as a broadcast and as a keyed slot.
func TestBroadcastAndPublishReachTheNodeInTheirForm(t *testing.T) {
	n := NewLoopback("self")
	if err := Broadcast(n, "plutus.b", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := Publish(n, "plutus.s", "k1", []byte("y")); err != nil {
		t.Fatal(err)
	}
	s := n.Sent()
	if len(s) != 2 || s[0].Topic != "plutus.b" || !s[0].Broadcast || s[0].Key != "" ||
		s[1].Topic != "plutus.s" || s[1].Broadcast || s[1].Key != "k1" {
		t.Fatalf("sent %+v, want a broadcast on plutus.b then key k1 on plutus.s", s)
	}
}

// A service built with no node stays local: sends report ErrNoNode and a
// subscription is a no-op.
func TestNoNodeKeepsTheServiceLocal(t *testing.T) {
	if err := Broadcast(nil, "plutus.b", nil); !errors.Is(err, ErrNoNode) {
		t.Fatalf("Broadcast(nil) = %v, want ErrNoNode", err)
	}
	if err := Publish(nil, "plutus.s", "k", nil); !errors.Is(err, ErrNoNode) {
		t.Fatalf("Publish(nil) = %v, want ErrNoNode", err)
	}
	if _, err := Subscribe(nil, "plutus.t", &recv{}); err != nil {
		t.Fatalf("Subscribe(nil) = %v, want nil", err)
	}
}
