/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

// Package swarmtopic carries plutus's topics on the swarm node the host
// composes. A broadcast topic (witness requests and answers, balance
// queries) is sent with Broadcast and delivered to each subscriber once; a
// stateful topic (the witness, arbitrator and reputation registries) is
// published into the sender's keyed slot, so a node that subscribes later is
// replayed the current records and a node that was away is repaired.
package swarmtopic

import (
	"errors"
	"reflect"
	"sync"
	"sync/atomic"

	"github.com/bbmumford/swarm"
)

// Node is the part of the host's swarm node plutus's services use. The node
// swarm.New returns implements it.
type Node interface {
	swarm.Broadcaster
	Subscribe(topic swarm.Topic, sub swarm.Subscriber) (swarm.Unsubscribe, error)
	PublishKeyed(topic swarm.Topic, key string, body []byte) error
}

// Receiver is a service's handler for one topic's messages. from is the
// sending node's swarm NodeID, which swarm has bound to the record's signing
// key before delivery.
type Receiver interface {
	OnBroadcast(topic string, from string, payload []byte)
}

// ErrNoNode is returned by Broadcast and Publish when the service was built
// without a node: its state stays local and nothing reaches a peer.
var ErrNoNode = errors.New("plutus: no swarm node: the service is local only")

// Subscribe delivers every record on topic to r until the returned
// Unsubscribe runs. A tombstone carries no payload for r to decode, so it is
// not delivered. The node copies its subscriber list before it delivers, so a
// record it was already delivering when Unsubscribe ran would still arrive;
// Unsubscribe therefore also shuts r's gate, and r sees no record that had
// not reached it by then. Unsubscribe is safe to call more than once. A nil
// node subscribes nothing.
func Subscribe(n Node, topic string, r Receiver) (swarm.Unsubscribe, error) {
	if noNode(n) {
		return func() {}, nil
	}
	var shut atomic.Bool
	unsub, err := n.Subscribe(swarm.Topic(topic), func(rec swarm.Record) error {
		if rec.Tombstone || shut.Load() {
			return nil
		}
		r.OnBroadcast(string(rec.Topic), string(rec.NodeID), rec.Body)
		return nil
	})
	if err != nil {
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			shut.Store(true)
			unsub()
		})
	}, nil
}

// Broadcast sends payload on a broadcast topic.
func Broadcast(n Node, topic string, payload []byte) error {
	if noNode(n) {
		return ErrNoNode
	}
	return n.Broadcast(swarm.Topic(topic), payload)
}

// Publish writes payload into this node's slot for key on a stateful topic;
// each key converges on its newest record.
func Publish(n Node, topic, key string, payload []byte) error {
	if noNode(n) {
		return ErrNoNode
	}
	return n.PublishKeyed(swarm.Topic(topic), key, payload)
}

// noNode reports whether n is absent: a nil interface, or an interface that
// holds a nil pointer. A host that composed no node can hand a service a
// typed nil (a nil *Loopback, a nil node pointer), whose methods would
// dereference nil; it means no node, as a nil interface does.
func noNode(n Node) bool {
	if n == nil {
		return true
	}
	v := reflect.ValueOf(n)
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		return v.IsNil()
	}
	return false
}
