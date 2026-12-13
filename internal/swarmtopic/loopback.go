/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package swarmtopic

import (
	"sync"

	"github.com/bbmumford/swarm"
)

// Sent is one message a Loopback was asked to send: Key is empty and
// Broadcast true for a broadcast, Key names the slot for a keyed publish.
type Sent struct {
	Topic     swarm.Topic
	Key       string
	Broadcast bool
	Body      []byte
}

// Loopback is a Node that reaches no peer: Broadcast and PublishKeyed
// deliver to this node's own subscribers, as a swarm node with no transport
// does, and PublishKeyed keeps the newest body per (topic, key) for a later
// Subscribe to replay. Deliver injects a record as if a peer had sent it.
// The services' tests compose their node from it.
type Loopback struct {
	ID swarm.NodeID

	mu    sync.Mutex
	subs  map[swarm.Topic]map[int]swarm.Subscriber
	next  int
	slots map[swarm.Topic]map[string]swarm.Record
	sent  []Sent
}

// NewLoopback returns a Loopback whose records carry id as their NodeID.
func NewLoopback(id swarm.NodeID) *Loopback {
	return &Loopback{
		ID:    id,
		subs:  make(map[swarm.Topic]map[int]swarm.Subscriber),
		slots: make(map[swarm.Topic]map[string]swarm.Record),
	}
}

// Broadcast implements Node.
func (l *Loopback) Broadcast(topic swarm.Topic, body []byte) error {
	r := swarm.Record{Topic: topic, NodeID: l.ID, Body: append([]byte(nil), body...), Broadcast: true}
	l.mu.Lock()
	l.sent = append(l.sent, Sent{Topic: topic, Broadcast: true, Body: r.Body})
	l.mu.Unlock()
	l.Deliver(r)
	return nil
}

// PublishKeyed implements Node.
func (l *Loopback) PublishKeyed(topic swarm.Topic, key string, body []byte) error {
	r := swarm.Record{Topic: topic, NodeID: l.ID, Key: key, Body: append([]byte(nil), body...)}
	l.mu.Lock()
	l.sent = append(l.sent, Sent{Topic: topic, Key: key, Body: r.Body})
	if l.slots[topic] == nil {
		l.slots[topic] = make(map[string]swarm.Record)
	}
	l.slots[topic][key] = r
	l.mu.Unlock()
	l.Deliver(r)
	return nil
}

// Subscribe implements Node: sub is first replayed every kept record on
// topic, then sees each later one.
func (l *Loopback) Subscribe(topic swarm.Topic, sub swarm.Subscriber) (swarm.Unsubscribe, error) {
	l.mu.Lock()
	if l.subs[topic] == nil {
		l.subs[topic] = make(map[int]swarm.Subscriber)
	}
	id := l.next
	l.next++
	l.subs[topic][id] = sub
	replay := make([]swarm.Record, 0, len(l.slots[topic]))
	for _, r := range l.slots[topic] {
		replay = append(replay, r)
	}
	l.mu.Unlock()
	for _, r := range replay {
		_ = sub(r)
	}
	return func() {
		l.mu.Lock()
		delete(l.subs[topic], id)
		l.mu.Unlock()
	}, nil
}

// Deliver hands r to every subscriber of its topic.
func (l *Loopback) Deliver(r swarm.Record) {
	l.mu.Lock()
	subs := make([]swarm.Subscriber, 0, len(l.subs[r.Topic]))
	for _, s := range l.subs[r.Topic] {
		subs = append(subs, s)
	}
	l.mu.Unlock()
	for _, s := range subs {
		_ = s(r)
	}
}

// Sent returns every message sent so far, in order.
func (l *Loopback) Sent() []Sent {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Sent(nil), l.sent...)
}

// Subscribers returns how many subscribers topic has.
func (l *Loopback) Subscribers(topic swarm.Topic) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.subs[topic])
}
