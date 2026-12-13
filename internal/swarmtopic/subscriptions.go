/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package swarmtopic

import (
	"errors"
	"sync"

	"github.com/bbmumford/swarm"
)

// ErrClosed is returned by Subscriptions.Subscribe after Close.
var ErrClosed = errors.New("plutus: the service is closed")

// Subscriptions holds the Unsubscribe of every topic a service subscribed on
// the host's node, so the service's Close releases all of them. The node is
// the host's and outlives the service: a subscription left behind keeps
// delivering to a stopped service, and a service built again on the same node
// would add a second subscriber. The zero value is ready to use.
type Subscriptions struct {
	mu     sync.Mutex
	unsubs []swarm.Unsubscribe
	closed bool
}

// Subscribe subscribes r to topic on n (see Subscribe) and keeps the handle
// for Close. After Close it subscribes nothing and returns ErrClosed.
func (s *Subscriptions) Subscribe(n Node, topic string, r Receiver) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	unsub, err := Subscribe(n, topic, r)
	if err != nil {
		return err
	}
	s.unsubs = append(s.unsubs, unsub)
	return nil
}

// Keep holds an Unsubscribe the service obtained elsewhere (a request
// handler's removal, a direct node subscription) for Close. After Close it
// runs u at once.
func (s *Subscriptions) Keep(u swarm.Unsubscribe) {
	if u == nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		u()
		return
	}
	s.unsubs = append(s.unsubs, u)
	s.mu.Unlock()
}

// Close releases every held subscription. It is safe to call more than once.
func (s *Subscriptions) Close() {
	s.mu.Lock()
	unsubs := s.unsubs
	s.unsubs = nil
	s.closed = true
	s.mu.Unlock()
	for _, u := range unsubs {
		u()
	}
}
