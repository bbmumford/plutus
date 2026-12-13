/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package blob

import (
	"errors"
	"sync"
)

// ErrNoEscrowForCID is returned when the high-level per-CID methods are
// called for a CID that has no registered escrow contract address.
var ErrNoEscrowForCID = errors.New("plutus/blob: no escrow contract registered for cid")

// EscrowRegistry resolves a CID (as a 32-byte hash, matching the
// contract's immutable cidHash = keccak256(cid-ASCII)) to the deployed
// PlutusStorageEscrow address on the target chain. The proof-of-storage
// loop populates this as it observes pin acceptances on the mesh.
//
// Callers that do not yet track (cid → contract) mappings can inject
// NoopRegistry; the high-level methods will then return
// ErrNoEscrowForCID and the challenger loop will log-and-skip rather
// than cause a build-time import edge.
type EscrowRegistry interface {
	EscrowAddressForCID(cid [32]byte) (string, bool)
}

// NoopRegistry is a zero-knowledge registry. Useful for tests and for
// runtimes that haven't wired CID→address bookkeeping yet.
type NoopRegistry struct{}

// EscrowAddressForCID always reports "no mapping".
func (NoopRegistry) EscrowAddressForCID(_ [32]byte) (string, bool) { return "", false }

// MemoryRegistry is the trivial in-memory implementation of
// EscrowRegistry. Safe for concurrent use.
type MemoryRegistry struct {
	mu sync.RWMutex
	m  map[[32]byte]string
}

// NewMemoryRegistry builds an empty MemoryRegistry.
func NewMemoryRegistry() *MemoryRegistry { return &MemoryRegistry{m: make(map[[32]byte]string)} }

// Set records cid → addr. An empty addr clears the entry.
func (r *MemoryRegistry) Set(cid [32]byte, addr string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if addr == "" {
		delete(r.m, cid)
		return
	}
	r.m[cid] = addr
}

// EscrowAddressForCID implements EscrowRegistry.
func (r *MemoryRegistry) EscrowAddressForCID(cid [32]byte) (string, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	addr, ok := r.m[cid]
	return addr, ok
}
