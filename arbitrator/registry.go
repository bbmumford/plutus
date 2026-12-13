/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package arbitrator

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/bbmumford/plutus/canonical"
	"github.com/bbmumford/plutus/internal/gossipstate"
	"github.com/bbmumford/plutus/internal/swarmtopic"

	"github.com/bbmumford/ledger/cache"
)

// topicArbitrators is resolved at init time from the protocol fingerprint
// for network isolation.
var topicArbitrators string

func init() {
	topicArbitrators = canonical.ArbitratorTopic()
}

const (
	// maxFeeBPS is the hard cap on arbitrator fee basis points.
	maxFeeBPS = 300

	// maxCategories limits the number of categories an arbitrator can register.
	maxCategories = 10

	// maxBioLength caps the bio field to prevent gossip abuse.
	maxBioLength = 1024
)

// ArbitratorProfile describes a registered arbitrator and their availability,
// fee structure, and expertise categories. Profiles are gossiped via the
// plutus.arbitrators StatefulMerge topic.
type ArbitratorProfile struct {
	PubKey       ed25519.PublicKey `json:"pubKey"`
	ChainAddrs   map[string]string `json:"chainAddrs"` // chainID -> chain address
	FeeBPS       uint32            `json:"feeBPS"`     // capped at 300
	Categories   []string          `json:"categories"` // expertise: "digital-goods", "services", "physical"
	Availability bool              `json:"availability"`
	Bio          string            `json:"bio"`
	Signature    []byte            `json:"signature"`
	RegisteredAt time.Time         `json:"registeredAt"`
}

// profileDigest computes the SHA-256 hash of all profile fields except Signature.
// This is the message that gets signed by the arbitrator.
func profileDigest(p *ArbitratorProfile) []byte {
	h := sha256.New()
	h.Write(p.PubKey)

	// Deterministic chain addresses: sort keys via JSON marshalling
	chainJSON, _ := json.Marshal(p.ChainAddrs)
	h.Write(chainJSON)

	var feeBuf [4]byte
	binary.BigEndian.PutUint32(feeBuf[:], p.FeeBPS)
	h.Write(feeBuf[:])

	catJSON, _ := json.Marshal(p.Categories)
	h.Write(catJSON)

	if p.Availability {
		h.Write([]byte{1})
	} else {
		h.Write([]byte{0})
	}

	h.Write([]byte(p.Bio))

	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], uint64(p.RegisteredAt.UnixNano()))
	h.Write(tsBuf[:])

	return h.Sum(nil)
}

// SignProfile signs the profile with the arbitrator's Ed25519 private key.
func SignProfile(p *ArbitratorProfile, privateKey ed25519.PrivateKey) error {
	if len(privateKey) != ed25519.PrivateKeySize {
		return fmt.Errorf("arbitrator: invalid private key size %d", len(privateKey))
	}
	digest := profileDigest(p)
	p.Signature = ed25519.Sign(privateKey, digest)
	return nil
}

// VerifyProfile checks that the profile's signature is valid.
func VerifyProfile(p *ArbitratorProfile) bool {
	if len(p.PubKey) != ed25519.PublicKeySize {
		return false
	}
	if len(p.Signature) != ed25519.SignatureSize {
		return false
	}
	digest := profileDigest(p)
	return ed25519.Verify(p.PubKey, digest, p.Signature)
}

// ArbitratorRegistry tracks arbitrator profiles via swarm gossip and Ledger
// storage. Each profile is published into its arbitrator key's slot on
// plutus.arbitrators.
type ArbitratorRegistry struct {
	node  swarmtopic.Node
	subs  swarmtopic.Subscriptions
	store *arbitratorStateStore
	cache *cache.DirectoryCache

	mu      sync.RWMutex
	entries map[string]*ArbitratorProfile // hex(pubkey) -> profile
}

// NewArbitratorRegistry creates a registry on the host's swarm node for
// gossip propagation and Ledger for persistent storage. A nil node keeps the
// registry local.
func NewArbitratorRegistry(node swarmtopic.Node, c *cache.DirectoryCache) *ArbitratorRegistry {
	r := &ArbitratorRegistry{
		node:    node,
		cache:   c,
		entries: make(map[string]*ArbitratorProfile),
	}
	r.store = &arbitratorStateStore{cache: c, registry: r}

	// A fresh Subscriptions is open, so the only refusal is the node's own,
	// and a service that hears nothing still works locally.
	_ = r.subs.Subscribe(node, topicArbitrators, r)
	return r
}

// Close releases the registry's subscription on the host's node, which
// outlives the registry: after Close no profile reaches it from the node. It
// is safe to call more than once.
func (r *ArbitratorRegistry) Close() {
	r.subs.Close()
}

// Register adds or updates an arbitrator profile. The profile must have a valid
// public key and signature, and the fee must not exceed the hard cap.
func (r *ArbitratorRegistry) Register(profile ArbitratorProfile) error {
	if len(profile.PubKey) != ed25519.PublicKeySize {
		return fmt.Errorf("arbitrator: invalid public key size %d", len(profile.PubKey))
	}
	if profile.FeeBPS > maxFeeBPS {
		return fmt.Errorf("arbitrator: fee %d BPS exceeds cap %d", profile.FeeBPS, maxFeeBPS)
	}
	if len(profile.ChainAddrs) == 0 {
		return fmt.Errorf("arbitrator: must have at least one chain address")
	}
	if len(profile.Categories) == 0 {
		return fmt.Errorf("arbitrator: must have at least one category")
	}
	if len(profile.Categories) > maxCategories {
		return fmt.Errorf("arbitrator: categories count %d exceeds limit %d", len(profile.Categories), maxCategories)
	}
	if len(profile.Bio) > maxBioLength {
		return fmt.Errorf("arbitrator: bio length %d exceeds limit %d", len(profile.Bio), maxBioLength)
	}
	if !VerifyProfile(&profile) {
		return fmt.Errorf("arbitrator: invalid signature")
	}
	if profile.RegisteredAt.IsZero() {
		profile.RegisteredAt = time.Now()
	}

	key := hex.EncodeToString(profile.PubKey)

	r.mu.Lock()
	r.entries[key] = &profile
	r.mu.Unlock()

	// Persist the registration through the state store, then publish it
	// into this arbitrator key's slot for remote peers.
	payload, err := json.Marshal(profile)
	if err != nil {
		return fmt.Errorf("arbitrator: marshal profile: %w", err)
	}

	if err := r.store.Apply(payload); err != nil {
		return fmt.Errorf("arbitrator: apply to state store: %w", err)
	}
	if err := swarmtopic.Publish(r.node, topicArbitrators, key, payload); err != nil && !errors.Is(err, swarmtopic.ErrNoNode) {
		return fmt.Errorf("arbitrator: publish profile: %w", err)
	}

	return nil
}

// Unregister withdraws the arbitrator whose key is priv: it removes the
// registration and publishes an unavailable profile, signed by priv, into the
// arbitrator key's slot so remote peers learn about the withdrawal. The
// profile must be signed by the arbitrator: merge (local and on every peer)
// refuses a profile whose signature does not verify, and the registry holds
// no arbitrator's private key.
func (r *ArbitratorRegistry) Unregister(priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("arbitrator: invalid private key size %d", len(priv))
	}
	pubkey := priv.Public().(ed25519.PublicKey)
	key := hex.EncodeToString(pubkey)

	r.mu.Lock()
	existing, ok := r.entries[key]
	if !ok {
		r.mu.Unlock()
		return fmt.Errorf("arbitrator: no registration found for %s", key[:16])
	}
	delete(r.entries, key)
	r.mu.Unlock()

	// Publish a tombstone: an unavailable profile with a newer timestamp so
	// remote peers merge it and mark this arbitrator as removed.
	tombstone := *existing
	tombstone.Availability = false
	tombstone.RegisteredAt = time.Now()
	if err := SignProfile(&tombstone, priv); err != nil {
		return fmt.Errorf("arbitrator: sign tombstone: %w", err)
	}

	payload, err := json.Marshal(tombstone)
	if err != nil {
		return fmt.Errorf("arbitrator: marshal tombstone: %w", err)
	}

	if err := r.store.Apply(payload); err != nil {
		return fmt.Errorf("arbitrator: apply tombstone to state store: %w", err)
	}
	if err := swarmtopic.Publish(r.node, topicArbitrators, key, payload); err != nil && !errors.Is(err, swarmtopic.ErrNoNode) {
		return fmt.Errorf("arbitrator: publish tombstone: %w", err)
	}

	return nil
}

// Find returns arbitrators matching the given category and chain ID.
// Results are filtered by availability. Both category and chainID can be empty
// to match all.
func (r *ArbitratorRegistry) Find(category, chainID string) []ArbitratorProfile {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var results []ArbitratorProfile
	for _, prof := range r.entries {
		if !prof.Availability {
			continue
		}

		// Category filter
		if category != "" {
			found := false
			for _, cat := range prof.Categories {
				if cat == category {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}

		// Chain ID filter
		if chainID != "" {
			if _, ok := prof.ChainAddrs[chainID]; !ok {
				continue
			}
		}

		results = append(results, *prof)
	}

	return results
}

// Get returns the profile for a specific public key, or false if not found.
func (r *ArbitratorRegistry) Get(pubkey ed25519.PublicKey) (*ArbitratorProfile, bool) {
	key := hex.EncodeToString(pubkey)
	r.mu.RLock()
	defer r.mu.RUnlock()
	prof, ok := r.entries[key]
	if !ok {
		return nil, false
	}
	cp := *prof
	return &cp, true
}

// All returns all registered arbitrator profiles.
func (r *ArbitratorRegistry) All() []ArbitratorProfile {
	r.mu.RLock()
	defer r.mu.RUnlock()
	result := make([]ArbitratorProfile, 0, len(r.entries))
	for _, prof := range r.entries {
		result = append(result, *prof)
	}
	return result
}

// Count returns the number of registered arbitrators.
func (r *ArbitratorRegistry) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.entries)
}

// OnBroadcast implements swarmtopic.Receiver. It receives gossiped arbitrator
// profiles and merges them into the local registry.
func (r *ArbitratorRegistry) OnBroadcast(topic string, from string, payload []byte) {
	if topic != topicArbitrators {
		return
	}

	var profile ArbitratorProfile
	if err := json.Unmarshal(payload, &profile); err != nil {
		return
	}
	// A refused profile is dropped silently: gossip is best-effort.
	_ = r.merge(&profile)
}

// merge admits one profile a peer sent, by gossip (OnBroadcast) or by state
// sync (arbitratorStateStore.Apply), under the same rule: a key of the right
// size, a fee within maxFeeBPS, a signature VerifyProfile accepts, and a
// RegisteredAt later than the entry held. Both paths go through it so that a
// peer cannot place on one path a profile the other refuses.
func (r *ArbitratorRegistry) merge(profile *ArbitratorProfile) error {
	if len(profile.PubKey) != ed25519.PublicKeySize {
		return fmt.Errorf("arbitrator: invalid public key in profile")
	}
	if profile.FeeBPS > maxFeeBPS {
		return fmt.Errorf("arbitrator: fee %d bps above the %d bps ceiling", profile.FeeBPS, maxFeeBPS)
	}
	if !VerifyProfile(profile) {
		return fmt.Errorf("arbitrator: the profile's signature does not verify")
	}

	key := hex.EncodeToString(profile.PubKey)

	r.mu.Lock()
	defer r.mu.Unlock()

	existing, ok := r.entries[key]
	if ok && !profile.RegisteredAt.After(existing.RegisteredAt) {
		return nil
	}
	r.entries[key] = profile
	return nil
}

// arbitratorStateStore is the registry's persistence path and record-set
// view. It wraps the Ledger cache for persistent storage
// and the in-memory registry for fast lookups.
type arbitratorStateStore struct {
	cache    *cache.DirectoryCache
	registry *ArbitratorRegistry
}

// Fingerprint summarises every arbitrator record (gossipstate.Fingerprint).
func (s *arbitratorStateStore) Fingerprint() uint64 {
	return gossipstate.Fingerprint(s.Snapshot())
}

// Snapshot returns every arbitrator profile as a JSON record; a profile
// that fails to marshal is left out so it does not block the rest.
func (s *arbitratorStateStore) Snapshot() [][]byte {
	s.registry.mu.RLock()
	defer s.registry.mu.RUnlock()

	records := make([][]byte, 0, len(s.registry.entries))
	for _, prof := range s.registry.entries {
		data, err := json.Marshal(prof)
		if err != nil {
			continue
		}
		records = append(records, data)
	}
	return records
}

// Delta returns the full snapshot: a profile's RegisteredAt is stamped by
// its author, not by the local Apply, so filtering on it would drop a
// profile that reached this node after the peer's watermark.
func (s *arbitratorStateStore) Delta(_ time.Time) [][]byte {
	return s.Snapshot()
}

// Apply admits an incoming arbitrator record through the registry's merge,
// the rule gossip uses: a record whose signature does not verify is refused.
func (s *arbitratorStateStore) Apply(data []byte) error {
	var profile ArbitratorProfile
	if err := json.Unmarshal(data, &profile); err != nil {
		return fmt.Errorf("arbitrator: unmarshal state record: %w", err)
	}
	return s.registry.merge(&profile)
}
