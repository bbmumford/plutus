/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package witness

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/bbmumford/plutus/internal/swarmtopic"
)

// ReputationObservation is one node's signed view of a witness: Observer's
// score for Witness at ObservedAt. A node publishes its observation of a
// witness into its own slot on the reputation topic, keyed by the witness's
// hex key, and the reputation a node uses for a witness is the median of the
// observations it holds (WitnessRegistry.Reputation).
type ReputationObservation struct {
	Witness    ed25519.PublicKey
	Observer   ed25519.PublicKey
	Score      float64
	ObservedAt time.Time
	Signature  []byte
}

// reputationObservationWire is an observation's wire form.
type reputationObservationWire struct {
	WitnessPubKey  []byte  `json:"witnessPubKey"`
	ObserverPubKey []byte  `json:"observerPubKey"`
	Score          float64 `json:"score"`
	ObservedAt     int64   `json:"observedAt"` // unix nanos
	Signature      []byte  `json:"signature"`
}

const (
	// observationDomain separates an observation's signature from every
	// other signature an observer's key makes.
	observationDomain = "plutus/witness-reputation-observation/v1"
	// maxObservationSkew bounds how far past this node's clock an
	// observation's stamp may run: newer wins per observer, so a far-future
	// stamp would hold the observer's slot against every later observation.
	maxObservationSkew = 5 * time.Minute
	// maxObservedWitnesses bounds the distinct witness keys a registry holds
	// observations for; a registered observer cannot grow it without limit
	// by observing keys no witness holds.
	maxObservedWitnesses = 65536
)

var (
	errObservationUnsigned     = errors.New("witness: the observation carries no observer key or signature")
	errObservationForged       = errors.New("witness: the observation's signature does not verify under its observer's key")
	errObservationScore        = errors.New("witness: an observation's score is outside [0, 1]")
	errObservationFuture       = errors.New("witness: the observation is stamped too far ahead of this node's clock")
	errObservationSelf         = errors.New("witness: a witness's observation of itself is not admitted")
	errObservationUnregistered = errors.New("witness: the observer is neither a registered witness nor a registered arbitrator")
	errObservationStale        = errors.New("witness: the observation is not newer than the one held from its observer")
	errObservationFull         = errors.New("witness: the registry holds observations for its most witness keys")
	errNoObserverKey           = errors.New("witness: observing needs the observer's private key")
)

// ReputationObservationTopic is the keyed topic observations travel on.
func ReputationObservationTopic() string { return topicWitnessReputation }

// observationSigningBytes is what an observer signs: the domain, the witness
// and observer keys, the score's IEEE-754 bits and the stamp, each key
// length-prefixed.
func observationSigningBytes(o *ReputationObservation) []byte {
	var b []byte
	put := func(v []byte) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
		b = append(b, v...)
	}
	put([]byte(observationDomain))
	put(o.Witness)
	put(o.Observer)
	b = binary.BigEndian.AppendUint64(b, math.Float64bits(o.Score))
	b = binary.BigEndian.AppendUint64(b, uint64(o.ObservedAt.UnixNano()))
	return b
}

func validScore(s float64) bool { return s >= 0 && s <= 1 }

// verify reports whether o carries its observer's valid signature.
func (o *ReputationObservation) verify() error {
	if len(o.Witness) != ed25519.PublicKeySize || len(o.Observer) != ed25519.PublicKeySize ||
		len(o.Signature) != ed25519.SignatureSize {
		return errObservationUnsigned
	}
	if !ed25519.Verify(o.Observer, observationSigningBytes(o), o.Signature) {
		return errObservationForged
	}
	return nil
}

func (o *ReputationObservation) wire() reputationObservationWire {
	return reputationObservationWire{
		WitnessPubKey:  []byte(o.Witness),
		ObserverPubKey: []byte(o.Observer),
		Score:          o.Score,
		ObservedAt:     o.ObservedAt.UnixNano(),
		Signature:      o.Signature,
	}
}

func decodeObservation(payload []byte) (ReputationObservation, error) {
	var w reputationObservationWire
	if err := json.Unmarshal(payload, &w); err != nil {
		return ReputationObservation{}, fmt.Errorf("witness: unmarshal observation: %w", err)
	}
	return ReputationObservation{
		Witness:    ed25519.PublicKey(w.WitnessPubKey),
		Observer:   ed25519.PublicKey(w.ObserverPubKey),
		Score:      w.Score,
		ObservedAt: time.Unix(0, w.ObservedAt),
		Signature:  w.Signature,
	}, nil
}

// StartReputation subscribes the registry to the peers' observations, judging
// each observer against this registry's witnesses and isArbitrator, which
// reports a registered arbitrator (nil: none). The plutus SDK calls it once
// the arbitrator registry exists, after the registry's own subscription, so
// the registrations a subscriber is replayed are known before the replayed
// observations are judged. Later calls do nothing; Close releases the
// subscription.
func (r *WitnessRegistry) StartReputation(isArbitrator func(ed25519.PublicKey) bool) {
	r.mu.Lock()
	if r.reputationStarted {
		r.mu.Unlock()
		return
	}
	r.reputationStarted = true
	r.isArbitrator = isArbitrator
	r.mu.Unlock()
	// A refusal is the node's own: a registry that hears no observation still
	// uses its own (Observe).
	_ = r.subs.Subscribe(r.node, topicWitnessReputation, reputationReceiver{r: r})
}

// reputationReceiver admits the observations peers publish.
type reputationReceiver struct{ r *WitnessRegistry }

// OnBroadcast implements swarmtopic.Receiver. A refused observation is
// dropped silently, as a refused registration is (OnBroadcast).
func (rr reputationReceiver) OnBroadcast(topic string, from string, payload []byte) {
	if topic != topicWitnessReputation {
		return
	}
	o, err := decodeObservation(payload)
	if err != nil {
		return
	}
	_ = rr.r.admitObservation(o, time.Now())
}

// admitObservation holds o when it qualifies (see the reputation topic's
// rules on each check below) and is newer than the observation held from
// its observer for its witness.
func (r *WitnessRegistry) admitObservation(o ReputationObservation, now time.Time) error {
	if err := o.verify(); err != nil {
		return err
	}
	if !validScore(o.Score) {
		return errObservationScore
	}
	if o.ObservedAt.After(now.Add(maxObservationSkew)) {
		return errObservationFuture
	}
	if bytes.Equal(o.Observer, o.Witness) {
		return errObservationSelf
	}
	observer := hex.EncodeToString(o.Observer)
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.ownObservers[observer] && !r.isObserverLocked(o.Observer) {
		return errObservationUnregistered
	}
	return r.holdLocked(hex.EncodeToString(o.Witness), observer, o)
}

// isObserverLocked reports whether pub is a registered witness or arbitrator,
// the observers whose observations count. r.mu is held.
func (r *WitnessRegistry) isObserverLocked(pub ed25519.PublicKey) bool {
	if _, ok := r.entries[hex.EncodeToString(pub)]; ok {
		return true
	}
	return r.isArbitrator != nil && r.isArbitrator(pub)
}

// holdLocked keeps o as observer's observation of witness when it is newer
// than the one held, within maxObservedWitnesses. r.mu is held.
func (r *WitnessRegistry) holdLocked(witness, observer string, o ReputationObservation) error {
	if r.observations == nil {
		r.observations = make(map[string]map[string]ReputationObservation)
	}
	byObserver, ok := r.observations[witness]
	if !ok {
		if len(r.observations) >= maxObservedWitnesses {
			return errObservationFull
		}
		byObserver = make(map[string]ReputationObservation)
		r.observations[witness] = byObserver
	}
	if held, ok := byObserver[observer]; ok && !o.ObservedAt.After(held.ObservedAt) {
		return errObservationStale
	}
	byObserver[observer] = o
	return nil
}

// Observe records observer's score for witness as this node's own
// observation, signed by observer, and publishes it into this node's slot for
// the witness on the reputation topic. Peers count it only when observer is
// a registered witness or arbitrator; this node always counts its own. The
// stamp is the clock's, moved past the observation held from observer, so
// each call replaces the last.
func (r *WitnessRegistry) Observe(witness ed25519.PublicKey, score float64, observer ed25519.PrivateKey) error {
	if len(witness) != ed25519.PublicKeySize {
		return fmt.Errorf("witness: invalid public key size %d", len(witness))
	}
	if len(observer) != ed25519.PrivateKeySize {
		return errNoObserverKey
	}
	if !validScore(score) {
		return errObservationScore
	}
	o := ReputationObservation{
		Witness:  append(ed25519.PublicKey(nil), witness...),
		Observer: observer.Public().(ed25519.PublicKey),
		Score:    score,
	}
	if bytes.Equal(o.Observer, o.Witness) {
		return errObservationSelf
	}
	witnessHex, observerHex := hex.EncodeToString(o.Witness), hex.EncodeToString(o.Observer)

	r.mu.Lock()
	o.ObservedAt = time.Now()
	if held, ok := r.observations[witnessHex][observerHex]; ok && !o.ObservedAt.After(held.ObservedAt) {
		o.ObservedAt = held.ObservedAt.Add(time.Nanosecond)
	}
	o.Signature = ed25519.Sign(observer, observationSigningBytes(&o))
	if r.ownObservers == nil {
		r.ownObservers = make(map[string]bool)
	}
	r.ownObservers[observerHex] = true
	err := r.holdLocked(witnessHex, observerHex, o)
	r.mu.Unlock()
	if err != nil {
		return err
	}

	data, err := json.Marshal(o.wire())
	if err != nil {
		return fmt.Errorf("witness: marshal observation: %w", err)
	}
	if err := swarmtopic.Publish(r.node, topicWitnessReputation, witnessHex, data); err != nil &&
		!errors.Is(err, swarmtopic.ErrNoNode) {
		return fmt.Errorf("witness: publish observation: %w", err)
	}
	return nil
}

// UpdateReputation moves this node's view of a registered witness by delta:
// it observes the reputation this node now uses for the witness plus delta,
// clamped to [0, 1], signed by observer (Observe).
func (r *WitnessRegistry) UpdateReputation(witness ed25519.PublicKey, delta float64, observer ed25519.PrivateKey) error {
	if r.Get(witness) == nil {
		return fmt.Errorf("witness: no registration found for the witness")
	}
	score := math.Min(1, math.Max(0, r.Reputation(witness)+delta))
	return r.Observe(witness, score, observer)
}

// Reputation returns the reputation this node uses for witness: the median of
// the observations it holds whose observer is this node's own or is still a
// registered witness or arbitrator, the witness's own excluded (an even count
// takes the mean of the middle two). With none held, the witness's
// registration's own value stands; an unknown witness has 0.
func (r *WitnessRegistry) Reputation(witness ed25519.PublicKey) float64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.reputationLocked(hex.EncodeToString(witness))
}

// reputationLocked is Reputation for the witness's hex key. r.mu is held.
func (r *WitnessRegistry) reputationLocked(witness string) float64 {
	var scores []float64
	for observer, o := range r.observations[witness] {
		if observer == witness {
			continue
		}
		if r.ownObservers[observer] || r.isObserverLocked(o.Observer) {
			scores = append(scores, o.Score)
		}
	}
	if len(scores) == 0 {
		if reg, ok := r.entries[witness]; ok {
			return reg.Reputation
		}
		return 0
	}
	sort.Float64s(scores)
	m := len(scores) / 2
	if len(scores)%2 == 1 {
		return scores[m]
	}
	return (scores[m-1] + scores[m]) / 2
}
