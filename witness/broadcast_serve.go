/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package witness

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/sha3"
)

// CapabilityBroadcast is the capability a witness registers when it serves
// broadcast requests; BroadcastTx names only such a witness.
const CapabilityBroadcast = "broadcast"

// TxSubmitter submits a signed transaction on a chain and returns its hash.
// A broadcast witness holds one per chain it serves (an EVM chain's
// eth_sendRawTransaction, for one).
type TxSubmitter interface {
	SubmitTx(ctx context.Context, chainID string, signedTx []byte) (string, error)
}

// Bounds of a broadcast witness: submissions running at once (more are
// dropped; other witnesses answer), each submission's time, and how many
// request IDs it remembers so the echo of a request (swarm delivers a node's
// own broadcasts to its own subscribers) or a replay is submitted once.
const (
	maxSubmitting   = 16
	submitTimeout   = 30 * time.Second
	maxSeenRequests = 4096
)

// Reputation steps a requester observes about the witness that answered or
// was asked: a hash its chain check finds is a confirmed answer; a hash that
// is not the transaction's own is a false one; a hash the chain check cannot
// find is unconfirmed; a named witness that never answers failed the request.
const (
	observeConfirmed   = 0.02
	observeFalseHash   = -0.25
	observeUnconfirmed = -0.1
	observeNoAnswer    = -0.05
)

// broadcastServer answers broadcast requests for the chains it holds a
// submitter for.
type broadcastServer struct {
	b      *BroadcastService
	key    ed25519.PrivateKey
	keyHex string
	submit map[string]TxSubmitter
	ctx    context.Context
	stop   context.CancelFunc
	slots  chan struct{}

	mu   sync.Mutex
	seen map[string]struct{}
	wg   sync.WaitGroup
}

// ServeBroadcasts makes this node a broadcast witness: it takes requests
// from the request topic for the chains in submitters that name this witness
// (or no witness), submits each, and answers with the hash or the error,
// signed by witness. Requesters admit the answer only when witness is
// registered with them, so the host also registers witness with
// CapabilityBroadcast for those chains. Close stops serving and waits for
// every submission in flight.
func (b *BroadcastService) ServeBroadcasts(witness ed25519.PrivateKey, submitters map[string]TxSubmitter) error {
	if len(witness) != ed25519.PrivateKeySize {
		return errors.New("witness: serving broadcasts needs the witness's private key")
	}
	if len(submitters) == 0 {
		return errors.New("witness: serving broadcasts needs a submitter for at least one chain")
	}
	b.mu.Lock()
	if b.server != nil {
		b.mu.Unlock()
		return errors.New("witness: already serving broadcasts")
	}
	ctx, stop := context.WithCancel(context.Background())
	s := &broadcastServer{b: b, key: witness, keyHex: hex.EncodeToString(witness.Public().(ed25519.PublicKey)),
		submit: submitters, ctx: ctx, stop: stop, slots: make(chan struct{}, maxSubmitting),
		seen: make(map[string]struct{})}
	b.server = s
	b.mu.Unlock()
	if err := b.subs.Subscribe(b.node, topicBroadcast, s); err != nil {
		stop()
		b.mu.Lock()
		b.server = nil
		b.mu.Unlock()
		return err
	}
	return nil
}

// OnBroadcast takes one request off the delivery goroutine.
func (s *broadcastServer) OnBroadcast(_ string, _ string, payload []byte) {
	var req broadcastRequest
	// A request carries a signed transaction or a query, never both.
	if json.Unmarshal(payload, &req) != nil || req.RequestID == "" || (len(req.SignedTx) == 0) == (req.Query == nil) {
		return
	}
	sub := s.submit[req.ChainID]
	if sub == nil || (req.Witness != "" && !strings.EqualFold(req.Witness, s.keyHex)) || s.ctx.Err() != nil {
		return
	}
	reader, reads := sub.(ChainReader)
	if req.Query != nil && !reads {
		return
	}
	s.mu.Lock()
	if _, dup := s.seen[req.RequestID]; dup {
		s.mu.Unlock()
		return
	}
	if len(s.seen) >= maxSeenRequests {
		s.seen = make(map[string]struct{})
	}
	s.seen[req.RequestID] = struct{}{}
	s.mu.Unlock()
	select {
	case s.slots <- struct{}{}:
	default:
		return
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() { <-s.slots }()
		ctx, cancel := context.WithTimeout(s.ctx, submitTimeout)
		defer cancel()
		if req.Query != nil {
			result, err := answerQuery(ctx, reader, req.ChainID, req.Query)
			if s.ctx.Err() != nil {
				return
			}
			_ = s.b.answerQuery(req.RequestID, queryDigest(req.ChainID, req.Query), result, err, s.key)
			return
		}
		hash, err := sub.SubmitTx(ctx, req.ChainID, req.SignedTx)
		if s.ctx.Err() != nil {
			return
		}
		errMsg := ""
		if err != nil {
			hash, errMsg = "", err.Error()
		}
		_ = s.b.Answer(req.RequestID, hash, errMsg, s.key)
	}()
}

func (s *broadcastServer) close() {
	s.stop()
	s.wg.Wait()
}

// ConfirmFunc reports whether txHash landed on chainID, checked by a source
// other than answeredBy, the witness whose answer is being judged; an error
// means it could not tell.
type ConfirmFunc func(ctx context.Context, chainID, txHash string, answeredBy ed25519.PublicKey) (bool, error)

// ObserveWitnesses has BroadcastTx record, signed by observer, what it saw of
// the witness that answered or was asked (see the observe constants). Only
// confirm (ConfirmByReceipt for a node with no chain RPC) earns a witness a
// positive observation; without one, a false hash (on an EVM chain, where the
// hash follows from the signed bytes) and a named witness's silence are still
// recorded. The check runs after BroadcastTx returns, for at most
// observeConfirmWindow, since a submitted transaction lands blocks later.
func (b *BroadcastService) ObserveWitnesses(observer ed25519.PrivateKey, confirm ConfirmFunc) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.observer, b.confirm = observer, confirm
}

// namedWitness is the best-ranked registered broadcast witness for chainID,
// or nil.
func (b *BroadcastService) namedWitness(chainID string) ed25519.PublicKey {
	return b.namedWitnessExcept(chainID, nil)
}

// evmTxHash is an EVM transaction's hash: keccak256 of its signed bytes.
// Bitcoin's txid is not computable that way, so its chains return false.
func evmTxHash(chainID string, signedTx []byte) (string, bool) {
	switch strings.ToLower(chainID) {
	case "bitcoin", "btc", "bitcoin-testnet", "bitcoin-regtest", "bitcoin-signet":
		return "", false
	}
	h := sha3.NewLegacyKeccak256()
	h.Write(signedTx)
	return "0x" + hex.EncodeToString(h.Sum(nil)), true
}

// observeAnswer records what this node saw of resp's witness for signedTx; a
// chain check runs on the service's own lifetime, not the request's.
func (b *BroadcastService) observeAnswer(chainID string, signedTx []byte, resp broadcastResponse) {
	b.mu.Lock()
	observer, confirm := b.observer, b.confirm
	b.mu.Unlock()
	if observer == nil || b.witnesses == nil || resp.Error != "" {
		return
	}
	answeredBy := ed25519.PublicKey(resp.WitnessPubKey)
	want, computable := evmTxHash(chainID, signedTx)
	switch {
	case computable && !strings.EqualFold(want, resp.TxHash):
		_ = b.witnesses.UpdateReputation(answeredBy, observeFalseHash, observer)
		return
	case confirm == nil:
		// The right hash proves nothing alone: anyone can compute it from
		// the signed bytes without submitting them.
		return
	}
	b.bgWG.Add(1)
	go func() {
		defer b.bgWG.Done()
		ctx, cancel := context.WithTimeout(b.bg, observeConfirmWindow)
		defer cancel()
		ok, err := confirm(ctx, chainID, resp.TxHash, answeredBy)
		if err != nil || b.bg.Err() != nil {
			return
		}
		delta := observeUnconfirmed
		if ok {
			delta = observeConfirmed
		}
		_ = b.witnesses.UpdateReputation(answeredBy, delta, observer)
	}()
}

// observeNoAnswer records that the named witness let a request time out.
func (b *BroadcastService) observeNoAnswer(named ed25519.PublicKey) {
	b.mu.Lock()
	observer := b.observer
	b.mu.Unlock()
	if observer == nil || named == nil || b.witnesses == nil {
		return
	}
	_ = b.witnesses.UpdateReputation(named, observeNoAnswer, observer)
}
