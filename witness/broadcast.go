/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package witness

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/bbmumford/plutus/canonical"
	"github.com/bbmumford/plutus/internal/swarmtopic"
)

// topicBroadcast and topicBroadcastResponse are resolved at init time from
// the protocol fingerprint for network isolation.
var (
	topicBroadcast         string
	topicBroadcastResponse string
)

func init() {
	topicBroadcast = canonical.BroadcastTopic()
	topicBroadcastResponse = canonical.BroadcastResponseTopic()
}

// broadcastRequest is the wire format for a transaction broadcast request.
// Witnesses that have RPC access to the target chain pick these up, submit
// the signed transaction, and publish the resulting txHash back on the
// response topic.
type broadcastRequest struct {
	RequestID string `json:"requestId"`
	ChainID   string `json:"chainId"`
	SignedTx  []byte `json:"signedTx"`
	// Witness is the hex key of the witness asked to submit, the best
	// ranked broadcast witness the requester knows for the chain; empty asks
	// any. Only that witness answers, so a timeout is that witness's.
	Witness string `json:"witness,omitempty"`
	// Query, set instead of SignedTx, asks the witness to read the chain
	// (see QueryChain); a request carrying both is refused.
	Query *chainQuery `json:"query,omitempty"`
}

// broadcastResponse is the wire format for a broadcast result. It is signed
// by the witness that submitted the transaction: WitnessPubKey is its
// registered witness key and Signature that key's signature over the
// response (responseSigningBytes). A requester admits a response only from a
// witness its WitnessRegistry holds, and only when the signature verifies.
type broadcastResponse struct {
	RequestID string `json:"requestId"`
	TxHash    string `json:"txHash"`
	Error     string `json:"error,omitempty"`
	// Result is a chain query's JSON-RPC result and QueryDigest the digest
	// of the query it answers (queryDigest), so a signed answer cannot be
	// replayed onto another query; both are empty on a broadcast's answer.
	Result        json.RawMessage `json:"result,omitempty"`
	QueryDigest   []byte          `json:"queryDigest,omitempty"`
	WitnessPubKey []byte          `json:"witnessPubKey"`
	Signature     []byte          `json:"signature"`
}

// responseDomain separates a broadcast response's signature from every other
// signature a witness key makes.
const responseDomain = "plutus/broadcast-response/v1"

var (
	errResponseUnsigned    = errors.New("witness: the broadcast response carries no witness signature")
	errResponseForged      = errors.New("witness: the broadcast response's signature does not verify")
	errResponseNotAWitness = errors.New("witness: the broadcast response's key is not a registered witness")
)

// responseSigningBytes is what the answering witness signs: the domain, the
// request ID (so an answer does not replay onto another request), the
// transaction hash, the error, a query's result and digest, and the witness's
// key, each length-prefixed.
func responseSigningBytes(r *broadcastResponse) []byte {
	var b []byte
	put := func(v []byte) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
		b = append(b, v...)
	}
	put([]byte(responseDomain))
	put([]byte(r.RequestID))
	put([]byte(r.TxHash))
	put([]byte(r.Error))
	put(r.Result)
	put(r.QueryDigest)
	put(r.WitnessPubKey)
	return b
}

// admitResponse admits r only when it carries a registered witness's key and
// that key's valid signature; with no registry, none is admitted.
func (b *BroadcastService) admitResponse(r *broadcastResponse) error {
	if len(r.WitnessPubKey) != ed25519.PublicKeySize || len(r.Signature) != ed25519.SignatureSize {
		return errResponseUnsigned
	}
	if b.witnesses == nil || b.witnesses.Get(ed25519.PublicKey(r.WitnessPubKey)) == nil {
		return errResponseNotAWitness
	}
	if !ed25519.Verify(ed25519.PublicKey(r.WitnessPubKey), responseSigningBytes(r), r.Signature) {
		return errResponseForged
	}
	return nil
}

// BroadcastService relays signed transactions to the chain via the witness
// mesh. Browser WASM nodes that cannot connect to chain RPCs directly publish
// their signed transactions here; witness nodes with chain access pick them
// up and submit them.
//
// A single long-lived subscriber is registered on the response topic to
// avoid subscriber leaks. Pending requests are tracked in a map and routed
// by request ID.
type BroadcastService struct {
	node      swarmtopic.Node
	subs      swarmtopic.Subscriptions
	witnesses *WitnessRegistry

	mu       sync.Mutex
	pending  map[string]*awaitedAnswer // requestID -> the request waiting
	server   *broadcastServer          // set by ServeBroadcasts
	observer ed25519.PrivateKey        // set by ObserveWitnesses
	confirm  ConfirmFunc

	// bg bounds the chain checks observations wait on; Close ends it and
	// waits for them.
	bg     context.Context
	bgStop context.CancelFunc
	bgWG   sync.WaitGroup
}

// NewBroadcastService creates a broadcast service on the host's swarm node.
// It registers a single subscriber on the response topic that demultiplexes
// responses to pending requests, admitting only those a witness in witnesses
// signed (nil admits none). A nil node keeps the service local: a broadcast
// then fails with swarmtopic.ErrNoNode.
func NewBroadcastService(node swarmtopic.Node, witnesses *WitnessRegistry) *BroadcastService {
	b := &BroadcastService{
		node:      node,
		witnesses: witnesses,
		pending:   make(map[string]*awaitedAnswer),
	}
	b.bg, b.bgStop = context.WithCancel(context.Background())
	// One subscriber for the service's life, released by Close.
	// A fresh Subscriptions is open, so the only refusal is the node's own,
	// and a service that hears nothing still works locally.
	_ = b.subs.Subscribe(node, topicBroadcastResponse, b)
	return b
}

// Close releases the service's subscription on the host's node, which
// outlives the service: after Close no response reaches it from the node. It
// is safe to call more than once.
func (b *BroadcastService) Close() {
	b.subs.Close()
	b.bgStop()
	b.bgWG.Wait()
	b.mu.Lock()
	s := b.server
	b.mu.Unlock()
	if s != nil {
		s.close()
	}
}

// awaitedAnswer is a request waiting for its answer: only an answer from
// witness (any registered witness when nil) carrying digest, the query's
// digest (nil for a broadcast), is delivered on ch.
type awaitedAnswer struct {
	ch      chan broadcastResponse
	witness ed25519.PublicKey
	digest  []byte
}

// await registers a request before it is published, so its answer cannot
// arrive first; the returned func forgets it.
func (b *BroadcastService) await(reqID string, witness ed25519.PublicKey, digest []byte) (chan broadcastResponse, func()) {
	ch := make(chan broadcastResponse, 1)
	b.mu.Lock()
	b.pending[reqID] = &awaitedAnswer{ch: ch, witness: witness, digest: digest}
	b.mu.Unlock()
	return ch, func() {
		b.mu.Lock()
		delete(b.pending, reqID)
		b.mu.Unlock()
	}
}

// OnBroadcast implements swarmtopic.Receiver. It demultiplexes broadcast
// responses to the correct pending request by request ID. A response no
// registered witness signed is dropped before it reaches the request: the
// IDs are guessable, and any node on the topic could otherwise answer first
// with any transaction hash. A request that named a witness takes only that
// witness's answer, and a query only an answer to its own digest; any other
// leaves the request waiting.
func (b *BroadcastService) OnBroadcast(topic string, from string, payload []byte) {
	var resp broadcastResponse
	if err := json.Unmarshal(payload, &resp); err != nil {
		return
	}
	if b.admitResponse(&resp) != nil {
		return
	}

	b.mu.Lock()
	p, ok := b.pending[resp.RequestID]
	if ok && ((p.witness != nil && !bytes.Equal(p.witness, resp.WitnessPubKey)) || !bytes.Equal(p.digest, resp.QueryDigest)) {
		ok = false
	}
	if ok {
		delete(b.pending, resp.RequestID) // one-shot: remove after first response
	}
	b.mu.Unlock()

	if ok {
		select {
		case p.ch <- resp:
		default:
		}
	}
}

// BroadcastTx publishes a signed transaction on the plutus.broadcast topic and
// waits for a witness to submit it and return the txHash. Returns an error if
// no witness responds within the context deadline.
func (b *BroadcastService) BroadcastTx(ctx context.Context, chainID string, signedTx []byte) (string, error) {
	if len(signedTx) == 0 {
		return "", fmt.Errorf("witness: signed transaction is empty")
	}
	if chainID == "" {
		return "", fmt.Errorf("witness: chain ID is required")
	}

	reqID := fmt.Sprintf("bc-%d", time.Now().UnixNano())

	named := b.namedWitness(chainID)
	req := broadcastRequest{
		RequestID: reqID,
		ChainID:   chainID,
		SignedTx:  signedTx,
	}
	if named != nil {
		req.Witness = hex.EncodeToString(named)
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return "", fmt.Errorf("witness: marshal broadcast request: %w", err)
	}

	// Register the pending request before publishing to avoid races, and
	// forget it on exit so a cancelled request leaves nothing behind.
	responseCh, forget := b.await(reqID, named, nil)
	defer forget()

	// Publish the request.
	if err := swarmtopic.Broadcast(b.node, topicBroadcast, payload); err != nil {
		return "", fmt.Errorf("witness: publish broadcast request: %w", err)
	}

	// Wait for response or timeout.
	select {
	case <-ctx.Done():
		b.observeNoAnswer(named)
		return "", fmt.Errorf("witness: broadcast timed out: %w", ctx.Err())
	case resp := <-responseCh:
		b.observeAnswer(chainID, signedTx, resp)
		if resp.Error != "" {
			return "", fmt.Errorf("witness: broadcast failed: %s", resp.Error)
		}
		return resp.TxHash, nil
	}
}

// Answer publishes a witness's result for a broadcast request it took from
// the request topic: the transaction hash it submitted, or errMsg, signed by
// witness, the key the requesters' WitnessRegistry holds for it.
func (b *BroadcastService) Answer(requestID, txHash, errMsg string, witness ed25519.PrivateKey) error {
	if len(witness) != ed25519.PrivateKeySize {
		return fmt.Errorf("witness: answering a broadcast needs the witness's private key")
	}
	resp := broadcastResponse{
		RequestID:     requestID,
		TxHash:        txHash,
		Error:         errMsg,
		WitnessPubKey: append([]byte(nil), witness.Public().(ed25519.PublicKey)...),
	}
	resp.Signature = ed25519.Sign(witness, responseSigningBytes(&resp))
	payload, err := json.Marshal(resp)
	if err != nil {
		return fmt.Errorf("witness: marshal broadcast response: %w", err)
	}
	if err := swarmtopic.Broadcast(b.node, topicBroadcastResponse, payload); err != nil {
		return fmt.Errorf("witness: publish broadcast response: %w", err)
	}
	return nil
}
