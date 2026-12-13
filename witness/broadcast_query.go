/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package witness

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"time"

	"github.com/bbmumford/plutus/internal/swarmtopic"
)

// ChainReader answers a read-only JSON-RPC query on its chain. A broadcast
// witness whose submitter for a chain also implements it answers chain
// queries for that chain (adapter/evm's EVMClient does).
type ChainReader interface {
	QueryChain(ctx context.Context, chainID, method string, params json.RawMessage) (json.RawMessage, error)
}

// chainQuery is a request's read: a JSON-RPC method and its params.
type chainQuery struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

// readMethods are the JSON-RPC methods a witness answers over the relay: the
// reads a node with no chain RPC needs to sign, send and confirm its own
// transactions. Anything that sends or changes state is refused, on both
// sides, so the query path never becomes a second, unsigned send path.
var readMethods = map[string]bool{
	"eth_getTransactionReceipt": true,
	"eth_getTransactionCount":   true,
	"eth_call":                  true,
	"eth_gasPrice":              true,
	"eth_blockNumber":           true,
	"eth_getBalance":            true,
	"eth_chainId":               true,
}

// IsReadMethod reports whether a witness answers method over the relay.
func IsReadMethod(method string) bool { return readMethods[method] }

// ErrNotAReadMethod: a chain query for a method outside readMethods.
var ErrNotAReadMethod = errors.New("witness: the relay answers read-only chain queries only")

// ErrNoQueryWitness: no registered broadcast witness for the chain other than
// the one excluded, so nobody can be named to answer.
var ErrNoQueryWitness = errors.New("witness: no registered broadcast witness can answer this chain query")

// ErrTooFewQueryWitnesses: fewer than two registered broadcast witnesses for
// the chain, so a read the node acts on with money or a bond cannot be agreed
// and the action is refused.
var ErrTooFewQueryWitnesses = errors.New("witness: a chain read the node acts on needs two registered broadcast witnesses")

// ErrWitnessesDisagree: the two witnesses asked the same chain read answered
// it differently, so neither answer is acted on.
var ErrWitnessesDisagree = errors.New("witness: two witnesses answered the same chain read differently")

// ErrReadNotAtABlock: a read whose answer depends on its block named a tag
// ("latest", "pending") instead of a block number, so two honest witnesses
// at different heads could answer it differently; it is refused before
// anything is sent.
var ErrReadNotAtABlock = errors.New("witness: a chain read the node acts on names its block number")

// blockNamedMethods are the reads whose answer is fixed once their block is
// named (the block is their last param): the two witnesses' answers must be
// byte-equal. A receipt and the chain id are fixed without a block.
var blockNamedMethods = map[string]bool{
	"eth_call":                true,
	"eth_getBalance":          true,
	"eth_getTransactionCount": true,
}

// lowerOfTwoMethods are the reads two honest witnesses answer from their own
// node's state (its gas price, its head): the agreed answer is the lower of
// the two quantities, so neither witness alone can raise it.
var lowerOfTwoMethods = map[string]bool{
	"eth_gasPrice":    true,
	"eth_blockNumber": true,
}

// blockNumberParam matches a JSON-RPC block number (a hex quantity).
var blockNumberParam = regexp.MustCompile(`^"0x(0|[1-9a-fA-F][0-9a-fA-F]*)"$`)

// namesItsBlock reports whether params' last element is a block number.
func namesItsBlock(params json.RawMessage) bool {
	var list []json.RawMessage
	if json.Unmarshal(params, &list) != nil || len(list) == 0 {
		return false
	}
	return blockNumberParam.Match(bytes.TrimSpace(list[len(list)-1]))
}

// quantity decodes a JSON-RPC hex quantity answer.
func quantity(res json.RawMessage) (*big.Int, bool) {
	var s string
	if json.Unmarshal(res, &s) != nil || !blockNumberParam.MatchString(`"`+s+`"`) {
		return nil, false
	}
	return new(big.Int).SetString(s[2:], 16)
}

// queryDomain separates a query's digest from every other hash.
const queryDomain = "plutus/chain-query/v1"

// queryDigest binds an answer to the query it answers: the chain, the method
// and the params, each length-prefixed.
func queryDigest(chainID string, q *chainQuery) []byte {
	var b []byte
	put := func(v []byte) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
		b = append(b, v...)
	}
	put([]byte(queryDomain))
	put([]byte(chainID))
	put([]byte(q.Method))
	put(q.Params)
	sum := sha256.Sum256(b)
	return sum[:]
}

// answerQuery runs q on reader, refusing any method outside readMethods.
func answerQuery(ctx context.Context, reader ChainReader, chainID string, q *chainQuery) (json.RawMessage, error) {
	if !IsReadMethod(q.Method) {
		return nil, ErrNotAReadMethod
	}
	return reader.QueryChain(ctx, chainID, q.Method, q.Params)
}

// answerQuery publishes a witness's signed answer to a chain query: the
// result, or the error, bound to the query's digest. The result is signed
// compacted, the form json.Marshal sends it in, so a node that answers with
// whitespace still gives an answer the requester can verify.
func (b *BroadcastService) answerQuery(requestID string, digest []byte, result json.RawMessage, qerr error, witness ed25519.PrivateKey) error {
	var compact bytes.Buffer
	if qerr == nil && json.Compact(&compact, result) == nil {
		result = compact.Bytes()
	}
	resp := broadcastResponse{
		RequestID:     requestID,
		Result:        result,
		QueryDigest:   digest,
		WitnessPubKey: append([]byte(nil), witness.Public().(ed25519.PublicKey)...),
	}
	if qerr != nil {
		resp.Result, resp.Error = nil, qerr.Error()
	}
	resp.Signature = ed25519.Sign(witness, responseSigningBytes(&resp))
	payload, err := json.Marshal(resp)
	if err != nil {
		return fmt.Errorf("witness: marshal query answer: %w", err)
	}
	return swarmtopic.Broadcast(b.node, topicBroadcastResponse, payload)
}

// QueryChain reads chainID through the relay. The node acts on what it reads
// (a nonce, a gas price, an eth_call that verifies an escrow, all of which
// spend money or a bond), so the two best-ranked distinct registered
// broadcast witnesses for the chain are each asked, and only each named
// witness's signed answer to this query is taken. A read fixed at a block
// names its block number (blockNamedMethods; a tag is refused with
// ErrReadNotAtABlock) and, like a receipt or the chain id, is returned only
// when both answers are byte-equal; a gas price or head (lowerOfTwoMethods)
// is the lower of the two answers. Fewer than two registered witnesses, a
// failed or silent one, or differing answers refuse the read. Only read
// methods (IsReadMethod) are sent.
func (b *BroadcastService) QueryChain(ctx context.Context, chainID, method string, params json.RawMessage) (json.RawMessage, error) {
	return b.queryAgreed(ctx, chainID, method, params)
}

// SendRPC makes the relay an adapter/evm MeshTransport, so an EVMClient built
// on the service reads its chain with no RPC of the node's own, each read
// agreed by two witnesses as QueryChain's. Sends go through BroadcastTx;
// eth_sendRawTransaction here is refused.
func (b *BroadcastService) SendRPC(ctx context.Context, chainID, method string, params []byte) (json.RawMessage, error) {
	return b.queryAgreed(ctx, chainID, method, params)
}

func (b *BroadcastService) queryAgreed(ctx context.Context, chainID, method string, params json.RawMessage) (json.RawMessage, error) {
	if !IsReadMethod(method) {
		return nil, ErrNotAReadMethod
	}
	if blockNamedMethods[method] && !namesItsBlock(params) {
		return nil, ErrReadNotAtABlock
	}
	first := b.namedWitnessExcept(chainID, nil)
	if first == nil {
		return nil, ErrTooFewQueryWitnesses
	}
	second := b.namedWitnessExcept(chainID, first)
	if second == nil {
		return nil, ErrTooFewQueryWitnesses
	}
	ctx, cancel := context.WithTimeout(ctx, agreedQueryTimeout)
	defer cancel()
	type answer struct {
		res json.RawMessage
		err error
	}
	answers := make(chan answer, 2)
	for _, w := range []ed25519.PublicKey{first, second} {
		go func(w ed25519.PublicKey) {
			res, err := b.queryNamed(ctx, chainID, method, params, w)
			answers <- answer{res, err}
		}(w)
	}
	a, c := <-answers, <-answers
	if err := errors.Join(a.err, c.err); err != nil {
		return nil, err
	}
	if lowerOfTwoMethods[method] {
		qa, okA := quantity(a.res)
		qc, okC := quantity(c.res)
		if !okA || !okC {
			return nil, fmt.Errorf("%w: %s answered with something that is not a quantity", ErrWitnessesDisagree, method)
		}
		if qc.Cmp(qa) < 0 {
			return c.res, nil
		}
		return a.res, nil
	}
	var ca, cc bytes.Buffer
	if json.Compact(&ca, a.res) != nil || json.Compact(&cc, c.res) != nil || !bytes.Equal(ca.Bytes(), cc.Bytes()) {
		return nil, ErrWitnessesDisagree
	}
	return a.res, nil
}

// agreedQueryTimeout bounds an agreed read, so a silent witness refuses it
// instead of holding the caller.
var agreedQueryTimeout = 30 * time.Second

// queryChain asks the best-ranked registered broadcast witness other than
// exclude: one witness's answer, which only ConfirmByReceipt takes (a
// different witness's receipt confirms a broadcast).
func (b *BroadcastService) queryChain(ctx context.Context, chainID, method string, params json.RawMessage, exclude ed25519.PublicKey) (json.RawMessage, error) {
	if !IsReadMethod(method) {
		return nil, ErrNotAReadMethod
	}
	named := b.namedWitnessExcept(chainID, exclude)
	if named == nil {
		return nil, ErrNoQueryWitness
	}
	return b.queryNamed(ctx, chainID, method, params, named)
}

// queryNamed publishes q for the named witness and waits for its signed
// answer to q's digest.
func (b *BroadcastService) queryNamed(ctx context.Context, chainID, method string, params json.RawMessage, named ed25519.PublicKey) (json.RawMessage, error) {
	if chainID == "" {
		return nil, errors.New("witness: chain ID is required")
	}
	if len(params) == 0 {
		params = json.RawMessage("[]")
	}
	q := &chainQuery{Method: method, Params: params}
	reqID := fmt.Sprintf("q-%d-%x", time.Now().UnixNano(), named[:8])
	payload, err := json.Marshal(broadcastRequest{RequestID: reqID, ChainID: chainID, Query: q, Witness: hex.EncodeToString(named)})
	if err != nil {
		return nil, fmt.Errorf("witness: marshal chain query: %w", err)
	}
	ch, forget := b.await(reqID, named, queryDigest(chainID, q))
	defer forget()
	if err := swarmtopic.Broadcast(b.node, topicBroadcast, payload); err != nil {
		return nil, fmt.Errorf("witness: publish chain query: %w", err)
	}
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("witness: chain query timed out: %w", ctx.Err())
	case resp := <-ch:
		if resp.Error != "" {
			return nil, fmt.Errorf("witness: chain query failed: %s", resp.Error)
		}
		return resp.Result, nil
	}
}

// namedWitnessExcept is the best-ranked registered broadcast witness for
// chainID other than exclude, or nil.
func (b *BroadcastService) namedWitnessExcept(chainID string, exclude ed25519.PublicKey) ed25519.PublicKey {
	if b.witnesses == nil {
		return nil
	}
	for _, reg := range b.witnesses.FindForChain(chainID) {
		if len(reg.PubKey) != ed25519.PublicKeySize || (exclude != nil && bytes.Equal(reg.PubKey, exclude)) {
			continue
		}
		for _, c := range reg.Capabilities {
			if c == CapabilityBroadcast {
				return ed25519.PublicKey(reg.PubKey)
			}
		}
	}
	return nil
}

// observeConfirmWindow bounds how long a broadcast's chain check waits for
// the transaction to land; receiptPollInterval is how often it asks.
const observeConfirmWindow = 10 * time.Minute

var receiptPollInterval = 15 * time.Second

// receiptQueryTimeout bounds one receipt query, so a silent witness costs one
// poll, not the whole window.
const receiptQueryTimeout = 30 * time.Second

// ConfirmByReceipt is the ConfirmFunc of a node with no chain RPC: it asks a
// registered broadcast witness other than answeredBy for txHash's receipt over
// the relay, until a receipt comes back (landed: true) or ctx ends (false). A
// witness can never confirm its own answer. With no other witness, or when
// every query failed, it cannot tell and returns the error, so nothing is
// recorded.
func (b *BroadcastService) ConfirmByReceipt(ctx context.Context, chainID, txHash string, answeredBy ed25519.PublicKey) (bool, error) {
	params, err := json.Marshal([]string{txHash})
	if err != nil {
		return false, err
	}
	var lastErr error
	answered := false
	for {
		qctx, cancel := context.WithTimeout(ctx, receiptQueryTimeout)
		res, err := b.queryChain(qctx, chainID, "eth_getTransactionReceipt", params, answeredBy)
		cancel()
		switch {
		case errors.Is(err, ErrNoQueryWitness):
			return false, err
		case err != nil:
			lastErr = err
		default:
			answered = true
			if r := bytes.TrimSpace(res); len(r) > 0 && !bytes.Equal(r, []byte("null")) {
				return true, nil
			}
		}
		select {
		case <-ctx.Done():
			if !answered {
				if lastErr == nil {
					lastErr = ctx.Err()
				}
				return false, lastErr
			}
			return false, nil
		case <-time.After(receiptPollInterval):
		}
	}
}
