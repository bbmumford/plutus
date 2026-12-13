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
	"testing"
	"time"

	"github.com/bbmumford/plutus/canonical"
	"github.com/bbmumford/plutus/internal/swarmtopic"
	"github.com/bbmumford/swarm"
)

// readingSubmitter is a submitter that also reads its chain: each query is
// recorded and answered from results by method (JSON null when absent).
type readingSubmitter struct {
	fakeSubmitter
	mu      sync.Mutex
	queries []chainQuery
	results map[string]string
	err     error
}

func (r *readingSubmitter) QueryChain(_ context.Context, _ string, method string, params json.RawMessage) (json.RawMessage, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.queries = append(r.queries, chainQuery{Method: method, Params: append(json.RawMessage(nil), params...)})
	if r.err != nil {
		return nil, r.err
	}
	if res, ok := r.results[method]; ok {
		return json.RawMessage(res), nil
	}
	return json.RawMessage("null"), nil
}

func (r *readingSubmitter) asked() []chainQuery {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]chainQuery(nil), r.queries...)
}

func registerBroadcastWitnessAt(t *testing.T, reg *WitnessRegistry, rep float64) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv := observerKey(t)
	w := WitnessRegistration{PubKey: pub, ChainIDs: []string{"ethereum"}, Capabilities: []string{CapabilityBroadcast},
		Reputation: rep, RegisteredAt: time.Now()}
	if err := w.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(w); err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// twoReaders serves broadcast witness A on the requester's own node and B on a
// second node joined by a relay; both are registered with the requester.
func twoReaders(t *testing.T, a, b *readingSubmitter) (*BroadcastService, func()) {
	t.Helper()
	n, n2 := swarmtopic.NewLoopback("self"), swarmtopic.NewLoopback("other")
	reg := NewWitnessRegistry(n, nil)
	_, aPriv := registerBroadcastWitnessAt(t, reg, 0.9)
	_, bPriv := registerBroadcastWitnessAt(t, reg, 0.5)
	svc := NewBroadcastService(n, reg)
	other := NewBroadcastService(n2, NewWitnessRegistry(n2, nil))
	if err := svc.ServeBroadcasts(aPriv, map[string]TxSubmitter{"ethereum": a}); err != nil {
		t.Fatal(err)
	}
	if err := other.ServeBroadcasts(bPriv, map[string]TxSubmitter{"ethereum": b}); err != nil {
		t.Fatal(err)
	}
	stop := relay(n, n2)
	return svc, func() { stop(); other.Close(); svc.Close() }
}

// TestTwoWitnessesAgreeingAnswerAChainQuery: a node with no RPC reads its
// chain through the relay; each of two witnesses runs the query and their
// agreeing signed answers are the result, one of them answered by its node
// with whitespace around the value.
func TestTwoWitnessesAgreeingAnswerAChainQuery(t *testing.T) {
	a := &readingSubmitter{results: map[string]string{"eth_getTransactionCount": `"0x7"`}}
	b := &readingSubmitter{results: map[string]string{"eth_getTransactionCount": " \"0x7\"\n"}}
	svc, done := twoReaders(t, a, b)
	defer done()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	res, err := svc.QueryChain(ctx, "ethereum", "eth_getTransactionCount", json.RawMessage(`["0xabc","0x1f"]`))
	if err != nil {
		t.Fatal(err)
	}
	if string(res) != `"0x7"` {
		t.Fatalf("result %s, want \"0x7\"", res)
	}
	for name, sub := range map[string]*readingSubmitter{"A": a, "B": b} {
		q := sub.asked()
		if len(q) != 1 || q[0].Method != "eth_getTransactionCount" || string(q[0].Params) != `["0xabc","0x1f"]` {
			t.Fatalf("witness %s was asked %+v", name, q)
		}
	}
}

// TestAMoneyBearingReadIsRefusedWithoutTwoAgreeingWitnesses: one registered
// witness, two that answer differently, and one whose reader fails each
// refuse the read (QueryChain and the EVM client's SendRPC alike).
func TestAMoneyBearingReadIsRefusedWithoutTwoAgreeingWitnesses(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	reg := NewWitnessRegistry(n, nil)
	_, wPriv := registerBroadcastWitness(t, reg)
	lone := NewBroadcastService(n, reg)
	defer lone.Close()
	sub := &readingSubmitter{results: map[string]string{"eth_gasPrice": `"0x1"`}}
	if err := lone.ServeBroadcasts(wPriv, map[string]TxSubmitter{"ethereum": sub}); err != nil {
		t.Fatal(err)
	}
	before := len(n.Sent())
	if _, err := lone.QueryChain(context.Background(), "ethereum", "eth_gasPrice", nil); !errors.Is(err, ErrTooFewQueryWitnesses) {
		t.Fatalf("one witness: %v, want ErrTooFewQueryWitnesses", err)
	}
	if _, err := lone.SendRPC(context.Background(), "ethereum", "eth_gasPrice", nil); !errors.Is(err, ErrTooFewQueryWitnesses) {
		t.Fatalf("one witness over SendRPC: %v, want ErrTooFewQueryWitnesses", err)
	}
	if len(n.Sent()) != before || len(sub.asked()) != 0 {
		t.Fatal("a read with one witness was published")
	}

	a := &readingSubmitter{results: map[string]string{"eth_call": `"0x01"`}}
	b := &readingSubmitter{results: map[string]string{"eth_call": `"0x00"`}}
	svc, done := twoReaders(t, a, b)
	defer done()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := svc.SendRPC(ctx, "ethereum", "eth_call", []byte(`[{"to":"0xe"},"0x10"]`)); !errors.Is(err, ErrWitnessesDisagree) {
		t.Fatalf("disagreeing witnesses: %v, want ErrWitnessesDisagree", err)
	}

	b2 := &readingSubmitter{err: errors.New("node unreachable")}
	svc2, done2 := twoReaders(t, &readingSubmitter{results: map[string]string{"eth_call": `"0x01"`}}, b2)
	defer done2()
	if _, err := svc2.QueryChain(ctx, "ethereum", "eth_call", json.RawMessage(`[{"to":"0xe"},"0x10"]`)); err == nil || !strings.Contains(err.Error(), "node unreachable") {
		t.Fatalf("one witness failing: %v, want its failure", err)
	}
}

// TestAReadFixedAtABlockNamesItsBlock: an eth_call, a balance or a nonce
// read that names a tag ("latest", "pending") or no block is refused before
// anything is published; named at a block number, it goes to both witnesses.
func TestAReadFixedAtABlockNamesItsBlock(t *testing.T) {
	a := &readingSubmitter{results: map[string]string{"eth_call": `"0x01"`, "eth_getBalance": `"0x5"`, "eth_getTransactionCount": `"0x2"`}}
	b := &readingSubmitter{results: map[string]string{"eth_call": `"0x01"`, "eth_getBalance": `"0x5"`, "eth_getTransactionCount": `"0x2"`}}
	svc, done := twoReaders(t, a, b)
	defer done()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, c := range []struct{ method, params string }{
		{"eth_call", `[{"to":"0xe"},"latest"]`},
		{"eth_call", `[{"to":"0xe"}]`},
		{"eth_getBalance", `["0xabc","latest"]`},
		{"eth_getTransactionCount", `["0xabc","pending"]`},
		{"eth_getTransactionCount", `["0xabc","0x"]`},
		{"eth_getTransactionCount", `["0xabc","0x01"]`},
	} {
		if _, err := svc.QueryChain(ctx, "ethereum", c.method, json.RawMessage(c.params)); !errors.Is(err, ErrReadNotAtABlock) {
			t.Fatalf("%s %s: %v, want ErrReadNotAtABlock", c.method, c.params, err)
		}
	}
	if len(a.asked()) != 0 || len(b.asked()) != 0 {
		t.Fatal("a read with no block number was sent to a witness")
	}
	for _, m := range []string{"eth_call", "eth_getBalance", "eth_getTransactionCount"} {
		params := `["0xabc","0x0"]`
		if m == "eth_call" {
			params = `[{"to":"0xe"},"0x2a"]`
		}
		if _, err := svc.QueryChain(ctx, "ethereum", m, json.RawMessage(params)); err != nil {
			t.Fatalf("%s named at a block: %v", m, err)
		}
	}
}

// TestTheGasPriceAndHeadAreTheLowerOfTwoAnswers: two witnesses answering a
// gas price or a head differently give the lower answer, whichever witness
// gave it, so one witness alone cannot raise either; an answer that is not a
// quantity refuses the read.
func TestTheGasPriceAndHeadAreTheLowerOfTwoAnswers(t *testing.T) {
	for _, order := range [][2]string{{`"0x3b9aca00"`, `"0x77359400"`}, {`"0x77359400"`, `"0x3b9aca00"`}} {
		a := &readingSubmitter{results: map[string]string{"eth_gasPrice": order[0], "eth_blockNumber": order[0]}}
		b := &readingSubmitter{results: map[string]string{"eth_gasPrice": order[1], "eth_blockNumber": order[1]}}
		svc, done := twoReaders(t, a, b)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		for _, m := range []string{"eth_gasPrice", "eth_blockNumber"} {
			res, err := svc.QueryChain(ctx, "ethereum", m, json.RawMessage(`[]`))
			if err != nil || string(res) != `"0x3b9aca00"` {
				t.Fatalf("%s with answers %v: %s, %v; want the lower \"0x3b9aca00\"", m, order, res, err)
			}
		}
		cancel()
		done()
	}
	a := &readingSubmitter{results: map[string]string{"eth_gasPrice": `"0x1"`}}
	b := &readingSubmitter{results: map[string]string{"eth_gasPrice": `"cheap"`}}
	svc, done := twoReaders(t, a, b)
	defer done()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := svc.QueryChain(ctx, "ethereum", "eth_gasPrice", json.RawMessage(`[]`)); !errors.Is(err, ErrWitnessesDisagree) {
		t.Fatalf("a gas price that is not a quantity: %v, want ErrWitnessesDisagree", err)
	}
}

// TestTheRelayAnswersReadsOnly: a send or any other non-read method is
// refused by the requester before anything is published, and a witness
// refuses one that arrives anyway without running it.
func TestTheRelayAnswersReadsOnly(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	reg := NewWitnessRegistry(n, nil)
	_, wPriv := registerBroadcastWitness(t, reg)
	svc := NewBroadcastService(n, reg)
	defer svc.Close()
	sub := &readingSubmitter{}
	if err := svc.ServeBroadcasts(wPriv, map[string]TxSubmitter{"ethereum": sub}); err != nil {
		t.Fatal(err)
	}
	before := len(n.Sent())
	if _, err := svc.QueryChain(context.Background(), "ethereum", "eth_sendRawTransaction", json.RawMessage(`["0x00"]`)); !errors.Is(err, ErrNotAReadMethod) {
		t.Fatalf("err %v, want ErrNotAReadMethod", err)
	}
	if len(n.Sent()) != before {
		t.Fatal("a non-read query was published")
	}
	deliverRequest(t, n, broadcastRequest{RequestID: "send", ChainID: "ethereum", Witness: hex.EncodeToString(wPriv.Public().(ed25519.PublicKey)),
		Query: &chainQuery{Method: "eth_sendRawTransaction", Params: json.RawMessage(`["0x00"]`)}})
	deadline := time.Now().Add(time.Second)
	answered := false
	for !answered && time.Now().Before(deadline) {
		for _, s := range n.Sent() {
			var r broadcastResponse
			if s.Topic == swarm.Topic(canonical.BroadcastResponseTopic()) && json.Unmarshal(s.Body, &r) == nil && r.RequestID == "send" {
				answered = true
				if r.Error == "" || len(r.Result) != 0 {
					t.Fatalf("a non-read query was answered %+v", r)
				}
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !answered {
		t.Fatal("the witness did not refuse the non-read query")
	}
	if q := sub.asked(); len(q) != 0 {
		t.Fatalf("the reader ran %+v", q)
	}
	// A request with both a transaction and a query is not taken at all.
	deliverRequest(t, n, broadcastRequest{RequestID: "both", ChainID: "ethereum", SignedTx: []byte("x"),
		Query: &chainQuery{Method: "eth_blockNumber", Params: json.RawMessage(`[]`)}})
	time.Sleep(50 * time.Millisecond)
	if sub.count() != 0 || len(sub.asked()) != 0 {
		t.Fatal("a request carrying a transaction and a query was taken")
	}
}

// TestAQueryTakesOnlyItsNamedWitnessesAnswerToItsOwnQuery: a registered
// witness that was not named, and the named witness answering another
// query's digest, leave the query waiting; the named witness's answer to
// this query completes it.
func TestAQueryTakesOnlyItsNamedWitnessesAnswerToItsOwnQuery(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	reg := NewWitnessRegistry(n, nil)
	namedPub, namedPriv := registerBroadcastWitnessAt(t, reg, 0.9)
	_, otherPriv := registerBroadcastWitnessAt(t, reg, 0.5)
	svc := NewBroadcastService(n, reg)
	defer svc.Close()
	if got := svc.namedWitnessExcept("ethereum", nil); !got.Equal(namedPub) {
		t.Fatal("the best-ranked broadcast witness is not the one named")
	}
	type result struct {
		res json.RawMessage
		err error
	}
	done := make(chan result, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res, err := svc.queryChain(ctx, "ethereum", "eth_blockNumber", json.RawMessage(`[]`), nil)
		done <- result{res, err}
	}()
	var reqID string
	for deadline := time.Now().Add(time.Second); reqID == "" && time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		for _, s := range n.Sent() {
			var r broadcastRequest
			if s.Topic == swarm.Topic(canonical.BroadcastTopic()) && json.Unmarshal(s.Body, &r) == nil && r.Query != nil {
				reqID = r.RequestID
			}
		}
	}
	if reqID == "" {
		t.Fatal("no query was published")
	}
	q := &chainQuery{Method: "eth_blockNumber", Params: json.RawMessage(`[]`)}
	answer := func(key ed25519.PrivateKey, digest []byte, result string) {
		resp := broadcastResponse{RequestID: reqID, Result: json.RawMessage(result), QueryDigest: digest,
			WitnessPubKey: append([]byte(nil), key.Public().(ed25519.PublicKey)...)}
		resp.Signature = ed25519.Sign(key, responseSigningBytes(&resp))
		b, _ := json.Marshal(resp)
		n.Deliver(swarm.Record{Topic: swarm.Topic(canonical.BroadcastResponseTopic()), NodeID: "peer-2", Body: b, Broadcast: true})
	}
	answer(otherPriv, queryDigest("ethereum", q), `"0x1"`)
	answer(namedPriv, queryDigest("ethereum", &chainQuery{Method: "eth_gasPrice", Params: json.RawMessage(`[]`)}), `"0x2"`)
	// The named witness's signed answer to another query, re-targeted to this
	// one's digest: the signature covers the digest, so it is not admitted.
	moved := broadcastResponse{RequestID: reqID, Result: json.RawMessage(`"0x4"`),
		QueryDigest:   queryDigest("ethereum", &chainQuery{Method: "eth_chainId", Params: json.RawMessage(`[]`)}),
		WitnessPubKey: append([]byte(nil), namedPub...)}
	moved.Signature = ed25519.Sign(namedPriv, responseSigningBytes(&moved))
	moved.QueryDigest = queryDigest("ethereum", q)
	mb, _ := json.Marshal(moved)
	n.Deliver(swarm.Record{Topic: swarm.Topic(canonical.BroadcastResponseTopic()), NodeID: "peer-2", Body: mb, Broadcast: true})
	// The named witness's signed answer to this query with its result
	// altered afterwards: the signature covers the result, so it is not admitted.
	altered := broadcastResponse{RequestID: reqID, Result: json.RawMessage(`"0x5"`), QueryDigest: queryDigest("ethereum", q),
		WitnessPubKey: append([]byte(nil), namedPub...)}
	altered.Signature = ed25519.Sign(namedPriv, responseSigningBytes(&altered))
	altered.Result = json.RawMessage(`"0x6"`)
	ab, _ := json.Marshal(altered)
	n.Deliver(swarm.Record{Topic: swarm.Topic(canonical.BroadcastResponseTopic()), NodeID: "peer-2", Body: ab, Broadcast: true})
	select {
	case r := <-done:
		t.Fatalf("the query took an answer it should not: %s %v", r.res, r.err)
	case <-time.After(50 * time.Millisecond):
	}
	answer(namedPriv, queryDigest("ethereum", q), `"0x3"`)
	r := <-done
	if r.err != nil || string(r.res) != `"0x3"` {
		t.Fatalf("result %s %v, want the named witness's \"0x3\"", r.res, r.err)
	}
}

// TestAWitnessesSubmitterThatCannotReadAnswersNoQuery: a witness whose
// submitter has no reader for the chain stays silent on a query.
func TestAWitnessesSubmitterThatCannotReadAnswersNoQuery(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	reg := NewWitnessRegistry(n, nil)
	_, wPriv := registerBroadcastWitness(t, reg)
	svc := NewBroadcastService(n, reg)
	defer svc.Close()
	if err := svc.ServeBroadcasts(wPriv, map[string]TxSubmitter{"ethereum": &fakeSubmitter{}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := svc.queryChain(ctx, "ethereum", "eth_blockNumber", nil, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err %v, want the query to time out", err)
	}
}

// TestConfirmByReceiptAsksAnotherWitness: the receipt that confirms a
// broadcast comes from a witness other than the one that answered it; a
// null receipt is asked again until one comes back; with no other witness
// nothing can be confirmed.
func TestConfirmByReceiptAsksAnotherWitness(t *testing.T) {
	old := receiptPollInterval
	receiptPollInterval = 5 * time.Millisecond
	defer func() { receiptPollInterval = old }()

	n := swarmtopic.NewLoopback("self")
	reg := NewWitnessRegistry(n, nil)
	answeredPub, answeredPriv := registerBroadcastWitnessAt(t, reg, 0.9)
	svc := NewBroadcastService(n, reg)
	defer svc.Close()
	self := &readingSubmitter{results: map[string]string{"eth_getTransactionReceipt": `{"status":"0x1"}`}}
	if err := svc.ServeBroadcasts(answeredPriv, map[string]TxSubmitter{"ethereum": self}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if ok, err := svc.ConfirmByReceipt(ctx, "ethereum", "0xfeed", answeredPub); ok || !errors.Is(err, ErrNoQueryWitness) {
		t.Fatalf("with only the answering witness: %v, %v; want ErrNoQueryWitness", ok, err)
	}
	if q := self.asked(); len(q) != 0 {
		t.Fatalf("the answering witness was asked to confirm itself: %+v", q)
	}

	// A second node serves as another witness; its receipt is null at first.
	n2 := swarmtopic.NewLoopback("other")
	_, otherPriv := registerBroadcastWitnessAt(t, reg, 0.5)
	other := NewBroadcastService(n2, NewWitnessRegistry(n2, nil))
	defer other.Close()
	otherReader := &readingSubmitter{}
	if err := other.ServeBroadcasts(otherPriv, map[string]TxSubmitter{"ethereum": otherReader}); err != nil {
		t.Fatal(err)
	}
	stop := relay(n, n2)
	defer stop()
	go func() {
		for len(otherReader.asked()) < 2 {
			time.Sleep(time.Millisecond)
		}
		otherReader.mu.Lock()
		otherReader.results = map[string]string{"eth_getTransactionReceipt": `{"status":"0x1"}`}
		otherReader.mu.Unlock()
	}()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	ok, err := svc.ConfirmByReceipt(ctx2, "ethereum", "0xfeed", answeredPub)
	if err != nil || !ok {
		t.Fatalf("confirm %v, %v; want the other witness's receipt", ok, err)
	}
	q := otherReader.asked()
	if len(q) < 3 || q[0].Method != "eth_getTransactionReceipt" || string(q[0].Params) != `["0xfeed"]` {
		t.Fatalf("the other witness was asked %+v", q)
	}
	if len(self.asked()) != 0 {
		t.Fatal("the answering witness was asked")
	}
}

// relay forwards each node's published records to the other until stopped.
func relay(a, b *swarmtopic.Loopback) func() {
	stop := make(chan struct{})
	go func() {
		seenA, seenB := 0, 0
		for {
			select {
			case <-stop:
				return
			default:
			}
			sa, sb := a.Sent(), b.Sent()
			for ; seenA < len(sa); seenA++ {
				b.Deliver(swarm.Record{Topic: sa[seenA].Topic, NodeID: "self", Body: sa[seenA].Body, Broadcast: true})
			}
			for ; seenB < len(sb); seenB++ {
				a.Deliver(swarm.Record{Topic: sb[seenB].Topic, NodeID: "other", Body: sb[seenB].Body, Broadcast: true})
			}
			time.Sleep(time.Millisecond)
		}
	}()
	return func() { close(stop) }
}
