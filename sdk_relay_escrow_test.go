/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package plutus

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bbmumford/plutus/blob"
	"github.com/bbmumford/plutus/evmsign"
	"github.com/bbmumford/plutus/internal/swarmtopic"
	"github.com/bbmumford/plutus/witness"
	"github.com/bbmumford/swarm"
)

// relayChain is a broadcast witness's chain: it reads nonce 5 for sender (9
// for any other address), gas price gas (2 when empty) and head head (0x20
// when empty), records every read asked of it, and records every transaction
// submitted to it, failing the first failSubmit submissions.
type relayChain struct {
	mu         sync.Mutex
	txs        [][]byte
	sender     string
	gas, head  string
	failSubmit int
	reads      []string
}

func (c *relayChain) SubmitTx(_ context.Context, _ string, tx []byte) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failSubmit > 0 {
		c.failSubmit--
		return "", errors.New("submission refused")
	}
	c.txs = append(c.txs, append([]byte(nil), tx...))
	return "0xabc", nil
}

func (c *relayChain) QueryChain(_ context.Context, _ string, method string, params json.RawMessage) (json.RawMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads = append(c.reads, method+" "+string(params))
	switch method {
	case "eth_getTransactionCount":
		if c.sender != "" && strings.Contains(strings.ToLower(string(params)), strings.ToLower(c.sender)) {
			return json.RawMessage(`"0x5"`), nil
		}
		return json.RawMessage(`"0x9"`), nil
	case "eth_gasPrice":
		if c.gas != "" {
			return json.RawMessage(`"` + c.gas + `"`), nil
		}
		return json.RawMessage(`"0x2"`), nil
	case "eth_blockNumber":
		if c.head != "" {
			return json.RawMessage(`"` + c.head + `"`), nil
		}
		return json.RawMessage(`"0x20"`), nil
	}
	return json.RawMessage("null"), nil
}

// asked returns the reads asked of c whose method is method.
func (c *relayChain) asked(method string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, r := range c.reads {
		if strings.HasPrefix(r, method+" ") {
			out = append(out, r)
		}
	}
	return out
}

func (c *relayChain) submitted() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([][]byte(nil), c.txs...)
}

// relayNodes forwards each node's published records to the other until stopped.
func relayNodes(a, b *swarmtopic.Loopback) func() {
	stop := make(chan struct{})
	go func() {
		seenA, seenB := 0, 0
		for {
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
			}
			sa, sb := a.Sent(), b.Sent()
			for ; seenA < len(sa); seenA++ {
				b.Deliver(swarm.Record{Topic: sa[seenA].Topic, NodeID: "self", Body: sa[seenA].Body, Broadcast: true})
			}
			for ; seenB < len(sb); seenB++ {
				a.Deliver(swarm.Record{Topic: sb[seenB].Topic, NodeID: "other", Body: sb[seenB].Body, Broadcast: true})
			}
		}
	}()
	return func() { close(stop) }
}

// relayRig is an SDK with no chain RPC whose registry holds broadcast witness
// A (best ranked, served on the SDK's own node) and, when two, witness B on a
// second node; both read the same chain.
type relayRig struct {
	sdk    *PlutusSDK
	a, b   *relayChain
	cancel func()
}

func newRelayRig(t *testing.T, two bool) *relayRig {
	t.Helper()
	n := swarmtopic.NewLoopback("self")
	sdk, err := New(Config{Node: n})
	if err != nil {
		t.Fatal(err)
	}
	r := &relayRig{sdk: sdk, a: &relayChain{}, b: &relayChain{}, cancel: func() {}}
	register := func(rep float64) ed25519.PrivateKey {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		reg := witness.WitnessRegistration{PubKey: pub, ChainIDs: []string{"polygon"},
			Capabilities: []string{witness.CapabilityBroadcast}, Reputation: rep, RegisteredAt: time.Now()}
		if err := reg.Sign(priv); err != nil {
			t.Fatal(err)
		}
		if err := sdk.WitnessRegistry.Register(reg); err != nil {
			t.Fatal(err)
		}
		return priv
	}
	if err := sdk.BroadcastService.ServeBroadcasts(register(0.9), map[string]witness.TxSubmitter{"polygon": r.a}); err != nil {
		t.Fatal(err)
	}
	if two {
		n2 := swarmtopic.NewLoopback("other")
		other := witness.NewBroadcastService(n2, witness.NewWitnessRegistry(n2, nil))
		if err := other.ServeBroadcasts(register(0.5), map[string]witness.TxSubmitter{"polygon": r.b}); err != nil {
			t.Fatal(err)
		}
		stop := relayNodes(n, n2)
		r.cancel = func() { stop(); other.Close() }
	}
	_, sender, err := sdk.chainSigningKey("polygon")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []*relayChain{r.a, r.b} {
		c.mu.Lock()
		c.sender = sender
		c.mu.Unlock()
	}
	t.Cleanup(func() { r.cancel(); sdk.StopServices() })
	return r
}

const relayFactory, relayToken, relayEscrow = "0x00000000000000000000000000000000000000f1", "0x00000000000000000000000000000000000000e1", "0x00000000000000000000000000000000000000d1"

func relayContracts(ceiling int64) RelayEscrowContracts {
	return RelayEscrowContracts{Factory: relayFactory, Token: relayToken, MaxGasPriceWei: big.NewInt(ceiling)}
}

// TestARelayedEscrowClientSignsWithTheWalletAndSendsThroughTheWitnesses: an
// SDK with no chain RPC builds a chain's storage escrow client; its
// transaction reaches the chain through a broadcast witness, with the nonce
// and gas price two witnesses agreed on, signed with the wallet's key for
// that chain, whose address is the wallet's ChainAddress.
func TestARelayedEscrowClientSignsWithTheWalletAndSendsThroughTheWitnesses(t *testing.T) {
	r := newRelayRig(t, true)
	client, fc, err := r.sdk.RelayStorageEscrow("polygon", relayContracts(2))
	if err != nil {
		t.Fatal(err)
	}
	if fc == nil {
		t.Fatal("no factory client")
	}
	key, sender, err := r.sdk.chainSigningKey("polygon")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	hash, err := client.ExpireChallengeAt(ctx, relayEscrow)
	if err != nil || hash != "0xabc" {
		t.Fatalf("send: %q, %v", hash, err)
	}
	if addr, err := r.sdk.ChainAddress("polygon"); err != nil || !strings.EqualFold(addr, sender) {
		t.Fatalf("the signing key's address %s is not the wallet's chain address %s (%v)", sender, addr, err)
	}
	want, err := evmsign.SignLegacyTxEIP155(evmsign.LegacyTx{Nonce: 5, GasPrice: big.NewInt(2), GasLimit: 180000,
		To: relayEscrow, Value: new(big.Int), Data: blob.EncodeExpireChallenge(), EVMChainID: 137}, key)
	if err != nil {
		t.Fatal(err)
	}
	got := r.a.submitted()
	if len(got) != 1 || !bytes.Equal(got[0], want) {
		t.Fatalf("the witness submitted %d transactions; the first is not the wallet-signed one", len(got))
	}
}

// TestARelayedEscrowSendsNothingWithoutAgreedReadsUnderTheCeiling: a gas
// price over the operator's ceiling, and reads only one witness could answer,
// send nothing; a client with no ceiling is never built.
func TestARelayedEscrowSendsNothingWithoutAgreedReadsUnderTheCeiling(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r := newRelayRig(t, true)
	if _, _, err := r.sdk.RelayStorageEscrow("polygon", RelayEscrowContracts{Factory: relayFactory, Token: relayToken}); err == nil {
		t.Fatal("a relayed escrow client was built with no gas price ceiling")
	}
	capped, _, err := r.sdk.RelayStorageEscrow("polygon", relayContracts(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := capped.ExpireChallengeAt(ctx, relayEscrow); !errors.Is(err, ErrGasPriceAboveCeiling) {
		t.Fatalf("gas price 2 under a ceiling of 1: %v, want ErrGasPriceAboveCeiling", err)
	}
	lone := newRelayRig(t, false)
	client, _, err := lone.sdk.RelayStorageEscrow("polygon", relayContracts(2))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ExpireChallengeAt(ctx, relayEscrow); !errors.Is(err, witness.ErrTooFewQueryWitnesses) {
		t.Fatalf("one witness: %v, want ErrTooFewQueryWitnesses", err)
	}
	if len(r.a.submitted())+len(r.b.submitted())+len(lone.a.submitted()) != 0 {
		t.Fatal("a transaction was sent without agreed reads under the ceiling")
	}
}

// TestARelayedEscrowNonceIsTheWalletsOwnCounter: the nonce is seeded once
// from the sender's confirmed nonce at the block both witnesses have reached
// (the lower head), never a pending-pool read, then advanced locally per
// transaction; a send the gas ceiling refuses takes no nonce, and a failed
// broadcast drops the seed, so the next transaction reseeds from the chain
// rather than leaving a gap.
func TestARelayedEscrowNonceIsTheWalletsOwnCounter(t *testing.T) {
	r := newRelayRig(t, true)
	r.a.head, r.b.head = "0x20", "0x1f"
	client, _, err := r.sdk.RelayStorageEscrow("polygon", relayContracts(2))
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := r.sdk.chainSigningKey("polygon")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for i := 0; i < 2; i++ {
		if _, err := client.ExpireChallengeAt(ctx, relayEscrow); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
	}
	for name, c := range map[string]*relayChain{"A": r.a, "B": r.b} {
		counts := c.asked("eth_getTransactionCount")
		if len(counts) != 1 || !strings.HasSuffix(counts[0], `,"0x1f"]`) {
			t.Fatalf("witness %s was asked the nonce %q; want one read at the lower head 0x1f", name, counts)
		}
	}
	got := r.a.submitted()
	if len(got) != 2 {
		t.Fatalf("%d transactions submitted, want 2", len(got))
	}
	for i, nonce := range []uint64{5, 6} {
		want, err := evmsign.SignLegacyTxEIP155(evmsign.LegacyTx{Nonce: nonce, GasPrice: big.NewInt(2), GasLimit: 180000,
			To: relayEscrow, Value: new(big.Int), Data: blob.EncodeExpireChallenge(), EVMChainID: 137}, key)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got[i], want) {
			t.Fatalf("transaction %d does not carry nonce %d", i, nonce)
		}
	}
	setGas := func(g string) {
		for _, c := range []*relayChain{r.a, r.b} {
			c.mu.Lock()
			c.gas = g
			c.mu.Unlock()
		}
	}
	setGas("0x9")
	if _, err := client.ExpireChallengeAt(ctx, relayEscrow); !errors.Is(err, ErrGasPriceAboveCeiling) {
		t.Fatalf("a gas price of 9 under a ceiling of 2: %v, want ErrGasPriceAboveCeiling", err)
	}
	setGas("")
	third, err := client.ExpireChallengeAt(ctx, relayEscrow)
	if err != nil {
		t.Fatal(err)
	}
	want7, err := evmsign.SignLegacyTxEIP155(evmsign.LegacyTx{Nonce: 7, GasPrice: big.NewInt(2), GasLimit: 180000,
		To: relayEscrow, Value: new(big.Int), Data: blob.EncodeExpireChallenge(), EVMChainID: 137}, key)
	if err != nil {
		t.Fatal(err)
	}
	// The witness asked to broadcast can change between sends; the chain is
	// what both submitted.
	if got := append(r.a.submitted(), r.b.submitted()...); len(got) != 3 || !bytes.Equal(got[2], want7) {
		t.Fatalf("a send the gas ceiling refused used up a nonce: the witnesses submitted %s (third send %q), want nonce 7 gas 2 third",
			describeExpireTxs(t, key, got), third)
	}
	for _, c := range []*relayChain{r.a, r.b} {
		c.mu.Lock()
		c.failSubmit = 1
		c.mu.Unlock()
	}
	if _, err := client.ExpireChallengeAt(ctx, relayEscrow); err == nil {
		t.Fatal("a refused submission reported a send")
	}
	for _, c := range []*relayChain{r.a, r.b} {
		c.mu.Lock()
		c.failSubmit = 0
		c.mu.Unlock()
	}
	if _, err := client.ExpireChallengeAt(ctx, relayEscrow); err != nil {
		t.Fatal(err)
	}
	if n := len(r.a.asked("eth_getTransactionCount")); n != 2 {
		t.Fatalf("after a failed broadcast the nonce was read %d times, want a reseed (2)", n)
	}
	for _, c := range []*relayChain{r.a, r.b} {
		for _, q := range append(c.asked("eth_getTransactionCount"), c.asked("eth_call")...) {
			if strings.Contains(q, "pending") || strings.Contains(q, "latest") {
				t.Fatalf("a read named a tag, not a block: %s", q)
			}
		}
	}
}

// TestARelayedEscrowPaysTheLowerGasPriceAndReadsAtANamedBlock: one witness
// answering a higher gas price cannot raise what the node pays, and an
// eth_call the client acts on names the block both witnesses have reached.
func TestARelayedEscrowPaysTheLowerGasPriceAndReadsAtANamedBlock(t *testing.T) {
	r := newRelayRig(t, true)
	r.a.gas, r.b.gas = "0x9", "0x2"
	r.a.head, r.b.head = "0x1e", "0x22"
	client, _, err := r.sdk.RelayStorageEscrow("polygon", relayContracts(2))
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := r.sdk.chainSigningKey("polygon")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := client.ExpireChallengeAt(ctx, relayEscrow); err != nil {
		t.Fatalf("a gas price of 9 from one witness and 2 from the other under a ceiling of 2: %v", err)
	}
	want, err := evmsign.SignLegacyTxEIP155(evmsign.LegacyTx{Nonce: 5, GasPrice: big.NewInt(2), GasLimit: 180000,
		To: relayEscrow, Value: new(big.Int), Data: blob.EncodeExpireChallenge(), EVMChainID: 137}, key)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.a.submitted(); len(got) != 1 || !bytes.Equal(got[0], want) {
		t.Fatal("the transaction does not carry the lower gas price 2")
	}
	_, _, _ = client.ChallengeAt(ctx, relayEscrow)
	for name, c := range map[string]*relayChain{"A": r.a, "B": r.b} {
		calls := c.asked("eth_call")
		if len(calls) != 1 || !strings.HasSuffix(calls[0], `,"0x1e"]`) {
			t.Fatalf("witness %s was asked the eth_call %q; want one at the lower head 0x1e", name, calls)
		}
	}
}

// TestRelayedEscrowRefusesWhatItCannotSignFor: a chain outside the EVM
// list, and an SDK with no wallet mnemonic, build nothing.
func TestRelayedEscrowRefusesWhatItCannotSignFor(t *testing.T) {
	sdk, err := New(Config{Node: swarmtopic.NewLoopback("self")})
	if err != nil {
		t.Fatal(err)
	}
	defer sdk.StopServices()
	c := relayContracts(2)
	if _, _, err := sdk.RelayStorageEscrow("bitcoin", c); err == nil {
		t.Fatal("a relayed escrow client was built for bitcoin")
	}
	sdk.Mnemonic = ""
	if _, _, err := sdk.RelayStorageEscrow("polygon", c); err == nil {
		t.Fatal("a relayed escrow client was built with no wallet mnemonic")
	}
}

// describeExpireTxs names each submitted expireChallenge transaction's nonce
// and gas price, among nonces 0-15 and gas prices 1-15.
func describeExpireTxs(t *testing.T, key []byte, txs [][]byte) string {
	t.Helper()
	var out []string
	for _, tx := range txs {
		name := "unrecognised"
		for n := uint64(0); n < 16 && name == "unrecognised"; n++ {
			for g := int64(1); g < 16; g++ {
				want, err := evmsign.SignLegacyTxEIP155(evmsign.LegacyTx{Nonce: n, GasPrice: big.NewInt(g), GasLimit: 180000,
					To: relayEscrow, Value: new(big.Int), Data: blob.EncodeExpireChallenge(), EVMChainID: 137}, key)
				if err == nil && bytes.Equal(tx, want) {
					name = fmt.Sprintf("nonce %d gas %d", n, g)
					break
				}
			}
		}
		out = append(out, name)
	}
	return strings.Join(out, "; ")
}
