/*
 * Copyright (c) 2026 Brandon Miller-Mumford. Licensed under the MIT License; see LICENSE.
 */
package evm

import (
	"math/big"
	"testing"
)

// An envelope's nonce is set only where the envelope says so: Marshal writes
// nonceSet beside every nonce it carries and the round trip keeps both, while
// an envelope that carries a nonce without nonceSet decodes as unset, the
// signer choosing the nonce.
func TestUnmarshalEVMBatchEnvelopeReadsNonceSetOnlyFromItsField(t *testing.T) {
	env := EVMBatchEnvelope{To: "0x00000000000000000000000000000000000000aa", Value: big.NewInt(1), Data: []byte{0x01},
		GasLimit: 21000, EVMChainID: 1, Nonce: 5, NonceSet: true}
	raw, err := env.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	got, err := UnmarshalEVMBatchEnvelope(raw)
	if err != nil {
		t.Fatalf("UnmarshalEVMBatchEnvelope: %v", err)
	}
	if !got.NonceSet || got.Nonce != 5 {
		t.Fatalf("round trip: NonceSet=%v Nonce=%d, want true and 5", got.NonceSet, got.Nonce)
	}

	bare := []byte(`{"to":"0x00000000000000000000000000000000000000aa","value":"0x1","data":"0x01","gasLimit":21000,"evmChainID":1,"nonce":5}`)
	got, err = UnmarshalEVMBatchEnvelope(bare)
	if err != nil {
		t.Fatalf("UnmarshalEVMBatchEnvelope of an envelope without nonceSet: %v", err)
	}
	if got.NonceSet {
		t.Fatalf("an envelope carrying a nonce without nonceSet decoded with NonceSet=true (nonce %d)", got.Nonce)
	}
}
