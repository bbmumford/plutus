/*
 * Copyright (c) 2026 Brandon Miller-Mumford. Licensed under the MIT License; see LICENSE.
 */
package canonical

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"
)

// TestVerifyTrustChainRefusesADeploymentOnAnUnknownChain: a deployment
// certificate the Platform Key signed for a chain the PRC is not deployed on
// is refused, even when it certifies the canonical address.
func TestVerifyTrustChainRefusesADeploymentOnAnUnknownChain(t *testing.T) {
	saved := snapshot()
	defer saved.restore()

	pkPriv, _ := installTestChain(t)
	const addr = "0xADAPTER"
	setCanonicalPRC(addr)
	deployedAt := time.Unix(1_700_000_100, 0).UTC()
	payload := computePRCDeploymentPayload("unknown-chain", addr, "tx-hash", 42, deployedAt)
	cert, err := json.Marshal(prcDeploymentCertJSON{
		ChainID:      "unknown-chain",
		PRCAddress:   addr,
		DeployTxHash: "tx-hash",
		BlockNumber:  42,
		DeployedAt:   deployedAt,
		Signature:    ed25519.Sign(pkPriv, payload),
	})
	if err != nil {
		t.Fatal(err)
	}
	TrustChain.PRCDeployments["unknown-chain"] = cert
	resetTrustChainCache()

	if err := VerifyTrustChain(); err == nil {
		t.Fatal("VerifyTrustChain accepted a deployment certificate on a chain the PRC is not deployed on")
	}
	if err := VerifyPRCDeploymentByChain("unknown-chain", addr); err == nil {
		t.Fatal("VerifyPRCDeploymentByChain accepted a chain the PRC is not deployed on")
	}
}
