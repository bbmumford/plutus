/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package evm

import "testing"

// TestPolygonNativeCurrencyIsPOL: Polygon's native coin is POL in the chain
// table and in the default payout builders, and no builder answers to another
// code for it.
func TestPolygonNativeCurrencyIsPOL(t *testing.T) {
	chains, err := LoadChains("")
	if err != nil {
		t.Fatalf("LoadChains: %v", err)
	}
	polygon, ok := ChainByName(chains, "polygon")
	if !ok {
		t.Fatal("chains.json has no polygon chain")
	}
	if polygon.NativeSymbol != "POL" {
		t.Errorf("polygon's native symbol is %q, want POL", polygon.NativeSymbol)
	}
	var native []string
	for _, e := range DefaultEVMPayoutBuilders {
		if e.ChainID == "polygon" && !e.IsERC20 {
			native = append(native, e.Currency)
		}
	}
	if len(native) != 1 || native[0] != "POL" {
		t.Errorf("polygon's native payout builders are %v, want [POL]", native)
	}
}
