/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

// Package gossipstate computes the record-set fingerprint that the
// arbitrator, reputation and witness state stores report from
// Fingerprint, so the three topics derive it the same way.
package gossipstate

import "hash/fnv"

// Fingerprint returns an order-independent summary of records: the XOR of
// each record's FNV-1a hash. Two stores holding the same records report the
// same value, so it is derived from the record bytes rather than a local
// mutation count, which two stores holding different records can share. An
// empty set yields 0.
func Fingerprint(records [][]byte) uint64 {
	var fp uint64
	for _, rec := range records {
		h := fnv.New64a()
		_, _ = h.Write(rec)
		fp ^= h.Sum64()
	}
	return fp
}
