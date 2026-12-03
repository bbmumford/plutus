//go:build !js

/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package witness

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bbmumford/filekind"
)

// CollectEarnings reads its window through the settledAt index, not a scan
// of every row.
func TestCollectEarningsReadsThroughTheSettledAtIndex(t *testing.T) {
	l, err := NewEarningLog(t.TempDir())
	if err != nil {
		t.Fatalf("NewEarningLog: %v", err)
	}
	defer func() {
		if err := l.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
	rows, err := l.journal.db.QueryContext(context.Background(), "EXPLAIN QUERY PLAN "+earningsInWindow, int64(0), int64(1))
	if err != nil {
		t.Fatalf("query plan: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var plan []string
	cols, _ := rows.Columns()
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatalf("scan plan: %v", err)
		}
		if s, ok := vals[len(vals)-1].(string); ok {
			plan = append(plan, s)
		}
	}
	if !strings.Contains(strings.ToLower(strings.Join(plan, " | ")), "using index earningsbysettledat") {
		t.Fatalf("the window read does not use earningsBySettledAt: plan %q", plan)
	}
}

// A SQLite file of another kind where the journal belongs is refused, not
// written into.
func TestNewEarningLogRefusesAFileOfAnotherKind(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("turso", filepath.Join(dir, "witness.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := filekind.Stamp(context.Background(), db, filekind.TursoraftLocal, 1); err != nil {
		t.Fatalf("stamp another kind: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	l, err := NewEarningLog(dir)
	if err == nil {
		_ = l.Close()
		t.Fatal("NewEarningLog opened a file stamped as another kind")
	}
	if !errors.Is(err, filekind.ErrWrongKind) {
		t.Fatalf("NewEarningLog: %v, want filekind.ErrWrongKind", err)
	}
}
