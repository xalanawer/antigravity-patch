package antipatch

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
)

func testEngine(t *testing.T) *Engine {
	t.Helper()
	t.Setenv("TMP", t.TempDir())
	engine, err := NewEngine(Options{
		FieldOld: "lower", FieldNew: "UPPER",
		ProxyEnvOld: "left", ProxyEnvNew: "RGHT",
	})
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

func tempData(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestScanStatusReference(t *testing.T) {
	old, newSig := []byte("lower"), []byte("UPPER")
	for _, size := range []int{1, 16, 20, 33, 128} {
		for prefix := 0; prefix <= 2*size; prefix++ {
			for _, text := range []string{"", "l", "lower", "UPPER", "lower...UPPER", "UPPERlower", "lowe"} {
				raw := strings.Repeat(".", prefix) + text
				want := StatusUnrecognized
				switch {
				case strings.Contains(raw, "UPPER"):
					want = StatusPatched
				case strings.Contains(raw, "lower"):
					want = StatusOriginal
				}
				source := iotest.OneByteReader(strings.NewReader(raw))
				status, err := scanStatus(source, old, newSig, size)
				if err != nil || status != want {
					t.Fatalf("size=%d prefix=%d text=%q got %q, %v, want %q", size, prefix, text, status, err, want)
				}
			}
		}
	}
}

func TestScanStatusShortReads(t *testing.T) {
	failure := errors.New("read error")
	tests := []struct {
		reader   io.Reader
		old, new string
		want     BinaryStatus
		err      error
	}{
		{iotest.DataErrReader(strings.NewReader("upper")), "lower", "upper", StatusPatched, nil},
		{strings.NewReader("lower"), "lower", "", StatusOriginal, nil},
		{strings.NewReader("other"), "", "UPPER", StatusUnrecognized, nil},
		{bytes.NewReader(nil), "", "", StatusUnrecognized, nil},
		{io.MultiReader(strings.NewReader("lower"), iotest.ErrReader(failure)), "lower", "UPPER", StatusUnreadable, failure},
	}
	for i, tc := range tests {
		got, err := scanStatus(tc.reader, []byte(tc.old), []byte(tc.new), 16)
		if got != tc.want || !errors.Is(err, tc.err) {
			t.Errorf("case %d: got %s, %v", i, got, err)
		}
	}
}

func TestInventoryAndSummary(t *testing.T) {
	dir := t.TempDir()
	paths := []string{
		tempData(t, dir, "one", "UPPER"),
		tempData(t, dir, "two", "lower"),
		tempData(t, dir, "three", "other"),
		filepath.Join(dir, "absent"),
	}
	rows := testEngine(t).Inspect(paths)
	for i, row := range rows {
		if row.Path != paths[i] {
			t.Fatal("input order changed")
		}
	}
	if len(rows) != len(paths) || !errors.Is(rows[3].Err, os.ErrNotExist) {
		t.Fatalf("lost original error: %+v", rows)
	}
	summary := rows.Summary()
	want := StatusSummary{StatusPatched: 1, StatusOriginal: 1, StatusUnrecognized: 1, StatusUnreadable: 1, StatusDeferred: 0}
	if !maps.Equal(summary, want) || summary.Total() != len(paths) {
		t.Fatalf("got %+v", summary)
	}
	for _, tc := range []struct {
		rows Inventory
		want string
	}{
		{nil, "empty"}, {rows[:1], "complete"}, {rows[1:2], "original"},
		{rows, "partial"}, {rows[2:], "unknown"}, {Inventory{rows[0], rows[3]}, "unknown"},
	} {
		if got := tc.rows.Summary().State(); got != tc.want {
			t.Fatalf("got %q, want %q", got, tc.want)
		}
	}
}

func TestStatusCacheIdentityAndDeletion(t *testing.T) {
	dir := t.TempDir()
	path := tempData(t, dir, "state", "lower")
	e := testEngine(t)
	check := func(want BinaryStatus) {
		t.Helper()
		got, err := e.Status(path)
		if err != nil || got != want {
			t.Fatalf("got %q, %v, want %q", got, err, want)
		}
	}
	check(StatusOriginal)
	first, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	// Другая запись файловой системы с теми же размером и временем изменения.
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	tempData(t, dir, "state", "UPPER")
	if err := os.Chtimes(path, first.ModTime(), first.ModTime()); err != nil {
		t.Fatal(err)
	}
	check(StatusPatched)
	tempData(t, dir, "state", "other text")
	check(StatusUnrecognized)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if status, err := e.Status(path); status != StatusUnreadable || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale result for missing file: %q, %v", status, err)
	}
}

func TestStatusConcurrentReadsAndCapacity(t *testing.T) {
	e := testEngine(t)
	dir := t.TempDir()
	var paths []string
	for i := 0; i < 80; i++ {
		paths = append(paths, tempData(t, dir, fmt.Sprint(i), "lower"))
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, p := range paths {
				if st, err := e.Status(p); err != nil || st != StatusOriginal {
					t.Errorf("status=%s err=%v", st, err)
					return
				}
			}
		}()
	}
	wg.Wait()
}
