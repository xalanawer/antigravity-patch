package inspection_test

import (
	"bytes"
	"errors"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"

	"antipatch/inspection"
)

func reference(data, base, preferred []byte) inspection.Verdict {
	switch {
	case len(preferred) > 0 && bytes.Contains(data, preferred):
		return inspection.Patched
	case len(base) > 0 && bytes.Contains(data, base):
		return inspection.Original
	default:
		return inspection.Unknown
	}
}

func TestMatcherRandomStreams(t *testing.T) {
	// Маленький алфавит создаёт много перекрывающихся совпадений, в том числе
	// нулевые байты и невалидные последовательности UTF-8.
	rng := rand.New(rand.NewSource(42))
	draw := func(n int) []byte {
		alphabet := []byte{0, 0xff, 'a', 'b'}
		v := make([]byte, n)
		for i := range v {
			v[i] = alphabet[rng.Intn(len(alphabet))]
		}
		return v
	}
	for i := 0; i < 10000; i++ {
		data := draw(rng.Intn(256))
		base, preferred := draw(rng.Intn(32)), draw(rng.Intn(32))
		for _, p := range [][]byte{base, preferred} {
			if len(p) <= len(data) && rng.Intn(2) == 0 {
				copy(data[rng.Intn(len(data)-len(p)+1):], p)
			}
		}
		want := reference(data, base, preferred)
		step := 1 + rng.Intn(40)
		m := inspection.Compile(base, preferred, step)
		got, err := m.Scan(bytes.NewReader(data))
		if err != nil || got != want {
			t.Fatalf("case %d step=%d got=%s err=%v want=%s data=%x base=%x preferred=%x", i, step, got, err, want, data, base, preferred)
		}
	}
}

func TestMatcherOwnsPatterns(t *testing.T) {
	base, preferred := []byte("ababa"), []byte("abababac")
	m := inspection.Compile(base, preferred, 2)
	clear(base)
	clear(preferred)
	for _, tc := range []struct {
		input string
		want  inspection.Verdict
	}{
		{"ababababababac", inspection.Patched},
		{"ababa", inspection.Original},
		{"ab", inspection.Unknown},
	} {
		v, err := m.Scan(iotest.OneByteReader(strings.NewReader(tc.input)))
		if v != tc.want || err != nil {
			t.Fatalf("%q: %v %v", tc.input, v, err)
		}
	}
}

type stalled struct{}

func (stalled) Read([]byte) (int, error) { return 0, nil }

func TestMatcherNoProgress(t *testing.T) {
	m := inspection.Compile([]byte("A"), nil, 8)
	v, err := m.Scan(stalled{})
	if !errors.Is(err, io.ErrNoProgress) || v != inspection.Unreadable {
		t.Fatalf("got %s, %v", v, err)
	}
}

func TestCatalogDuplicatesAndOrder(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sample")
	if err := os.WriteFile(path, []byte("green"), 0600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing")
	var calls atomic.Int32
	c := inspection.New(inspection.Compile([]byte("blue"), []byte("green"), 3), func(err error) bool {
		calls.Add(1)
		return errors.Is(err, os.ErrNotExist)
	})
	rows := c.Inspect([]string{missing, path, missing, path, missing})
	if len(rows) != 5 || calls.Load() != 1 {
		t.Fatalf("rows=%v failed reads=%d", rows, calls.Load())
	}
	for i, row := range rows {
		if i%2 == 0 {
			if row.Path != missing || row.Status != inspection.Deferred || !errors.Is(row.Err, os.ErrNotExist) {
				t.Errorf("missing position %d: %+v", i, row)
			}
		} else if row.Path != path || row.Status != inspection.Patched || row.Err != nil {
			t.Errorf("existing position %d: %+v", i, row)
		}
	}
	if len(c.Inspect(nil)) != 0 {
		t.Fatal("empty request")
	}
	if got := c.Inspect([]string{path, path}).Summary().State(); got != "complete" {
		t.Fatal(got)
	}
}
