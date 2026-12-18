package filememo

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func sampleFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "example")
	if err := os.WriteFile(p, []byte("example"), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMemoExpiryAndEviction(t *testing.T) {
	a, b, c := sampleFile(t), sampleFile(t), sampleFile(t)
	calls := 0
	m := New(2, time.Hour, func(r io.Reader) (int, error) {
		calls++
		return calls, nil
	})
	check := func(path string, want int) {
		t.Helper()
		got, err := m.Read(path)
		if got != want || err != nil {
			t.Fatalf("got %d %v, want %d", got, err, want)
		}
	}
	check(a, 1)
	check(b, 2)
	check(a, 1)
	check(c, 3)
	check(a, 1)
	check(b, 4)
	m.index[b].Value.(*record[int]).deadline = time.Time{}
	check(b, 5)
	m.Forget(b)
	check(b, 6)
	if len(m.index) != 2 || m.recency.Len() != 2 {
		t.Fatal("wrong capacity")
	}
}

func TestMemoSharesReads(t *testing.T) {
	p := sampleFile(t)
	var calls atomic.Int32
	start := make(chan struct{})
	m := New(10, time.Minute, func(r io.Reader) (string, error) {
		calls.Add(1)
		b, err := io.ReadAll(r)
		return string(b), err
	})
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if got, err := m.Read(p); got != "example" || err != nil {
				t.Errorf("got %q, %v", got, err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if n := calls.Load(); n != 1 {
		t.Fatalf("expected one read, got %d", n)
	}
}

func TestMemoNeverStoresReadErrors(t *testing.T) {
	p := sampleFile(t)
	failure := errors.New("temporary error")
	count := 0
	m := New(1, time.Hour, func(io.Reader) (int, error) {
		count++
		if count == 1 {
			return 0, failure
		}
		return count, nil
	})
	if _, err := m.Read(p); !errors.Is(err, failure) {
		t.Fatalf("got %v", err)
	}
	if got, err := m.Read(p); got != 2 || err != nil {
		t.Fatalf("got %d %v", got, err)
	}
}
