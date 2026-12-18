package inspection

import (
	"runtime"
	"sync"
	"time"

	"antipatch/internal/filememo"
)

type Verdict string

const (
	Patched    Verdict = "patched"
	Original   Verdict = "original"
	Unknown    Verdict = "unrecognized"
	Unreadable Verdict = "unreadable"
	Deferred   Verdict = "deferred"
)

type Observation struct {
	Path   string
	Status Verdict
	Err    error
}

type Batch []Observation

// Catalog привязывает поиск к кэшу одного набора образцов.
// Политика временных ошибок зависит от ОС и может быть nil.
type Catalog struct {
	memo      *filememo.Memo[Verdict]
	transient func(error) bool
}

func New(m Matcher, transient func(error) bool) *Catalog {
	return &Catalog{memo: filememo.New(64, 30*time.Second, m.Scan), transient: transient}
}

func (c *Catalog) Forget(path string) { c.memo.Forget(path) }

func (c *Catalog) Lookup(path string) (Verdict, error) {
	v, err := c.memo.Read(path)
	if err == nil {
		return v, nil
	}
	if c.transient != nil && c.transient(err) {
		return Deferred, err
	}
	return Unreadable, err
}

// Inspect проверяет каждый уникальный путь один раз. Даже при ошибке все
// повторы в одном запросе получают одинаковый результат на своих позициях.
func (c *Catalog) Inspect(paths []string) Batch {
	rows := make(Batch, len(paths))
	positions := make(map[string][]int, len(paths))
	for i, key := range paths {
		positions[key] = append(positions[key], i)
	}

	eval := func(key string) {
		v, err := c.Lookup(key)
		for _, i := range positions[key] {
			rows[i] = Observation{Path: key, Status: v, Err: err}
		}
	}
	parallelism := min(4, runtime.GOMAXPROCS(0), len(positions))
	if parallelism <= 1 {
		for key := range positions {
			eval(key)
		}
		return rows
	}
	queue := make(chan string)
	var wg sync.WaitGroup
	wg.Add(parallelism)
	for range parallelism {
		go func() {
			defer wg.Done()
			for key := range queue {
				eval(key)
			}
		}()
	}
	for key := range positions {
		queue <- key
	}
	close(queue)
	wg.Wait()
	return rows
}

// Distribution всегда содержит и категории с нулевой частотой.
type Distribution map[Verdict]int

func (rows Batch) Summary() Distribution {
	counts := Distribution{Patched: 0, Original: 0, Unknown: 0, Unreadable: 0, Deferred: 0}
	for _, row := range rows {
		counts[row.Status]++
	}
	return counts
}

func (d Distribution) Total() int {
	sum := 0
	for _, frequency := range d {
		sum += frequency
	}
	return sum
}

func (d Distribution) State() string {
	n := d.Total()
	switch {
	case n == 0:
		return "empty"
	case d[Original] == n:
		return "original"
	case d[Patched] == n:
		return "complete"
	case d[Original] > 0 && d[Patched] > 0:
		return "partial"
	default:
		return "unknown"
	}
}
