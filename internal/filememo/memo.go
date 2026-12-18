// Package filememo объединяет одновременные чтения одной версии файла.
// Результаты живут только в памяти и вытесняются по давности использования.
package filememo

import (
	"container/list"
	"io"
	"os"
	"sync"
	"time"
)

type record[T any] struct {
	key      string
	revision os.FileInfo
	deadline time.Time
	fetch    func() (T, error)
}

// Memo хранит результаты одной операции чтения. Экземпляр можно использовать
// из разных горутин. Конфигурация операции фиксируется при создании.
type Memo[T any] struct {
	mu       sync.Mutex
	recency  list.List
	index    map[string]*list.Element
	limit    int
	lifetime time.Duration
	observe  func(io.Reader) (T, error)
}

func New[T any](limit int, lifetime time.Duration, observe func(io.Reader) (T, error)) *Memo[T] {
	return &Memo[T]{
		limit: limit, lifetime: lifetime, observe: observe,
		index: make(map[string]*list.Element),
	}
}

func equivalent(a, b os.FileInfo) bool {
	return a.Size() == b.Size() && a.ModTime().Equal(b.ModTime()) && os.SameFile(a, b)
}

func (m *Memo[T]) remove(el *list.Element) {
	if el != nil {
		delete(m.index, el.Value.(*record[T]).key)
		m.recency.Remove(el)
	}
}

// Forget исключает дальнейшее использование сохранённого результата.
func (m *Memo[T]) Forget(key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.remove(m.index[key])
}

// Read проверяет доступность файла даже при попадании в кэш.
func (m *Memo[T]) Read(path string) (T, error) {
	f, err := os.Open(path)
	if err != nil {
		m.Forget(path)
		var zero T
		return zero, err
	}
	defer f.Close()
	stamp, err := f.Stat()
	if err != nil || !stamp.Mode().IsRegular() || m.limit <= 0 || m.lifetime <= 0 {
		return m.observe(f)
	}
	return m.request(path, f, stamp).fetch()
}

func (m *Memo[T]) request(key string, f *os.File, stamp os.FileInfo) *record[T] {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if el := m.index[key]; el != nil {
		r := el.Value.(*record[T])
		if now.Before(r.deadline) && equivalent(stamp, r.revision) {
			m.recency.MoveToFront(el)
			return r
		}
		m.remove(el)
	}
	if m.recency.Len() >= m.limit {
		m.remove(m.recency.Back())
	}
	r := &record[T]{key: key, revision: stamp, deadline: now.Add(m.lifetime)}
	el := m.recency.PushFront(r)
	m.index[key] = el

	// Чтение выполняется за пределами общей блокировки. Владелец дескриптора
	// тоже вызывает fetch перед Close и ждёт окончания общей операции.
	r.fetch = sync.OnceValues(func() (T, error) {
		value, err := m.observe(f)
		after, statErr := f.Stat()
		if err != nil || statErr != nil || !equivalent(stamp, after) {
			m.mu.Lock()
			// Параллельная замена могла зарегистрировать новую версию.
			if m.index[key] == el {
				m.remove(el)
			}
			m.mu.Unlock()
		}
		return value, err
	})
	return r
}
