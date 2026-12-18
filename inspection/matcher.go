// Package inspection классифицирует потоки байтов и файлы в режиме чтения.
// Два образца задаёт вызывающая сторона. При совпадении обоих приоритет у второго.
package inspection

import (
	"bytes"
	"io"
)

// Matcher неизменяем после создания. Параллельные вызовы Scan независимы.
type Matcher struct {
	base, preferred pattern
	chunk           int
}

// Compile копирует образцы. Пустая строка отключает соответствующий поиск.
func Compile(base, preferred []byte, chunk int) Matcher {
	if chunk <= 0 {
		chunk = 256 << 10
	}
	return Matcher{base: prepare(base), preferred: prepare(preferred), chunk: chunk}
}

type pattern struct {
	literal  []byte
	fallback []int
}

// Префикс-функция Кнута — Морриса — Пратта позволяет продолжать поиск
// с любой позиции, даже если длина образца превосходит размер порции.
func prepare(literal []byte) pattern {
	p := pattern{literal: bytes.Clone(literal), fallback: make([]int, len(literal))}
	for i := 1; i < len(literal); i++ {
		p.fallback[i] = p.next(p.fallback[i-1], literal[i])
	}
	return p
}

func (p pattern) next(matched int, symbol byte) int {
	for matched > 0 && p.literal[matched] != symbol {
		matched = p.fallback[matched-1]
	}
	if p.literal[matched] == symbol {
		matched++
	}
	return matched
}

// advance принимает длину совпавшего префикса. Полное совпадение терминально.
func (p pattern) advance(matched int, part []byte) (int, bool) {
	n := len(p.literal)
	if n == 0 {
		return 0, false
	}
	// Сначала разрешаем незавершённое совпадение предыдущей порции.
	for matched > 0 && len(part) > 0 {
		matched = p.next(matched, part[0])
		if matched == n {
			return n, true
		}
		part = part[1:]
	}
	if len(part) >= n {
		// Внутри большой порции используем оптимизированный поиск Go.
		if bytes.Contains(part, p.literal) {
			return n, true
		}
		// Незавершённый префикс может начинаться только в последних n-1 байтах.
		part = part[len(part)-(n-1):]
	}
	for _, symbol := range part {
		matched = p.next(matched, symbol)
	}
	return matched, false
}

// Scan читает произвольный io.Reader. Ошибка чтения после первого образца
// остаётся ошибкой, поскольку во второй части мог встретиться приоритетный.
func (m Matcher) Scan(src io.Reader) (Verdict, error) {
	if len(m.base.literal) == 0 && len(m.preferred.literal) == 0 {
		return Unknown, nil
	}
	scratch := make([]byte, m.chunk)
	var a, b, stall int
	verdict := Unknown
	for {
		n, err := src.Read(scratch)
		if n > 0 {
			stall = 0
			var found bool
			b, found = m.preferred.advance(b, scratch[:n])
			if found {
				return Patched, nil
			}
			if verdict == Unknown {
				a, found = m.base.advance(a, scratch[:n])
				if found {
					verdict = Original
				}
			}
		} else if err == nil {
			stall++
			if stall == 100 {
				return Unreadable, io.ErrNoProgress
			}
		}
		switch err {
		case io.EOF:
			return verdict, nil
		case nil:
			continue
		default:
			return Unreadable, err
		}
	}
}
