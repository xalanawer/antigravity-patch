package antipatch

import "bytes"

// LiteralTransformer выполняет обратимую и идемпотентную in-place замену всех непересекающихся вхождений ASCII-строки.
type LiteralTransformer struct {
	name     string
	from     []byte
	to       []byte
	required bool
}

func NewLiteralTransformer(name, from, to string, required bool) *LiteralTransformer {
	return &LiteralTransformer{
		name:     name,
		from:     []byte(from),
		to:       []byte(to),
		required: required,
	}
}

func (t *LiteralTransformer) Name() string   { return t.name }
func (t *LiteralTransformer) Required() bool { return t.required }

func (t *LiteralTransformer) Apply(buf []byte) StepReport {
	n := replaceNonOverlapping(buf, t.from, t.to)
	if n > 0 {
		return StepReport{Name: t.name, State: StepApplied, Count: n}
	}
	if bytes.Contains(buf, t.to) {
		return StepReport{Name: t.name, State: StepNoOp}
	}
	if t.required {
		return StepReport{Name: t.name, State: StepFailed, Err: ErrPrimarySignatureAbsent}
	}
	return StepReport{Name: t.name, State: StepSkipped, Details: "literal absent"}
}

func (t *LiteralTransformer) Restore(buf []byte) StepReport {
	n := replaceNonOverlapping(buf, t.to, t.from)
	if n > 0 {
		return StepReport{Name: t.name, State: StepRestored, Count: n}
	}
	if bytes.Contains(buf, t.from) {
		return StepReport{Name: t.name, State: StepNoOp}
	}
	if t.required {
		return StepReport{Name: t.name, State: StepFailed, Err: ErrPrimarySignatureAbsent}
	}
	return StepReport{Name: t.name, State: StepSkipped, Details: "literal absent"}
}

func replaceNonOverlapping(buf, from, to []byte) int {
	if len(from) == 0 || len(from) != len(to) || len(buf) < len(from) {
		return 0
	}
	replaced := 0
	pos := 0
	for pos <= len(buf)-len(from) {
		idx := bytes.Index(buf[pos:], from)
		if idx < 0 {
			break
		}
		at := pos + idx
		copy(buf[at:at+len(to)], to)
		replaced++
		pos = at + len(from)
	}
	return replaced
}