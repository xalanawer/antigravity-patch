package antipatch

import (
	"io"
	"os"

	"antipatch/inspection"
)

// Совместимость с исходным API библиотеки.
type (
	BinaryStatus  = inspection.Verdict
	FileStatus    = inspection.Observation
	Inventory     = inspection.Batch
	StatusSummary = inspection.Distribution
)

const (
	StatusPatched      = inspection.Patched
	StatusOriginal     = inspection.Original
	StatusUnrecognized = inspection.Unknown
	StatusUnreadable   = inspection.Unreadable
	StatusDeferred     = inspection.Deferred
)

func readFailure(err error) (BinaryStatus, error) {
	if isBusy(err) {
		return StatusDeferred, err
	}
	return StatusUnreadable, err
}

// ReadStatus всегда перечитывает файл без кэша.
func ReadStatus(path string, oldSig, newSig []byte) (BinaryStatus, error) {
	return readStatusWithBuffer(path, oldSig, newSig, 0)
}

func readStatusWithBuffer(path string, oldSig, newSig []byte, size int) (BinaryStatus, error) {
	if len(oldSig) == 0 && len(newSig) == 0 {
		return StatusUnrecognized, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return readFailure(err)
	}
	defer f.Close()
	return scanStatus(f, oldSig, newSig, size)
}

func scanStatus(src io.Reader, oldSig, newSig []byte, size int) (BinaryStatus, error) {
	v, err := inspection.Compile(oldSig, newSig, size).Scan(src)
	if err != nil {
		return readFailure(err)
	}
	return v, nil
}

// NewInspector создаёт только средство чтения и отчётности.
func NewInspector(oldName, newName string) *inspection.Catalog {
	m := inspection.Compile([]byte(oldName), []byte(newName), 0)
	return inspection.New(m, isBusy)
}

func (e *Engine) Status(path string) (BinaryStatus, error) { return e.catalog.Lookup(path) }

func (e *Engine) Inspect(paths []string) Inventory { return e.catalog.Inspect(paths) }
