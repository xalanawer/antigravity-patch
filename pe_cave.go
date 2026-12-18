package antipatch

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
)

const (
	caveTrailerSize = 16
	undoEntrySize   = 16
	maxUndoOrigLen  = 11

	caveFlagProxy uint8 = 1 << 0
	caveFlagDial  uint8 = 1 << 1
)

var caveMagic = [4]byte{'A', 'P', 'X', '2'}

var (
	errNoManifest = errors.New("no rollback manifest")
	// ErrInvalidManifest блокирует частичный откат при повреждённом журнале.
	ErrInvalidManifest = errors.New("invalid rollback manifest")
	ErrManifestVersion = fmt.Errorf("%w: unsupported version", ErrInvalidManifest)
)

// undoEntry хранит точные исходные байты одной пропатченной точки в .text (16 байт).
type undoEntry struct {
	SiteRVA   uint32
	OrigLen   uint8
	OrigBytes [maxUndoOrigLen]byte
}

// caveTrailer — самоописываемый 16-байтный манифест в самом конце .text с контрольной суммой CRC32.
type caveTrailer struct {
	FillByte   byte
	EntryCount uint8
	Flags      uint8
	BlockSize  uint32
}

// readCaveTrailer различает отсутствие журнала, чужую версию и повреждение данных.
func readCaveTrailer(buf []byte, img *peImage) (caveTrailer, []undoEntry, error) {
	var tr caveTrailer
	if img.slackSize < caveTrailerSize || img.textEndFO < caveTrailerSize || img.textEndFO > len(buf) {
		return tr, nil, errNoManifest
	}

	tStart := img.textEndFO - caveTrailerSize
	raw := buf[tStart:img.textEndFO]
	if !bytes.Equal(raw[:4], caveMagic[:]) {
		return tr, nil, errNoManifest
	}
	if raw[4] != 1 {
		return tr, nil, fmt.Errorf("%w %d", ErrManifestVersion, raw[4])
	}

	tr.FillByte = raw[5]
	tr.EntryCount = raw[6]
	tr.Flags = raw[7]
	tr.BlockSize = binary.LittleEndian.Uint32(raw[8:12])
	storedCRC := binary.LittleEndian.Uint32(raw[12:16])

	minBlock := uint32(caveTrailerSize + int(tr.EntryCount)*undoEntrySize)
	if tr.EntryCount == 0 || tr.BlockSize < minBlock || uint64(tr.BlockSize) > uint64(img.slackSize) {
		return tr, nil, fmt.Errorf("%w: invalid size or entry count", ErrInvalidManifest)
	}

	blockStart := img.textEndFO - int(tr.BlockSize)
	if blockStart < 0 || blockStart < img.slackFO {
		return tr, nil, fmt.Errorf("%w: block outside section", ErrInvalidManifest)
	}

	// CRC32 покрывает весь блок от начала стабов до поля checksum в trailer.
	actualCRC := crc32.ChecksumIEEE(buf[blockStart : img.textEndFO-4])
	if actualCRC != storedCRC {
		return tr, nil, fmt.Errorf("%w: checksum mismatch", ErrInvalidManifest)
	}

	entriesStart := tStart - int(tr.EntryCount)*undoEntrySize
	entries := make([]undoEntry, tr.EntryCount)
	for i := 0; i < int(tr.EntryCount); i++ {
		e := buf[entriesStart+i*undoEntrySize : entriesStart+(i+1)*undoEntrySize]
		entry := undoEntry{
			SiteRVA: binary.LittleEndian.Uint32(e[0:4]),
			OrigLen: e[4],
		}
		if entry.OrigLen == 0 || int(entry.OrigLen) > maxUndoOrigLen {
			return tr, nil, fmt.Errorf("%w: invalid length at entry %d", ErrInvalidManifest, i)
		}
		copy(entry.OrigBytes[:], e[5:16])
		entries[i] = entry
	}
	return tr, entries, nil
}

// detectUniformPadding проверяет, что хвост .text длиной size заполнен однородным padding-байтом (0xCC или 0x00).
func detectUniformPadding(buf []byte, startFO, size int) (byte, bool) {
	if size <= 0 || startFO < 0 || startFO+size > len(buf) {
		return 0, false
	}
	fill := buf[startFO]
	if fill != 0xcc && fill != 0x00 {
		return 0, false
	}
	for i := startFO + 1; i < startFO+size; i++ {
		if buf[i] != fill {
			return 0, false
		}
	}
	return fill, true
}

type siteWrite struct {
	SiteRVA   uint32
	SiteFO    int
	NewBytes  []byte
	OrigBytes []byte
}

// commitCaveBlock атомарно записывает в хвост .text стабы (от конца назад), журнал отката,
// CRC32-манифест и применяет все правки точек вызова.
func commitCaveBlock(buf []byte, img *peImage, proxyStub, dialStub []byte, writes []siteWrite, flags uint8) (bool, string) {
	if len(writes) == 0 || len(writes) > 16 {
		return false, "no_writes"
	}

	entriesBytes := len(writes) * undoEntrySize
	codeBytes := len(proxyStub) + len(dialStub)
	// Выравниваем начало блока вниз на 8 байт для стабильного выравнивания ARM64 literal pool.
	rawTotal := codeBytes + entriesBytes + caveTrailerSize
	blockSize := (rawTotal + 7) &^ 7
	if blockSize > img.slackSize {
		return false, "no_slack"
	}

	blockStartFO := img.textEndFO - blockSize
	fillByte, ok := detectUniformPadding(buf, blockStartFO, blockSize)
	if !ok {
		return false, "dirty_slack"
	}

	// Записываем стабы вплотную к журналу отката (dialStub оканчивается ровно на 8-байтной границе).
	entriesStartFO := img.textEndFO - caveTrailerSize - entriesBytes
	dialStartFO := entriesStartFO - len(dialStub)
	proxyStartFO := dialStartFO - len(proxyStub)

	// Предварительно сохраняем оригинальные байты всех патч-сайтов.
	for i := range writes {
		if len(writes[i].NewBytes) == 0 || len(writes[i].NewBytes) > maxUndoOrigLen {
			return false, "undo_overflow"
		}
		writes[i].OrigBytes = append([]byte(nil), buf[writes[i].SiteFO:writes[i].SiteFO+len(writes[i].NewBytes)]...)
	}

	// Применяем патчи в коде.
	for _, w := range writes {
		copy(buf[w.SiteFO:w.SiteFO+len(w.NewBytes)], w.NewBytes)
	}

	// Записываем стабы.
	copy(buf[proxyStartFO:proxyStartFO+len(proxyStub)], proxyStub)
	copy(buf[dialStartFO:dialStartFO+len(dialStub)], dialStub)

	// Записываем журнал отката.
	for i, w := range writes {
		dst := buf[entriesStartFO+i*undoEntrySize : entriesStartFO+(i+1)*undoEntrySize]
		clear(dst)
		binary.LittleEndian.PutUint32(dst[0:4], w.SiteRVA)
		dst[4] = uint8(len(w.OrigBytes))
		copy(dst[5:], w.OrigBytes)
	}

	// Записываем 16-байтный манифест и CRC32.
	trDst := buf[img.textEndFO-caveTrailerSize : img.textEndFO]
	copy(trDst[0:4], caveMagic[:])
	trDst[4] = 1
	trDst[5] = fillByte
	trDst[6] = uint8(len(writes))
	trDst[7] = flags
	binary.LittleEndian.PutUint32(trDst[8:12], uint32(blockSize))
	sum := crc32.ChecksumIEEE(buf[blockStartFO : img.textEndFO-4])
	binary.LittleEndian.PutUint32(trDst[12:16], sum)

	return true, "patched"
}

// restoreCaveBlock откатывает все записи из журнала и полностью восстанавливает исходный padding .text.
func restoreCaveBlock(buf []byte, img *peImage) (uint8, error) {
	tr, entries, err := readCaveTrailer(buf, img)
	if err != nil {
		return 0, err
	}

	// Проверяем корректность всех адресов до внесения изменений.
	fos := make([]int, len(entries))
	for i, e := range entries {
		fo, valid := img.rvaToTextFO(e.SiteRVA, int(e.OrigLen), len(buf))
		if !valid {
			return 0, fmt.Errorf("%w: invalid offset at entry %d", ErrInvalidManifest, i)
		}
		fos[i] = fo
	}

	for i, e := range entries {
		copy(buf[fos[i]:fos[i]+int(e.OrigLen)], e.OrigBytes[:e.OrigLen])
	}

	blockStartFO := img.textEndFO - int(tr.BlockSize)
	for i := blockStartFO; i < img.textEndFO; i++ {
		buf[i] = tr.FillByte
	}
	return tr.Flags, nil
}
