package antipatch

import (
	"bytes"
	"debug/gosym"
	"debug/pe"
	"encoding/binary"
)

const (
	fnProxyNew      = "google3/devtools/ai/sandbox/proxy.New"
	fnProxyFromEnv  = "net/http.ProxyFromEnvironment"
	fnConnectMethod = "net/http.(*Transport).connectMethodForRequest"
	fnSafeDial      = "google3/devtools/ai/sandbox/proxy.safeDialControl"
	fnIsBlockedIP   = "google3/devtools/ai/sandbox/proxy.isBlockedIP"
)

type cpuArch int

const (
	archAMD64 cpuArch = iota
	archARM64
)

func (a cpuArch) String() string {
	if a == archARM64 {
		return "arm64"
	}
	return "amd64"
}

type funcRegion struct {
	VA   uint64
	Size int
	FO   int
}

type peImage struct {
	arch      cpuArch
	imageBase uint64
	text      *pe.Section
	rdata     *pe.Section
	slackFO   int
	slackVA   uint64
	slackSize int
	textEndFO int
	textEndVA uint64
	funcs     map[string]funcRegion
}

// openGoPE64 открывает PE32+ (AMD64/ARM64) через debug/pe и загружает символы Go через debug/gosym.
func openGoPE64(data []byte) (*peImage, bool) {
	f, err := pe.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil, false
	}

	var arch cpuArch
	var minLC byte
	var slackAlign int
	switch f.FileHeader.Machine {
	case pe.IMAGE_FILE_MACHINE_AMD64:
		arch, minLC, slackAlign = archAMD64, 1, 1
	case pe.IMAGE_FILE_MACHINE_ARM64:
		arch, minLC, slackAlign = archARM64, 4, 4
	default:
		return nil, false
	}

	oh, ok := f.OptionalHeader.(*pe.OptionalHeader64)
	if !ok {
		return nil, false
	}

	var textSec, rdataSec *pe.Section
	for _, s := range f.Sections {
		switch s.Name {
		case ".text":
			textSec = s
		case ".rdata":
			rdataSec = s
		}
	}
	if textSec == nil || rdataSec == nil {
		return nil, false
	}
	if uint64(textSec.Offset)+uint64(textSec.Size) > uint64(len(data)) ||
		uint64(rdataSec.Offset)+uint64(rdataSec.Size) > uint64(len(data)) {
		return nil, false
	}

	textBaseVA := oh.ImageBase + uint64(textSec.VirtualAddress)
	rdataSlice := data[rdataSec.Offset : rdataSec.Offset+rdataSec.Size]
	symTable, ok := loadGoSymTable(rdataSlice, textBaseVA, minLC)
	if !ok {
		return nil, false
	}

	img := &peImage{
		arch:      arch,
		imageBase: oh.ImageBase,
		text:      textSec,
		rdata:     rdataSec,
		textEndFO: int(textSec.Offset) + int(textSec.Size),
		textEndVA: textBaseVA + uint64(textSec.Size),
		funcs:     make(map[string]funcRegion, 5),
	}

	vsize := int(textSec.VirtualSize)
	alignPad := (slackAlign - (vsize % slackAlign)) % slackAlign
	slackRel := vsize + alignPad
	if slackRel <= int(textSec.Size) {
		img.slackSize = int(textSec.Size) - slackRel
		img.slackFO = int(textSec.Offset) + slackRel
		img.slackVA = textBaseVA + uint64(slackRel)
	}

	for _, name := range []string{
		fnProxyNew,
		fnProxyFromEnv,
		fnConnectMethod,
		fnSafeDial,
		fnIsBlockedIP,
	} {
		fn := symTable.LookupFunc(name)
		if fn == nil || fn.End <= fn.Entry {
			continue
		}
		sz := int(fn.End - fn.Entry)
		fo, ok := img.vaToTextFO(fn.Entry, sz, len(data))
		if !ok {
			continue
		}
		img.funcs[name] = funcRegion{VA: fn.Entry, Size: sz, FO: fo}
	}

	if len(img.funcs) == 0 {
		return nil, false
	}
	return img, true
}

func (img *peImage) vaToTextFO(va uint64, size, dataLen int) (int, bool) {
	if va < img.imageBase || size < 0 {
		return 0, false
	}
	rva := va - img.imageBase
	if rva < uint64(img.text.VirtualAddress) {
		return 0, false
	}
	rel := rva - uint64(img.text.VirtualAddress)
	if rel+uint64(size) > uint64(img.text.Size) {
		return 0, false
	}
	fo := int(img.text.Offset) + int(rel)
	if fo+size > dataLen {
		return 0, false
	}
	return fo, true
}

func (img *peImage) rvaToTextFO(rva uint32, size, dataLen int) (int, bool) {
	return img.vaToTextFO(img.imageBase+uint64(rva), size, dataLen)
}

// findFuncvalVA ищет в .rdata единственный 8-байтный указатель-дескриптор (funcval) на fnVA.
func (img *peImage) findFuncvalVA(data []byte, fnVA uint64) (uint64, bool) {
	rdata := data[img.rdata.Offset : img.rdata.Offset+img.rdata.Size]
	var needle [8]byte
	binary.LittleEndian.PutUint64(needle[:], fnVA)

	matchRel := -1
	for off := 0; off+8 <= len(rdata); off += 8 {
		if bytes.Equal(rdata[off:off+8], needle[:]) {
			if matchRel >= 0 {
				return 0, false
			}
			matchRel = off
		}
	}
	if matchRel < 0 {
		return 0, false
	}
	return img.imageBase + uint64(img.rdata.VirtualAddress) + uint64(matchRel), true
}

func loadGoSymTable(rdata []byte, textBaseVA uint64, minLC byte) (*gosym.Table, bool) {
	magic := []byte{0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, minLC, 0x08}

	offset := 0
	for offset < len(rdata) {
		rel := bytes.Index(rdata[offset:], magic)
		if rel < 0 {
			break
		}
		pos := offset + rel
		offset = pos + 1

		slice := rdata[pos:]
		if !validGo120HeaderBounds(slice) {
			continue
		}
		if table, ok := safeNewGoSymTable(slice, textBaseVA); ok && len(table.Funcs) > 0 {
			return table, true
		}
	}
	return nil, false
}

func validGo120HeaderBounds(b []byte) bool {
	if len(b) < 72 {
		return false
	}
	nfunc := binary.LittleEndian.Uint64(b[8:16])
	if nfunc == 0 {
		return false
	}
	limit := uint64(len(b))
	for _, off := range []uint64{
		binary.LittleEndian.Uint64(b[32:40]),
		binary.LittleEndian.Uint64(b[40:48]),
		binary.LittleEndian.Uint64(b[48:56]),
		binary.LittleEndian.Uint64(b[56:64]),
	} {
		if off > limit {
			return false
		}
	}
	pclnOff := binary.LittleEndian.Uint64(b[64:72])
	ftabBytes := (nfunc + 1) * 8
	if pclnOff >= limit || ftabBytes/8 != nfunc+1 || pclnOff+ftabBytes > limit {
		return false
	}
	return true
}

func safeNewGoSymTable(pcln []byte, textBaseVA uint64) (tbl *gosym.Table, ok bool) {
	defer func() {
		if recover() != nil {
			tbl, ok = nil, false
		}
	}()
	lt := gosym.NewLineTable(pcln, textBaseVA)
	t, err := gosym.NewTable(nil, lt)
	if err != nil || t == nil {
		return nil, false
	}
	return t, true
}