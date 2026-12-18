package antipatch

import (
	"encoding/binary"
	"strconv"
	"strings"

	"golang.org/x/arch/arm64/arm64asm"
)

const arm64ProxyStubSize = 32

type decodedARM64 struct {
	off  int
	inst arm64asm.Inst
}

func decodeAllARM64(code []byte) []decodedARM64 {
	list := make([]decodedARM64, 0, len(code)/4)
	for pos := 0; pos+4 <= len(code); pos += 4 {
		inst, err := arm64asm.Decode(code[pos : pos+4])
		if err != nil {
			continue
		}
		list = append(list, decodedARM64{off: pos, inst: inst})
	}
	return list
}

func arm64XRegNum(arg arm64asm.Arg) (byte, bool) {
	var r arm64asm.Reg
	switch v := arg.(type) {
	case arm64asm.Reg:
		r = v
	case arm64asm.RegSP:
		r = arm64asm.Reg(v)
	default:
		return 0, false
	}
	if r >= arm64asm.X0 && r <= arm64asm.X30 {
		return byte(r - arm64asm.X0), true
	}
	return 0, false
}

func parseArm64MemOffset(m arm64asm.MemImmediate) (int64, bool) {
	if m.Mode != arm64asm.AddrOffset {
		return 0, false
	}
	s := m.String()
	idx := strings.Index(s, ",#")
	if idx < 0 {
		return 0, true
	}
	tail := strings.TrimSuffix(s[idx+2:], "]")
	v, err := strconv.ParseInt(tail, 0, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func parseArm64AddImm(arg arm64asm.Arg) (int64, bool) {
	switch v := arg.(type) {
	case arm64asm.Imm:
		return int64(v.Imm), true
	case arm64asm.ImmShift:
		s := v.String()
		if !strings.HasPrefix(s, "#") {
			return 0, false
		}
		parts := strings.Split(s[1:], ",")
		base, err := strconv.ParseInt(strings.TrimSpace(parts[0]), 0, 64)
		if err != nil {
			return 0, false
		}
		if len(parts) > 1 && strings.Contains(parts[1], "#12") {
			base <<= 12
		}
		return base, true
	default:
		return 0, false
	}
}

// detectProxyOffsetARM64 ищет в connectMethodForRequest первую загрузку поля структуры
// [Xn + off] (в любой регистр X0..X28) с немедленной проверкой на nil (CBZ/CBNZ).
func detectProxyOffsetARM64(code []byte) (uint32, bool) {
	insns := decodeAllARM64(code)
	for i := 0; i+1 < len(insns); i++ {
		if insns[i+1].off != insns[i].off+4 {
			continue
		}
		i0, i1 := insns[i].inst, insns[i+1].inst
		if i0.Op != arm64asm.LDR {
			continue
		}
		dst, ok1 := arm64XRegNum(i0.Args[0])
		mem, ok2 := i0.Args[1].(arm64asm.MemImmediate)
		if !ok1 || !ok2 || dst > 28 {
			continue
		}
		if base, ok := arm64XRegNum(mem.Base); !ok || base > 28 {
			continue
		}
		off, ok := parseArm64MemOffset(mem)
		if !ok || off < 0x40 || off > 0x200 || off%8 != 0 {
			continue
		}
		if i1.Op != arm64asm.CBZ && i1.Op != arm64asm.CBNZ {
			continue
		}
		chkReg, ok := arm64XRegNum(i1.Args[0])
		if ok && chkReg == dst {
			return uint32(off), true
		}
	}
	return 0, false
}

func hasAdrpAddToTargetARM64(code []byte, fnVA, targetVA uint64) bool {
	insns := decodeAllARM64(code)
	for i := 0; i+1 < len(insns); i++ {
		if insns[i+1].off != insns[i].off+4 {
			continue
		}
		i0, i1 := insns[i].inst, insns[i+1].inst
		if i0.Op != arm64asm.ADRP || i1.Op != arm64asm.ADD {
			continue
		}
		rd0, ok0 := arm64XRegNum(i0.Args[0])
		rel, okRel := i0.Args[1].(arm64asm.PCRel)
		rd1, ok1 := arm64XRegNum(i1.Args[0])
		rn1, ok2 := arm64XRegNum(i1.Args[1])
		imm, okImm := parseArm64AddImm(i1.Args[2])
		if !ok0 || !okRel || !ok1 || !ok2 || !okImm || rd0 != rd1 || rd0 != rn1 {
			continue
		}
		page := int64((fnVA+uint64(insns[i].off))&^0xfff) + int64(rel)
		if uint64(page+imm) == targetVA {
			return true
		}
	}
	return false
}

// findProxyNewRetsARM64 возвращает смещения всех инструкций RET в proxy.New.
// Перехват RET напрямую не зависит от распределения регистров и стековых спиллов.
func findProxyNewRetsARM64(code []byte) []int {
	var rets []int
	for _, d := range decodeAllARM64(code) {
		if d.inst.Op == arm64asm.RET {
			rets = append(rets, d.off)
		}
	}
	return rets
}

// findIsBlockedCallARM64 находит единственный BL isBlockedIP внутри safeDialControl.
func findIsBlockedCallARM64(code []byte, fnVA, isBlockedVA uint64) (int, bool) {
	found := -1
	for _, d := range decodeAllARM64(code) {
		if d.inst.Op != arm64asm.BL {
			continue
		}
		rel, ok := d.inst.Args[0].(arm64asm.PCRel)
		if !ok {
			continue
		}
		if uint64(int64(fnVA)+int64(d.off)+int64(rel)) == isBlockedVA {
			if found >= 0 {
				return 0, false
			}
			found = d.off
		}
	}
	return found, found >= 0
}

// --- ARM64 encoders ---

func encodeArm64B(fromVA, toVA uint64, withLink bool) (uint32, bool) {
	diff := int64(toVA) - int64(fromVA)
	if diff%4 != 0 {
		return 0, false
	}
	imm26 := diff >> 2
	if imm26 < -(1<<25) || imm26 >= (1<<25) {
		return 0, false
	}
	op := uint32(0x1400_0000)
	if withLink {
		op = 0x9400_0000
	}
	return op | (uint32(imm26) & 0x03ff_ffff), true
}

func encodeArm64ADRP(rd byte, fromVA, targetVA uint64) (uint32, bool) {
	pageDelta := int64(targetVA>>12) - int64(fromVA>>12)
	if pageDelta < -(1<<20) || pageDelta >= (1<<20) {
		return 0, false
	}
	imm := uint32(pageDelta) & 0x1f_ffff
	return 0x9000_0000 | ((imm & 3) << 29) | (((imm >> 2) & 0x7_ffff) << 5) | uint32(rd), true
}

func encodeArm64AddImm(rd, rn byte, imm12 uint16) uint32 {
	return 0x9100_0000 | (uint32(imm12&0xfff) << 10) | (uint32(rn) << 5) | uint32(rd)
}

// buildProxyStubARM64 строит 32-байтный RET-трамплин на регистрах x10/x11:
// проверяет X0!=nil && X1==nil, затем записывает funcval в [tr + proxyOff] и возвращает управление.
func buildProxyStubARM64(stubVA, funcvalVA uint64, proxyOff uint32) ([]byte, bool) {
	if proxyOff%8 != 0 || (proxyOff/8) >= 4096 {
		return nil, false
	}
	adrp, ok := encodeArm64ADRP(11, stubVA+16, funcvalVA)
	if !ok {
		return nil, false
	}

	words := [8]uint32{
		0xb400_00e0,                                             // cbz x0, +7 -> ret
		0xb500_00c1,                                             // cbnz x1, +6 -> ret
		0xf940_100a,                                             // ldr x10, [x0, #0x20]
		0xb400_008a,                                             // cbz x10, +4 -> ret
		adrp,                                                    // adrp x11, page(funcvalVA)
		encodeArm64AddImm(11, 11, uint16(funcvalVA&0xfff)),      // add x11, x11, #pageoff
		0xf900_0000 | ((proxyOff / 8) << 10) | (10 << 5) | 11,   // str x11, [x10, #proxyOff]
		0xd65f_03c0,                                             // ret
	}

	out := make([]byte, arm64ProxyStubSize)
	for i, w := range words {
		binary.LittleEndian.PutUint32(out[i*4:], w)
	}
	return out, true
}

func dialStubSizeARM64(portCount int) int {
	if portCount == 0 {
		return 0
	}
	insnCount := 8 + 3*portCount
	if insnCount%2 != 0 {
		insnCount++ // 4-байтный NOP для 8-байтного выравнивания literal pool
	}
	return insnCount*4 + 8
}

// buildDialStubARM64 строит Port-First обёртку на регистрах x9/x10/x11 с PC-relative literal pool.
func buildDialStubARM64(stubVA, isBlockedVA uint64, ports []uint16) ([]byte, bool) {
	if len(ports) == 0 {
		return nil, false
	}

	origIdx := 1 + 3*len(ports)
	checkIPIdx := origIdx + 1
	endInsnIdx := checkIPIdx + 6
	needAlignNOP := endInsnIdx%2 != 0
	litIdx := endInsnIdx
	if needAlignNOP {
		litIdx++
	}

	bOrig, ok := encodeArm64B(stubVA+uint64(origIdx*4), isBlockedVA, false)
	if !ok {
		return nil, false
	}

	words := make([]uint32, 0, litIdx)
	// and w10, w3, #0xffff
	words = append(words, 0x1200_3c6a)

	for _, port := range ports {
		words = append(words,
			0x5280_0000|(uint32(port)<<5)|11, // movz w11, #port
			0x6b0b_015f,                      // cmp w10, w11
		)
		relCheck := checkIPIdx - len(words)
		words = append(words, 0x5400_0000|(uint32(relCheck)<<5)) // b.eq check_ip
	}

	ldrDelta := uint32(litIdx - (checkIPIdx + 1))
	words = append(words,
		bOrig,                               // orig: b isBlockedIP
		0xb5ff_ffe0,                         // check_ip: cbnz x0, orig (-1)
		0x5800_0000|(ldrDelta<<5)|9,         // ldr x9, lit_loopback
		0xeb09_003f,                         // cmp x1, x9
		0x54ff_ff81,                         // b.ne orig (-4)
		0x2a1f_03e0,                         // mov w0, wzr
		0xd65f_03c0,                         // ret
	)
	if needAlignNOP {
		words = append(words, 0xd503_201f) // nop
	}

	out := make([]byte, len(words)*4+8)
	for i, w := range words {
		binary.LittleEndian.PutUint32(out[i*4:], w)
	}
	binary.LittleEndian.PutUint64(out[len(words)*4:], ipv4MappedLoopbackLow64)
	return out, true
}