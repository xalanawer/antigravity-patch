package antipatch

import (
	"encoding/binary"
	"math"

	"golang.org/x/arch/x86/x86asm"
)

const ipv4MappedLoopbackLow64 uint64 = 0x0000_ffff_7f00_0001

type decodedX64 struct {
	off  int
	inst x86asm.Inst
}

func decodeAllX64(code []byte) []decodedX64 {
	var out []decodedX64
	for pos := 0; pos < len(code); {
		inst, err := x86asm.Decode(code[pos:], 64)
		if err != nil || inst.Len <= 0 {
			pos++
			continue
		}
		out = append(out, decodedX64{off: pos, inst: inst})
		pos += inst.Len
	}
	return out
}

func isX64GPR64(r x86asm.Reg) bool {
	return r >= x86asm.RAX && r <= x86asm.R15
}

func isX64CondJump(op x86asm.Op) bool {
	switch op {
	case x86asm.JE, x86asm.JNE, x86asm.JA, x86asm.JAE, x86asm.JB, x86asm.JBE,
		x86asm.JG, x86asm.JGE, x86asm.JL, x86asm.JLE, x86asm.JS, x86asm.JNS,
		x86asm.JO, x86asm.JNO, x86asm.JP, x86asm.JNP:
		return true
	default:
		return false
	}
}

func isX64ControlFlow(op x86asm.Op) bool {
	return op == x86asm.JMP || op == x86asm.CALL || op == x86asm.RET || isX64CondJump(op)
}

func isX64PCRelative(inst x86asm.Inst) bool {
	for _, arg := range inst.Args {
		if arg == nil {
			continue
		}
		if _, ok := arg.(x86asm.Rel); ok {
			return true
		}
		if m, ok := arg.(x86asm.Mem); ok && m.Base == x86asm.RIP {
			return true
		}
	}
	return false
}

func collectX64BranchTargets(insns []decodedX64) map[int]bool {
	targets := make(map[int]bool)
	for _, d := range insns {
		if d.inst.Op != x86asm.JMP && !isX64CondJump(d.inst.Op) {
			continue
		}
		if rel, ok := d.inst.Args[0].(x86asm.Rel); ok {
			targets[d.off+d.inst.Len+int(rel)] = true
		}
	}
	return targets
}

// detectProxyOffsetX64 определяет смещение Transport.Proxy в connectMethodForRequest,
// находя первую загрузку поля структуры (в любой GPR64) с последующей проверкой на nil и условным переходом.
func detectProxyOffsetX64(code []byte) (uint32, bool) {
	insns := decodeAllX64(code)
	for i := 0; i < len(insns); i++ {
		inst := insns[i].inst

		// Вариант 1: MOV reg64, [base + disp]; ...; TEST reg64, reg64 (или CMP reg64, 0); Jcc
		if inst.Op == x86asm.MOV {
			dst, ok1 := inst.Args[0].(x86asm.Reg)
			mem, ok2 := inst.Args[1].(x86asm.Mem)
			if !ok1 || !ok2 || !isX64GPR64(dst) {
				continue
			}
			if !isX64GPR64(mem.Base) || mem.Base == x86asm.RSP || mem.Index != 0 {
				continue
			}
			if mem.Disp < 0x40 || mem.Disp > 0x200 || mem.Disp%8 != 0 {
				continue
			}
			j := nextNonNOPX64(insns, i+1)
			if j < 0 {
				continue
			}
			chk := insns[j].inst
			isNilCheck := (chk.Op == x86asm.TEST && chk.Args[0] == dst && chk.Args[1] == dst) ||
				(chk.Op == x86asm.CMP && chk.Args[0] == dst && chk.Args[1] == x86asm.Imm(0))
			if !isNilCheck {
				continue
			}
			k := nextNonNOPX64(insns, j+1)
			if k >= 0 && (insns[k].inst.Op == x86asm.JE || insns[k].inst.Op == x86asm.JNE) {
				return uint32(mem.Disp), true
			}
		}

		// Вариант 2: CMP QWORD [base + disp], 0; JE/JNE
		if inst.Op == x86asm.CMP {
			mem, ok1 := inst.Args[0].(x86asm.Mem)
			imm, ok2 := inst.Args[1].(x86asm.Imm)
			if !ok1 || !ok2 || imm != 0 || !isX64GPR64(mem.Base) || mem.Base == x86asm.RSP || mem.Index != 0 {
				continue
			}
			if mem.Disp < 0x40 || mem.Disp > 0x200 || mem.Disp%8 != 0 {
				continue
			}
			k := nextNonNOPX64(insns, i+1)
			if k >= 0 && (insns[k].inst.Op == x86asm.JE || insns[k].inst.Op == x86asm.JNE) {
				return uint32(mem.Disp), true
			}
		}
	}
	return 0, false
}

func nextNonNOPX64(insns []decodedX64, start int) int {
	for i := start; i < len(insns); i++ {
		if insns[i].inst.Op != x86asm.NOP {
			return i
		}
	}
	return -1
}

func hasRipLeaToTargetX64(code []byte, fnVA, targetVA uint64) bool {
	for _, d := range decodeAllX64(code) {
		if d.inst.Op != x86asm.LEA {
			continue
		}
		mem, ok := d.inst.Args[1].(x86asm.Mem)
		if !ok || mem.Base != x86asm.RIP {
			continue
		}
		if uint64(int64(fnVA)+int64(d.off)+int64(d.inst.Len)+mem.Disp) == targetVA {
			return true
		}
	}
	return false
}

func isZeroRegX64(inst x86asm.Inst, r32, r64 x86asm.Reg) bool {
	if inst.Op == x86asm.XOR {
		return (inst.Args[0] == r32 && inst.Args[1] == r32) || (inst.Args[0] == r64 && inst.Args[1] == r64)
	}
	if inst.Op == x86asm.MOV {
		imm, ok := inst.Args[1].(x86asm.Imm)
		return ok && imm == 0 && (inst.Args[0] == r32 || inst.Args[0] == r64)
	}
	return false
}

type x64RelocWindow struct {
	patchOff  int
	resumeOff int
	origBytes []byte
}

// planProxyNewX64 через анализ графа переходов (CFG) находит в proxy.New безопасное
// окно инструкций (>= 5 байт) на пути возврата (*Proxy, nil), которое можно перенести в трамплин
// без повреждения точек входа любых других переходов.
func planProxyNewX64(code []byte) (x64RelocWindow, bool) {
	insns := decodeAllX64(code)
	targets := collectX64BranchTargets(insns)

	var candidates []x64RelocWindow

	for retIdx := 0; retIdx < len(insns); retIdx++ {
		if insns[retIdx].inst.Op != x86asm.RET {
			continue
		}

		// Идём назад от RET в пределах straight-line хвоста (максимум 10 инструкций).
		blockStart := retIdx
		for k := retIdx - 1; k >= 0 && retIdx-k <= 10; k-- {
			if isX64ControlFlow(insns[k].inst.Op) {
				break
			}
			blockStart = k
			if targets[insns[k].off] {
				break
			}
		}

		// Проверяем, что это путь возврата (*Proxy, nil): обнуляются EBX и ECX, но не RAX.
		zeroBX, zeroCX := -1, -1
		zeroAX := false
		lastWriteAX := -1
		for k := blockStart; k < retIdx; k++ {
			inst := insns[k].inst
			if isZeroRegX64(inst, x86asm.EAX, x86asm.RAX) {
				zeroAX = true
			}
			if isZeroRegX64(inst, x86asm.EBX, x86asm.RBX) {
				zeroBX = k
			}
			if isZeroRegX64(inst, x86asm.ECX, x86asm.RCX) {
				zeroCX = k
			}
			if inst.Op == x86asm.MOV && inst.Args[0] == x86asm.RAX && !isZeroRegX64(inst, x86asm.EAX, x86asm.RAX) {
				lastWriteAX = k
			}
		}
		if zeroAX || zeroBX < 0 || zeroCX < 0 {
			continue
		}

		// Приоритетные стартовые точки окна:
		// 1) С инструкции, устанавливающей RAX (если есть в блоке);
		// 2) С первой инструкции обнуления error (EBX/ECX);
		// 3) С любой инструкции после обнуления error до RET (включая разделяемый эпилог — стаб проверяет RAX/RBX).
		startChoices := make([]int, 0, 4)
		if lastWriteAX >= blockStart {
			startChoices = append(startChoices, lastWriteAX)
		}
		minZero := min(zeroBX, zeroCX)
		startChoices = append(startChoices, minZero)
		for k := minZero + 1; k < retIdx; k++ {
			startChoices = append(startChoices, k)
		}
		if minZero > blockStart {
			startChoices = append(startChoices, minZero-1)
		}

		if win, ok := pickRelocWindowX64(code, insns, targets, startChoices, retIdx); ok {
			candidates = append(candidates, win)
		}
	}

	if len(candidates) != 1 {
		return x64RelocWindow{}, false
	}
	return candidates[0], true
}

func pickRelocWindowX64(code []byte, insns []decodedX64, targets map[int]bool, starts []int, retIdx int) (x64RelocWindow, bool) {
	for _, s := range starts {
		if s < 0 || s >= retIdx {
			continue
		}
		startOff := insns[s].off
		total := 0
		valid := true
		for k := s; k < retIdx && total < 5; k++ {
			if k > s && targets[insns[k].off] {
				valid = false
				break
			}
			if isX64ControlFlow(insns[k].inst.Op) || isX64PCRelative(insns[k].inst) {
				valid = false
				break
			}
			total += insns[k].inst.Len
		}
		if !valid || total < 5 || total > maxUndoOrigLen {
			continue
		}
		// Убеждаемся, что внутрь (startOff, startOff+total) не попадает ни одна цель перехода.
		for off := startOff + 1; off < startOff+total; off++ {
			if targets[off] {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}
		return x64RelocWindow{
			patchOff:  startOff,
			resumeOff: startOff + total,
			origBytes: append([]byte(nil), code[startOff:startOff+total]...),
		}, true
	}
	return x64RelocWindow{}, false
}

func proxyStubSizeX64(origLen int) int {
	return origLen + 38
}

// buildProxyStubX64 генерирует переносимый null-safe и error-safe трамплин:
// сначала выполняет origBytes (RAX получает *Proxy), затем проверяет RAX!=0 && RBX==0,
// записывает funcval в [tr + proxyOff] через r10/r11 и возвращается на resumeVA.
func buildProxyStubX64(origBytes []byte, stubVA, resumeVA, funcvalVA uint64, proxyOff uint32) ([]byte, bool) {
	p := uint64(len(origBytes))
	leaDisp := int64(funcvalVA) - int64(stubVA+p+26)
	if leaDisp < math.MinInt32 || leaDisp > math.MaxInt32 {
		return nil, false
	}
	resumeRel := int64(resumeVA) - int64(stubVA+p+38)
	if resumeRel < math.MinInt32 || resumeRel > math.MaxInt32 {
		return nil, false
	}

	out := make([]byte, 0, len(origBytes)+38)
	out = append(out, origBytes...)
	// test rax, rax; jz +28 (.resume)
	out = append(out, 0x48, 0x85, 0xc0, 0x74, 0x1c)
	// test rbx, rbx; jnz +23 (.resume)
	out = append(out, 0x48, 0x85, 0xdb, 0x75, 0x17)
	// mov r11, [rax + 0x20]
	out = append(out, 0x4c, 0x8b, 0x58, 0x20)
	// test r11, r11; jz +14 (.resume)
	out = append(out, 0x4d, 0x85, 0xdb, 0x74, 0x0e)
	// lea r10, [rip + leaDisp]
	out = append(out, 0x4c, 0x8d, 0x15)
	out = binary.LittleEndian.AppendUint32(out, uint32(int32(leaDisp)))
	// mov [r11 + proxyOff], r10
	out = append(out, 0x4d, 0x89, 0x93)
	out = binary.LittleEndian.AppendUint32(out, proxyOff)
	// .resume: jmp resumeVA
	out = append(out, 0xe9)
	out = binary.LittleEndian.AppendUint32(out, uint32(int32(resumeRel)))
	return out, true
}

// findIsBlockedCallX64 находит единственный прямой CALL isBlockedIP внутри safeDialControl.
func findIsBlockedCallX64(code []byte, fnVA, isBlockedVA uint64) (int, bool) {
	insns := decodeAllX64(code)
	matchIdx := -1
	for i, d := range insns {
		if d.inst.Op != x86asm.CALL || d.inst.Len != 5 {
			continue
		}
		rel, ok := d.inst.Args[0].(x86asm.Rel)
		if !ok {
			continue
		}
		if uint64(int64(fnVA)+int64(d.off)+5+int64(rel)) == isBlockedVA {
			if matchIdx >= 0 {
				return 0, false
			}
			matchIdx = i
		}
	}
	if matchIdx < 0 {
		return 0, false
	}
	return insns[matchIdx].off, true
}

func dialStubSizeX64(portCount int) int {
	if portCount == 0 {
		return 0
	}
	if portCount <= 10 {
		return 32 + 9*portCount
	}
	return 32 + 13*portCount
}

// buildDialStubX64 строит Port-First обёртку для isBlockedIP:
// сначала проверяет порт в DI (через R11D), при несовпадении сразу уходит в isBlockedIP,
// при совпадении сверяет ::ffff:127.0.0.1 и возвращает false (0).
func buildDialStubX64(stubVA, isBlockedVA uint64, ports []uint16) ([]byte, bool) {
	if len(ports) == 0 {
		return nil, false
	}

	shortJmp := len(ports) <= 10
	perPort := 9
	if !shortJmp {
		perPort = 13
	}
	origOff := 4 + perPort*len(ports)
	checkIPOff := origOff + 5

	jmpRel := int64(isBlockedVA) - int64(stubVA+uint64(origOff)+5)
	if jmpRel < math.MinInt32 || jmpRel > math.MaxInt32 {
		return nil, false
	}

	out := make([]byte, 0, checkIPOff+23)
	// movzx r11d, di
	out = append(out, 0x44, 0x0f, 0xb7, 0xdf)

	for _, port := range ports {
		// cmp r11d, imm32
		out = append(out, 0x41, 0x81, 0xfb)
		out = binary.LittleEndian.AppendUint32(out, uint32(port))
		if shortJmp {
			out = append(out, 0x74, byte(checkIPOff-len(out)-2))
		} else {
			out = append(out, 0x0f, 0x84)
			out = binary.LittleEndian.AppendUint32(out, uint32(int32(checkIPOff-len(out)-4)))
		}
	}

	// .orig: jmp isBlockedIP
	out = append(out, 0xe9)
	out = binary.LittleEndian.AppendUint32(out, uint32(int32(jmpRel)))

	// .check_ip:
	// test rax, rax; jnz .orig (-10)
	out = append(out, 0x48, 0x85, 0xc0, 0x75, 0xf6)
	// mov r10, 0x0000ffff7f000001
	out = append(out, 0x49, 0xba)
	out = binary.LittleEndian.AppendUint64(out, ipv4MappedLoopbackLow64)
	// cmp rbx, r10; jne .orig (-25)
	out = append(out, 0x4c, 0x39, 0xd3, 0x75, 0xe7)
	// xor eax, eax; ret
	out = append(out, 0x31, 0xc0, 0xc3)
	return out, true
}