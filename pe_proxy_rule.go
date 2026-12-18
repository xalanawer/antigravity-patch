package antipatch

import (
	"encoding/binary"
	"fmt"
	"math"
)

// PEProxyTransformer выполняет транзакционный обратимый патчинг встроенного Go sandbox-прокси
// через tail-anchored пещеру с CRC32-манифестом отката.
type PEProxyTransformer struct {
	allowedPorts []uint16
}

func NewPEProxyTransformer(allowedPorts []uint16) *PEProxyTransformer {
	return &PEProxyTransformer{allowedPorts: allowedPorts}
}

func (t *PEProxyTransformer) Name() string   { return "pe-sandbox-proxy" }
func (t *PEProxyTransformer) Required() bool { return false }

func (t *PEProxyTransformer) Apply(buf []byte) StepReport {
	img, ok := openGoPE64(buf)
	if !ok {
		return StepReport{Name: t.Name(), State: StepSkipped, Details: "not a supported Go PE64"}
	}

	if tr, _, err := readCaveTrailer(buf, img); err == nil {
		return StepReport{
			Name:    t.Name(),
			State:   StepNoOp,
			Details: fmt.Sprintf("arch=%s already(flags=0x%x entries=%d)", img.arch, tr.Flags, tr.EntryCount),
		}
	}

	// 1. Планируем точки перехвата и вычисляем точные размеры стабов.
	var (
		wantProxy   bool
		wantDial    bool
		proxyStatus = "skipped"
		dialStatus  = "skipped"

		x64Win      x64RelocWindow
		armRets     []int
		funcvalVA   uint64
		proxyOff    uint32
		proxyStubSz int

		dialCallOff int
		dialStubSz  int
	)

	// Планирование хука A (proxy.New)
	if fn, hasNew := img.funcs[fnProxyNew]; hasNew {
		wantProxy, proxyStatus, funcvalVA, proxyOff, x64Win, armRets, proxyStubSz = t.planProxyHook(buf, img, fn)
	}

	// Планирование хука B (safeDialControl)
	if len(t.allowedPorts) > 0 {
		if sd, hasSD := img.funcs[fnSafeDial]; hasSD {
			wantDial, dialStatus, dialCallOff, dialStubSz = t.planDialHook(buf, img, sd)
		}
	}

	if !wantProxy && !wantDial {
		state := StepSkipped
		if proxyStatus == "already" {
			state = StepNoOp
		}
		return StepReport{
			Name:    t.Name(),
			State:   state,
			Details: fmt.Sprintf("arch=%s slack=%d proxy_new=%s safe_dial=%s", img.arch, img.slackSize, proxyStatus, dialStatus),
		}
	}

	// 2. Вычисляем точные VA стабов (размещаем от конца .text назад, вплотную к журналу отката).
	entryCount := 0
	if wantProxy {
		if img.arch == archARM64 {
			entryCount += len(armRets)
		} else {
			entryCount++
		}
	}
	if wantDial {
		entryCount++
	}

	entriesStartVA := img.textEndVA - uint64(caveTrailerSize+entryCount*undoEntrySize)
	dialStubVA := entriesStartVA - uint64(dialStubSz)
	proxyStubVA := dialStubVA - uint64(proxyStubSz)

	var (
		proxyStub []byte
		dialStub  []byte
		writes    []siteWrite
		flags     uint8
	)

	// 3. Собираем стаб и правки для proxy.New
	if wantProxy {
		fn := img.funcs[fnProxyNew]
		if img.arch == archARM64 {
			stub, ok := buildProxyStubARM64(proxyStubVA, funcvalVA, proxyOff)
			if !ok {
				return StepReport{Name: t.Name(), State: StepSkipped, Details: "proxy_stub_encode_failed"}
			}
			proxyStub = stub
			for _, retOff := range armRets {
				retVA := fn.VA + uint64(retOff)
				bInsn, ok := encodeArm64B(retVA, proxyStubVA, false)
				if !ok {
					return StepReport{Name: t.Name(), State: StepSkipped, Details: "proxy_branch_range"}
				}
				var patch [4]byte
				binary.LittleEndian.PutUint32(patch[:], bInsn)
				writes = append(writes, siteWrite{
					SiteRVA:  uint32(retVA - img.imageBase),
					SiteFO:   fn.FO + retOff,
					NewBytes: patch[:],
				})
			}
		} else {
			resumeVA := fn.VA + uint64(x64Win.resumeOff)
			stub, ok := buildProxyStubX64(x64Win.origBytes, proxyStubVA, resumeVA, funcvalVA, proxyOff)
			if !ok {
				return StepReport{Name: t.Name(), State: StepSkipped, Details: "proxy_stub_encode_failed"}
			}
			proxyStub = stub
			patchVA := fn.VA + uint64(x64Win.patchOff)
			jmpRel := int64(proxyStubVA) - int64(patchVA+5)
			if jmpRel < math.MinInt32 || jmpRel > math.MaxInt32 {
				return StepReport{Name: t.Name(), State: StepSkipped, Details: "proxy_jmp_range"}
			}
			patch := make([]byte, len(x64Win.origBytes))
			patch[0] = 0xe9
			binary.LittleEndian.PutUint32(patch[1:5], uint32(int32(jmpRel)))
			for i := 5; i < len(patch); i++ {
				patch[i] = 0x90
			}
			writes = append(writes, siteWrite{
				SiteRVA:  uint32(patchVA - img.imageBase),
				SiteFO:   fn.FO + x64Win.patchOff,
				NewBytes: patch,
			})
		}
		flags |= caveFlagProxy
		proxyStatus = "patched"
	}

	// 4. Собираем стаб и правку для safeDialControl
	if wantDial {
		sd := img.funcs[fnSafeDial]
		blk := img.funcs[fnIsBlockedIP]
		callVA := sd.VA + uint64(dialCallOff)

		if img.arch == archARM64 {
			stub, ok := buildDialStubARM64(dialStubVA, blk.VA, t.allowedPorts)
			if !ok {
				return StepReport{Name: t.Name(), State: StepSkipped, Details: "dial_stub_encode_failed"}
			}
			dialStub = stub
			blInsn, ok := encodeArm64B(callVA, dialStubVA, true)
			if !ok {
				return StepReport{Name: t.Name(), State: StepSkipped, Details: "dial_branch_range"}
			}
			var patch [4]byte
			binary.LittleEndian.PutUint32(patch[:], blInsn)
			writes = append(writes, siteWrite{
				SiteRVA:  uint32(callVA - img.imageBase),
				SiteFO:   sd.FO + dialCallOff,
				NewBytes: patch[:],
			})
		} else {
			stub, ok := buildDialStubX64(dialStubVA, blk.VA, t.allowedPorts)
			if !ok {
				return StepReport{Name: t.Name(), State: StepSkipped, Details: "dial_stub_encode_failed"}
			}
			dialStub = stub
			callRel := int64(dialStubVA) - int64(callVA+5)
			if callRel < math.MinInt32 || callRel > math.MaxInt32 {
				return StepReport{Name: t.Name(), State: StepSkipped, Details: "dial_call_range"}
			}
			var patch [5]byte
			patch[0] = 0xe8
			binary.LittleEndian.PutUint32(patch[1:5], uint32(int32(callRel)))
			writes = append(writes, siteWrite{
				SiteRVA:  uint32(callVA - img.imageBase),
				SiteFO:   sd.FO + dialCallOff,
				NewBytes: patch[:],
			})
		}
		flags |= caveFlagDial
		dialStatus = "patched"
	}

	// 5. Атомарно коммитим весь блок + CRC32-манифест в хвост .text.
	committed, reason := commitCaveBlock(buf, img, proxyStub, dialStub, writes, flags)
	if !committed {
		return StepReport{
			Name:    t.Name(),
			State:   StepSkipped,
			Details: fmt.Sprintf("arch=%s slack=%d failed=%s", img.arch, img.slackSize, reason),
		}
	}

	hooksApplied := 0
	if flags&caveFlagProxy != 0 {
		hooksApplied++
	}
	if flags&caveFlagDial != 0 {
		hooksApplied++
	}
	return StepReport{
		Name:    t.Name(),
		State:   StepApplied,
		Count:   hooksApplied,
		Details: fmt.Sprintf("arch=%s slack=%d proxy_new=%s safe_dial=%s", img.arch, img.slackSize, proxyStatus, dialStatus),
	}
}

func (t *PEProxyTransformer) Restore(buf []byte) StepReport {
	img, ok := openGoPE64(buf)
	if !ok {
		return StepReport{Name: t.Name(), State: StepSkipped, Details: "not a supported Go PE64"}
	}

	flags, err := restoreCaveBlock(buf, img)
	if err == errNoManifest {
		return StepReport{
			Name:    t.Name(),
			State:   StepNoOp,
			Details: fmt.Sprintf("arch=%s no_manifest", img.arch),
		}
	}
	if err != nil {
		return StepReport{Name: t.Name(), State: StepFailed, Details: err.Error(), Err: err}
	}

	count := 0
	if flags&caveFlagProxy != 0 {
		count++
	}
	if flags&caveFlagDial != 0 {
		count++
	}
	return StepReport{
		Name:    t.Name(),
		State:   StepRestored,
		Count:   count,
		Details: fmt.Sprintf("arch=%s restored_flags=0x%x", img.arch, flags),
	}
}

func (t *PEProxyTransformer) planProxyHook(buf []byte, img *peImage, fn funcRegion) (
	ok bool, status string, funcvalVA uint64, proxyOff uint32, x64Win x64RelocWindow, armRets []int, stubSz int,
) {
	pfe, hasPFE := img.funcs[fnProxyFromEnv]
	if !hasPFE {
		return false, "failed:no_proxy_from_env", 0, 0, x64RelocWindow{}, nil, 0
	}
	funcvalVA, foundFV := img.findFuncvalVA(buf, pfe.VA)
	if !foundFV {
		return false, "failed:no_funcval", 0, 0, x64RelocWindow{}, nil, 0
	}

	cmfr, hasCMFR := img.funcs[fnConnectMethod]
	if !hasCMFR {
		return false, "failed:no_connect_method", 0, 0, x64RelocWindow{}, nil, 0
	}
	cmfrCode := buf[cmfr.FO : cmfr.FO+cmfr.Size]
	if img.arch == archARM64 {
		proxyOff, ok = detectProxyOffsetARM64(cmfrCode)
	} else {
		proxyOff, ok = detectProxyOffsetX64(cmfrCode)
	}
	if !ok {
		return false, "failed:no_proxy_offset", 0, 0, x64RelocWindow{}, nil, 0
	}

	fnCode := buf[fn.FO : fn.FO+fn.Size]
	if img.arch == archARM64 {
		if hasAdrpAddToTargetARM64(fnCode, fn.VA, funcvalVA) {
			return false, "already", 0, 0, x64RelocWindow{}, nil, 0
		}
		armRets = findProxyNewRetsARM64(fnCode)
		if len(armRets) == 0 {
			return false, "failed:no_ret", 0, 0, x64RelocWindow{}, nil, 0
		}
		return true, "ready", funcvalVA, proxyOff, x64RelocWindow{}, armRets, arm64ProxyStubSize
	}

	if hasRipLeaToTargetX64(fnCode, fn.VA, funcvalVA) {
		return false, "already", 0, 0, x64RelocWindow{}, nil, 0
	}
	x64Win, ok = planProxyNewX64(fnCode)
	if !ok {
		return false, "failed:no_window", 0, 0, x64RelocWindow{}, nil, 0
	}
	return true, "ready", funcvalVA, proxyOff, x64Win, nil, proxyStubSizeX64(len(x64Win.origBytes))
}

func (t *PEProxyTransformer) planDialHook(buf []byte, img *peImage, sd funcRegion) (
	ok bool, status string, callOff int, stubSz int,
) {
	blk, hasBlk := img.funcs[fnIsBlockedIP]
	if !hasBlk {
		return false, "failed:no_is_blocked", 0, 0
	}
	fnCode := buf[sd.FO : sd.FO+sd.Size]
	if img.arch == archARM64 {
		callOff, ok = findIsBlockedCallARM64(fnCode, sd.VA, blk.VA)
		if !ok {
			return false, "failed:no_call_site", 0, 0
		}
		return true, "ready", callOff, dialStubSizeARM64(len(t.allowedPorts))
	}

	callOff, ok = findIsBlockedCallX64(fnCode, sd.VA, blk.VA)
	if !ok {
		return false, "failed:no_call_site", 0, 0
	}
	return true, "ready", callOff, dialStubSizeX64(len(t.allowedPorts))
}
