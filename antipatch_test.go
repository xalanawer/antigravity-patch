package antipatch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// compileRealGoFixture собирает настоящий PE64-бинарник (amd64 или arm64) штатным `go build`
// с реальным net/http, gopclntab и имитацией google3/devtools/ai/sandbox/proxy.
// Если случайный остаток .text меньше 256 байт, добавляет детерминированный pad-код и пересобирает.
func compileRealGoFixture(t *testing.T, goarch string) string {
	t.Helper()

	srcDir := t.TempDir()
	proxyDir := filepath.Join(srcDir, "devtools", "ai", "sandbox", "proxy")
	if err := os.MkdirAll(proxyDir, 0o755); err != nil {
		t.Fatal(err)
	}

	goMod := "module google3\n\ngo 1.22\n"
	proxyGo := `package proxy

import (
	"errors"
	"net/http"
	"net/netip"
)

type Proxy struct {
	pad [4]uint64
	Tr  *http.Transport
}

//go:noinline
func New(fail bool) (*Proxy, error) {
	if fail {
		return nil, errors.New("boom")
	}
	tr := &http.Transport{}
	return &Proxy{Tr: tr}, nil
}

//go:noinline
func isBlockedIP(ap netip.AddrPort) bool {
	return ap.Addr().IsLoopback()
}

//go:noinline
func safeDialControl(addr string) bool {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return true
	}
	if isBlockedIP(ap) {
		return true
	}
	return false
}

func CheckDial(addr string) bool {
	return safeDialControl(addr)
}
`
	mainGo := `package main

import (
	"fmt"
	"net/http"
	"os"

	"google3/devtools/ai/sandbox/proxy"
)

var eligibilityTag = "ineligible"
var proxyVarKeep = "HTTPS_PROXY"

func main() {
	// Привязываем net/http.DefaultTransport (и connectMethodForRequest + ProxyFromEnvironment) к сборке.
	if len(os.Args) == 999 {
		req, _ := http.NewRequest("GET", "http://127.0.0.1:1", nil)
		_, _ = http.DefaultTransport.RoundTrip(req)
		fmt.Println(runTextPad(uint64(len(os.Args))))
	}

	p, err := proxy.New(false)
	if err != nil || p == nil {
		fmt.Println("NEW_FAIL")
		os.Exit(1)
	}
	if _, errFail := proxy.New(true); errFail == nil {
		fmt.Println("ERR_PATH_BROKEN")
		os.Exit(1)
	}

	proxyResult := "NONE"
	if p.Tr != nil && p.Tr.Proxy != nil {
		req, _ := http.NewRequest("GET", "https://example.com", nil)
		u, _ := p.Tr.Proxy(req)
		if u != nil {
			proxyResult = u.String()
		} else {
			proxyResult = "WIRED_NIL"
		}
	}

	fmt.Printf("TAG=%s KEEP=%s PROXY=%s B10808=%v B9999=%v\n",
		eligibilityTag,
		proxyVarKeep,
		proxyResult,
		proxy.CheckDial("127.0.0.1:10808"),
		proxy.CheckDial("127.0.0.1:9999"),
	)
}
`

	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proxyDir, "proxy.go"), []byte(proxyGo), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(mainGo), 0o644); err != nil {
		t.Fatal(err)
	}

	outExe := filepath.Join(t.TempDir(), "fixture_"+goarch+".exe")
	const minSlack = 256
	for attempt := 0; attempt < 12; attempt++ {
		if err := os.WriteFile(filepath.Join(srcDir, "pad.go"), []byte(generatePadSource(attempt)), 0o644); err != nil {
			t.Fatal(err)
		}

		cmd := exec.Command("go", "build", "-o", outExe, ".")
		cmd.Dir = srcDir
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=windows", "GOARCH="+goarch)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go build (%s, attempt %d) failed: %v\n%s", goarch, attempt, err, out)
		}

		bin, err := os.ReadFile(outExe)
		if err != nil {
			t.Fatal(err)
		}
		img, ok := openGoPE64(bin)
		if !ok {
			t.Fatalf("openGoPE64 failed on compiled %s fixture", goarch)
		}
		if img.slackSize >= minSlack {
			return outExe
		}
	}

	t.Fatalf("could not obtain >= %d bytes of .text slack for %s fixture", minSlack, goarch)
	return ""
}

func generatePadSource(units int) string {
	var b strings.Builder
	b.WriteString("package main\n\n//go:noinline\nfunc runTextPad(x uint64) uint64 {\n")
	for i := 0; i < units; i++ {
		fmt.Fprintf(&b, "\tx = textPadStep%d(x)\n", i)
	}
	b.WriteString("\treturn x\n}\n")
	for i := 0; i < units; i++ {
		k := uint64(0x9e3779b97f4a7c15) ^ uint64(i*0x517cc1b7+1)
		fmt.Fprintf(&b, "\n//go:noinline\nfunc textPadStep%d(x uint64) uint64 {\n", i)
		for j := 0; j < 6; j++ {
			fmt.Fprintf(&b, "\tx = (x ^ 0x%x) * 0x%x\n", k+uint64(j*13), k|1)
		}
		b.WriteString("\treturn x ^ (x >> 17)\n}\n")
	}
	return b.String()
}

func TestStreamStatusAcrossChunkBoundary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chunked.bin")
	const chunk = 128

	raw := bytes.Repeat([]byte{'M'}, chunk*2+17)
	copy(raw[chunk-4:], "ineligible")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	st, err := readStatusWithBuffer(path, []byte("ineligible"), []byte("q9z_bypass"), chunk)
	if err != nil || st != StatusOriginal {
		t.Fatalf("expected StatusOriginal, got (%s, %v)", st, err)
	}

	copy(raw[chunk-4:], "q9z_bypass")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	st, err = readStatusWithBuffer(path, []byte("ineligible"), []byte("q9z_bypass"), chunk)
	if err != nil || st != StatusPatched {
		t.Fatalf("expected StatusPatched, got (%s, %v)", st, err)
	}
}

func TestEmittedStubsDecodeCleanly(t *testing.T) {
	const (
		stubVA    = 0x140005000
		resumeVA  = 0x140001050
		funcvalVA = 0x140008020
		blkVA     = 0x140001200
	)
	ports := []uint16{10808, 10809, 25000}

	x64Proxy, ok := buildProxyStubX64([]byte{0x48, 0x89, 0xf0, 0x31, 0xdb}, stubVA, resumeVA, funcvalVA, 0x80)
	if !ok {
		t.Fatal("buildProxyStubX64 failed")
	}
	// 2 перенесённые инструкции (mov rax, rsi; xor ebx, ebx) + 10 инструкций трамплина = 12.
	if dec := decodeAllX64(x64Proxy); len(dec) != 12 {
		t.Fatalf("unexpected AMD64 proxy stub instruction count: %d", len(dec))
	}

	x64Dial, ok := buildDialStubX64(stubVA, blkVA, ports)
	if !ok {
		t.Fatal("buildDialStubX64 failed")
	}
	if dec := decodeAllX64(x64Dial); len(dec) != 15 {
		t.Fatalf("unexpected AMD64 dial stub instruction count: %d", len(dec))
	}

	armProxy, ok := buildProxyStubARM64(stubVA, funcvalVA, 0x80)
	if !ok {
		t.Fatal("buildProxyStubARM64 failed")
	}
	if dec := decodeAllARM64(armProxy); len(dec) != 8 {
		t.Fatalf("unexpected ARM64 proxy stub instruction count: %d", len(dec))
	}

	armDial, ok := buildDialStubARM64(stubVA, blkVA, ports)
	if !ok {
		t.Fatal("buildDialStubARM64 failed")
	}
	codePart := armDial[:len(armDial)-8]
	if dec := decodeAllARM64(codePart); len(dec) != len(codePart)/4 {
		t.Fatalf("ARM64 dial stub decode mismatch: %d/%d", len(dec), len(codePart)/4)
	}
}

func TestRealGoBinariesAMD64AndARM64(t *testing.T) {
	opts := DefaultOptions()
	opts.AllowedPorts = []uint16{10808, 10809}
	eng, err := NewEngine(opts)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	for _, arch := range []string{"amd64", "arm64"} {
		t.Run("windows_"+arch, func(t *testing.T) {
			binPath := compileRealGoFixture(t, arch)
			origBytes, err := os.ReadFile(binPath)
			if err != nil {
				t.Fatal(err)
			}
			origHash := sha256.Sum256(origBytes)

			if arch == "amd64" {
				out := runFixture(t, binPath, "NETBR_PROXY=http://127.0.0.1:10808")
				if !strings.Contains(out, "TAG=ineligible KEEP=HTTPS_PROXY PROXY=NONE B10808=true B9999=true") {
					t.Fatalf("unexpected stock output: %s", out)
				}
			}

			ctx := context.Background()
			rep1, err := eng.Patch(ctx, binPath)
			if err != nil || !rep1.Modified {
				t.Fatalf("Patch failed: rep=%+v err=%v", rep1, err)
			}

			foundPE := false
			for _, step := range rep1.Steps {
				if step.Name == "pe-sandbox-proxy" {
					foundPE = true
					if step.State != StepApplied || step.Count != 2 {
						t.Fatalf("expected pe-sandbox-proxy applied(2), got %+v", step)
					}
				}
			}
			if !foundPE {
				t.Fatal("pe-sandbox-proxy step missing")
			}

			// Идемпотентность.
			rep2, err := eng.Patch(ctx, binPath)
			if err != nil || rep2.Modified {
				t.Fatalf("second Patch must be no-op: rep=%+v err=%v", rep2, err)
			}

			if arch == "amd64" {
				out := runFixture(t, binPath, "NETBR_PROXY=http://127.0.0.1:10808")
				if !strings.Contains(out, "TAG=q9z_bypass KEEP=HTTPS_PROXY PROXY=http://127.0.0.1:10808 B10808=false B9999=true") {
					t.Fatalf("unexpected patched runtime output: %s", out)
				}
			}

			// Откат работает даже с другим списком портов (благодаря APX2 Undo Trailer).
			otherOpts := DefaultOptions()
			otherOpts.AllowedPorts = []uint16{55555}
			otherEng, err := NewEngine(otherOpts)
			if err != nil {
				t.Fatal(err)
			}
			rev, err := otherEng.Restore(ctx, binPath)
			if err != nil || !rev.Modified {
				t.Fatalf("Restore failed: rep=%+v err=%v", rev, err)
			}

			restoredBytes, err := os.ReadFile(binPath)
			if err != nil {
				t.Fatal(err)
			}
			if sha256.Sum256(restoredBytes) != origHash {
				t.Fatal("restored binary hash does not match original byte-for-byte")
			}
		})
	}
}

func runFixture(t *testing.T, exePath string, extraEnv ...string) string {
	t.Helper()
	cmd := exec.Command(exePath)
	var env []string
	for _, kv := range os.Environ() {
		upper := strings.ToUpper(kv)
		if strings.HasPrefix(upper, "HTTPS_PROXY=") || strings.HasPrefix(upper, "HTTP_PROXY=") || strings.HasPrefix(upper, "NETBR_PROXY=") {
			continue
		}
		env = append(env, kv)
	}
	cmd.Env = append(env, extraEnv...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("fixture execution failed: %v\n%s", err, out)
	}
	return strings.TrimSpace(string(out))
}