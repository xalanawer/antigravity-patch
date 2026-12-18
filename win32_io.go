//go:build windows

package antipatch

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	dllKernel32 = windows.NewLazySystemDLL("kernel32.dll")
	dllAdvapi32 = windows.NewLazySystemDLL("advapi32.dll")
	dllWtsapi32 = windows.NewLazySystemDLL("wtsapi32.dll")
	dllUserenv  = windows.NewLazySystemDLL("userenv.dll")
	dllUser32   = windows.NewLazySystemDLL("user32.dll")

	fnProcessIdToSessionId    = dllKernel32.NewProc("ProcessIdToSessionId")
	fnWTSGetActiveConsoleSess = dllKernel32.NewProc("WTSGetActiveConsoleSessionId")
	fnWTSQueryUserToken       = dllWtsapi32.NewProc("WTSQueryUserToken")
	fnCreateEnvBlock          = dllUserenv.NewProc("CreateEnvironmentBlock")
	fnDestroyEnvBlock         = dllUserenv.NewProc("DestroyEnvironmentBlock")
	fnCreateProcessWithTokenW = dllAdvapi32.NewProc("CreateProcessWithTokenW")
	fnGetShellWindow          = dllUser32.NewProc("GetShellWindow")
	fnGetWindowThreadProcID   = dllUser32.NewProc("GetWindowThreadProcessId")
)

// fileRangeLock удерживает эксклюзивную межпроцессную блокировку через Win32 LockFileEx.
type fileRangeLock struct {
	handle windows.Handle
}

func acquireInterprocessLock(ctx context.Context, targetPath string) (*fileRangeLock, error) {
	abs, err := filepath.Abs(targetPath)
	if err != nil {
		return nil, err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}

	h := fnv.New64a()
	_, _ = h.Write([]byte(strings.ToLower(abs)))
	lockPath := filepath.Join(os.TempDir(), fmt.Sprintf("antipatch-%016x.lock", h.Sum64()))

	lockPtr, err := windows.UTF16PtrFromString(lockPath)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(
		lockPtr,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return nil, fmt.Errorf("CreateFile(lock): %w", err)
	}

	const lockFlags = windows.LOCKFILE_EXCLUSIVE_LOCK | windows.LOCKFILE_FAIL_IMMEDIATELY
	var ol windows.Overlapped
	for {
		err = windows.LockFileEx(handle, lockFlags, 0, 1, 0, &ol)
		if err == nil {
			return &fileRangeLock{handle: handle}, nil
		}
		if !errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			_ = windows.CloseHandle(handle)
			return nil, fmt.Errorf("LockFileEx: %w", err)
		}
		select {
		case <-ctx.Done():
			_ = windows.CloseHandle(handle)
			return nil, fmt.Errorf("interprocess lock timeout: %w", ctx.Err())
		case <-time.After(40 * time.Millisecond):
		}
	}
}

func (l *fileRangeLock) Close() {
	if l == nil || l.handle == 0 {
		return
	}
	var ol windows.Overlapped
	_ = windows.UnlockFileEx(l.handle, 0, 1, 0, &ol)
	_ = windows.CloseHandle(l.handle)
	l.handle = 0
}

// Имя привязывает временные файлы к одной цели. Старые общие имена
// .antipatch-<число>.tmp без владельца автоматическая очистка пропускает.
func tempPrefix(target string) string {
	h := fnv.New64a()
	_, _ = h.Write([]byte(strings.ToLower(filepath.Base(target))))
	return fmt.Sprintf(".antipatch-%016x-", h.Sum64())
}

// Вызывается под блокировкой целевого файла. Не обходим подкаталоги и ссылки.
func cleanStaleTemps(target string, now time.Time, logger *slog.Logger) {
	dir, prefix := filepath.Dir(target), tempPrefix(target)
	files, err := os.ReadDir(dir)
	if err != nil {
		if logger != nil {
			logger.Warn("cannot list temporary files", "error", err)
		}
		return
	}
	cutoff := now.Add(-24 * time.Hour)
	for _, file := range files {
		name := file.Name()
		if !file.Type().IsRegular() || strings.EqualFold(name, filepath.Base(target)) {
			continue
		}
		id, ok := strings.CutPrefix(name, prefix)
		if !ok {
			continue
		}
		id, ok = strings.CutSuffix(id, ".tmp")
		if !ok {
			continue
		}
		if _, err := strconv.ParseUint(id, 10, 32); err != nil {
			continue
		}
		info, err := file.Info()
		if err != nil || !info.Mode().IsRegular() || !info.ModTime().Before(cutoff) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil && logger != nil {
			logger.Warn("cannot remove stale temporary file", "name", name, "error", err)
		}
	}
}

// replaceFileAtomically записывает данные во временный файл рядом с целью, вызывает Sync
// и атомарно заменяет цель через Win32 MoveFileExW.
func replaceFileAtomically(targetPath string, data []byte, terminateHolders bool, logger *slog.Logger) error {
	dir := filepath.Dir(targetPath)
	origMode := os.FileMode(0o755)
	if st, err := os.Stat(targetPath); err == nil {
		origMode = st.Mode()
	}

	cleanStaleTemps(targetPath, time.Now(), logger)
	tmpFile, err := os.CreateTemp(dir, tempPrefix(targetPath)+"*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmpPath, origMode)

	err = moveReplaceWin32(tmpPath, targetPath)
	if err == nil {
		committed = true
		return nil
	}
	if !terminateHolders || !isSharingOrAccessErr(err) {
		return err
	}

	imageName := filepath.Base(targetPath)
	if logger != nil {
		logger.Warn("binary locked, terminating holding processes", "image", imageName)
	}
	_ = TerminateByImageName(imageName)

	wait := 100 * time.Millisecond
	var lastErr error = err
	for attempt := 0; attempt < 5; attempt++ {
		time.Sleep(wait)
		if retryErr := moveReplaceWin32(tmpPath, targetPath); retryErr == nil {
			committed = true
			return nil
		} else {
			lastErr = retryErr
			if !isSharingOrAccessErr(retryErr) {
				break
			}
		}
		wait += 100 * time.Millisecond
	}
	return lastErr
}

func moveReplaceWin32(src, dst string) error {
	srcPtr, err := windows.UTF16PtrFromString(src)
	if err != nil {
		return err
	}
	dstPtr, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		return err
	}
	const flags = windows.MOVEFILE_REPLACE_EXISTING | windows.MOVEFILE_WRITE_THROUGH
	return windows.MoveFileEx(srcPtr, dstPtr, flags)
}

func isSharingOrAccessErr(err error) bool {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno == windows.ERROR_ACCESS_DENIED ||
			errno == windows.ERROR_SHARING_VIOLATION ||
			errno == windows.ERROR_LOCK_VIOLATION
	}
	return false
}

// Отказ в правах доступа не обязательно связан с временной блокировкой.
func isBusy(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
		errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}

// TerminateByImageName завершает процессы по имени образа через Win32 Toolhelp32 API.
func TerminateByImageName(imageName string) error {
	if imageName == "" {
		return nil
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return fmt.Errorf("CreateToolhelp32Snapshot: %w", err)
	}
	defer windows.CloseHandle(snap)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return err
	}

	self := uint32(os.Getpid())
	var firstErr error
	for {
		name := windows.UTF16ToString(entry.ExeFile[:])
		if entry.ProcessID != self && strings.EqualFold(name, imageName) {
			h, openErr := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, entry.ProcessID)
			if openErr != nil {
				if firstErr == nil {
					firstErr = openErr
				}
			} else {
				if termErr := windows.TerminateProcess(h, 1); termErr != nil && firstErr == nil {
					firstErr = termErr
				}
				_, _ = windows.WaitForSingleObject(h, 2000)
				_ = windows.CloseHandle(h)
			}
		}
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	return firstErr
}

// LaunchAntigravity находит Antigravity.exe / Antigravity IDE.exe в каталоге установки и запускает его в сессии пользователя.
func LaunchAntigravity(installRoot string, runner SessionRunner) error {
	if runner == nil {
		runner = Win32SessionRunner{}
	}
	for _, exe := range []string{"Antigravity.exe", "Antigravity IDE.exe"} {
		candidate := filepath.Join(installRoot, exe)
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
			return runner.RunInUserSession(candidate)
		}
	}
	return fmt.Errorf("Antigravity executable not found in %s", installRoot)
}

// Win32SessionRunner запускает приложение в пользовательской сессии через Win32 API без PowerShell.
type Win32SessionRunner struct{}

func (Win32SessionRunner) RunInUserSession(exePath string) error {
	if runningInSessionZero() {
		return spawnViaActiveConsoleToken(exePath)
	}
	if windows.GetCurrentProcessToken().IsElevated() {
		return spawnDeElevatedViaShellToken(exePath)
	}
	cmd := exec.Command(exePath)
	cmd.Dir = filepath.Dir(exePath)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP,
	}
	return cmd.Start()
}

func runningInSessionZero() bool {
	var sid uint32 = 0xffffffff
	ok, _, _ := fnProcessIdToSessionId.Call(uintptr(os.Getpid()), uintptr(unsafe.Pointer(&sid)))
	return ok != 0 && sid == 0
}

func spawnViaActiveConsoleToken(exePath string) error {
	r, _, _ := fnWTSGetActiveConsoleSess.Call()
	sessionID := uint32(r)
	if sessionID == 0xffffffff {
		return errors.New("no active console session")
	}

	var userTok windows.Token
	ok, _, err := fnWTSQueryUserToken.Call(uintptr(sessionID), uintptr(unsafe.Pointer(&userTok)))
	if ok == 0 {
		return fmt.Errorf("WTSQueryUserToken: %w", err)
	}
	defer userTok.Close()

	var primary windows.Token
	if err := windows.DuplicateTokenEx(
		userTok,
		windows.MAXIMUM_ALLOWED,
		nil,
		windows.SecurityIdentification,
		windows.TokenPrimary,
		&primary,
	); err != nil {
		return fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	defer primary.Close()

	var envBlock *uint16
	if ok, _, _ := fnCreateEnvBlock.Call(uintptr(unsafe.Pointer(&envBlock)), uintptr(primary), 0); ok != 0 {
		defer fnDestroyEnvBlock.Call(uintptr(unsafe.Pointer(envBlock)))
	}

	appPtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return err
	}
	dirPtr, err := windows.UTF16PtrFromString(filepath.Dir(exePath))
	if err != nil {
		return err
	}
	desktopPtr, _ := windows.UTF16PtrFromString(`winsta0\default`)

	si := windows.StartupInfo{
		Cb:      uint32(unsafe.Sizeof(windows.StartupInfo{})),
		Desktop: desktopPtr,
	}
	var pi windows.ProcessInformation
	flags := uint32(windows.CREATE_UNICODE_ENVIRONMENT | windows.DETACHED_PROCESS)
	if err := windows.CreateProcessAsUser(
		primary, appPtr, nil, nil, nil, false, flags,
		envBlock, dirPtr, &si, &pi,
	); err != nil {
		return fmt.Errorf("CreateProcessAsUser: %w", err)
	}
	_ = windows.CloseHandle(pi.Thread)
	_ = windows.CloseHandle(pi.Process)
	return nil
}

func spawnDeElevatedViaShellToken(exePath string) error {
	hwnd, _, _ := fnGetShellWindow.Call()
	if hwnd == 0 {
		return errors.New("explorer shell window not found")
	}
	var pid uint32
	_, _, _ = fnGetWindowThreadProcID.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	if pid == 0 {
		return errors.New("explorer shell PID not found")
	}

	hProc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(hProc)

	var tok windows.Token
	if err := windows.OpenProcessToken(hProc, windows.TOKEN_DUPLICATE, &tok); err != nil {
		return err
	}
	defer tok.Close()

	var primary windows.Token
	const access = windows.TOKEN_ASSIGN_PRIMARY | windows.TOKEN_DUPLICATE |
		windows.TOKEN_QUERY | windows.TOKEN_ADJUST_DEFAULT | windows.TOKEN_ADJUST_SESSIONID
	if err := windows.DuplicateTokenEx(tok, access, nil, windows.SecurityImpersonation, windows.TokenPrimary, &primary); err != nil {
		return err
	}
	defer primary.Close()

	appPtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return err
	}
	dirPtr, err := windows.UTF16PtrFromString(filepath.Dir(exePath))
	if err != nil {
		return err
	}
	si := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{}))}
	var pi windows.ProcessInformation

	const logonWithProfile = 1
	r, _, callErr := fnCreateProcessWithTokenW.Call(
		uintptr(primary),
		uintptr(logonWithProfile),
		uintptr(unsafe.Pointer(appPtr)),
		0,
		uintptr(windows.DETACHED_PROCESS),
		0,
		uintptr(unsafe.Pointer(dirPtr)),
		uintptr(unsafe.Pointer(&si)),
		uintptr(unsafe.Pointer(&pi)),
	)
	if r == 0 {
		return fmt.Errorf("CreateProcessWithTokenW: %w", callErr)
	}
	_ = windows.CloseHandle(pi.Thread)
	_ = windows.CloseHandle(pi.Process)
	return nil
}
