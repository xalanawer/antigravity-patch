package antipatch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func expectText(t *testing.T, path, want string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil || string(data) != want {
		t.Fatalf("%s content = %q, err = %v, want %q", path, data, err, want)
	}
}

func TestReportAfterFailedCommit(t *testing.T) {
	dir := t.TempDir()
	path := tempData(t, dir, "data.txt", "lower left")
	e := testEngine(t)
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	// Разрешаем чтение исходника, но держим запрет замены файла до конца теста.
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	report, err := e.Patch(context.Background(), path)
	if err == nil || report.Modified || len(report.Steps) != 2 || report.Steps[0].State != StepApplied {
		t.Fatalf("report=%+v err=%v", report, err)
	}
	expectText(t, path, "lower left")
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatalf("temp file leak: %v, %v", entries, err)
	}
}

func TestReportAfterAbortedRestore(t *testing.T) {
	path := tempData(t, t.TempDir(), "data.txt", "RGHT")
	report, err := testEngine(t).Restore(context.Background(), path)
	if !errors.Is(err, ErrPrimarySignatureAbsent) || report.Modified || len(report.Steps) != 2 || report.Steps[0].State != StepRestored {
		t.Fatalf("report=%+v err=%v", report, err)
	}
	expectText(t, path, "RGHT")
}

func TestReportAndCacheOnCommit(t *testing.T) {
	path := tempData(t, t.TempDir(), "data.txt", "lower left lower")
	e := testEngine(t)
	ctx := context.Background()
	for _, tc := range []struct {
		forward bool
		changed bool
		before  BinaryStatus
		want    string
	}{
		{true, true, StatusOriginal, "UPPER RGHT UPPER"},
		{true, false, StatusPatched, "UPPER RGHT UPPER"},
		{false, true, StatusPatched, "lower left lower"},
		{false, false, StatusOriginal, "lower left lower"},
	} {
		if st, err := e.Status(path); st != tc.before || err != nil {
			t.Fatalf("status=%s err=%v", st, err)
		}
		run := e.Patch
		if !tc.forward {
			run = e.Restore
		}
		rep, err := run(ctx, path)
		if err != nil || rep.Modified != tc.changed {
			t.Fatalf("report=%+v err=%v", rep, err)
		}
		wantStatus := StatusOriginal
		if tc.forward {
			wantStatus = StatusPatched
		}
		if st, err := e.Status(path); err != nil || st != wantStatus {
			t.Fatalf("unexpected status after commit: %s %v", st, err)
		}
		expectText(t, path, tc.want)
	}
}

func TestReportLockedAndDeferred(t *testing.T) {
	path := tempData(t, t.TempDir(), "data.txt", "lower")
	e := testEngine(t)
	lock, err := acquireInterprocessLock(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	rep, err := e.Patch(ctx, path)
	if rep.Modified || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lock timeout: %+v, %v", rep, err)
	}
	expectText(t, path, "lower")
	for _, tc := range []struct {
		report PlanReport
		err    error
		want   Outcome
	}{
		{rep, err, Deferred},
		{PlanReport{Modified: true}, nil, Modified},
		{PlanReport{}, nil, Unchanged},
		{PlanReport{}, fmt.Errorf("read: %w", windows.ERROR_SHARING_VIOLATION), Deferred},
		{PlanReport{}, fmt.Errorf("read: %w", windows.ERROR_ACCESS_DENIED), Failed},
		{PlanReport{}, ErrPrimarySignatureAbsent, Missing},
	} {
		if got := tc.report.Outcome(tc.err); got != tc.want {
			t.Fatalf("outcome=%s, want %s", got, tc.want)
		}
	}
	st, err := readFailure(windows.ERROR_LOCK_VIOLATION)
	if st != StatusDeferred || !errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		t.Fatalf("status=%s err=%v", st, err)
	}
}

func TestCleanupScopedByAgeAndTarget(t *testing.T) {
	dir := t.TempDir()
	target := tempData(t, dir, "data.txt", "lower")
	prefix := tempPrefix(target)
	now := time.Now()
	stale := now.Add(-25 * time.Hour)
	for _, name := range []string{prefix + "12.tmp", prefix + "other.tmp", prefix + "13.tmp.bak", tempPrefix("different") + "14.tmp", ".antipatch-15.tmp"} {
		path := tempData(t, dir, name, "old")
		if err := os.Chtimes(path, stale, stale); err != nil {
			t.Fatal(err)
		}
	}
	tempData(t, dir, prefix+"16.tmp", "fresh")
	folder := filepath.Join(dir, prefix+"17.tmp")
	if err := os.Mkdir(folder, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(folder, stale, stale); err != nil {
		t.Fatal(err)
	}
	cleanStaleTemps(target, now, nil)
	if _, err := os.Stat(filepath.Join(dir, prefix+"12.tmp")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected stale file removal: %v", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 7 {
		t.Fatalf("unexpected files: %v, %v", entries, err)
	}
	expectText(t, target, "lower")
}

func TestManifestDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		magic   string
		version byte
		count   byte
		err     error
		message string
	}{
		{"NONE", 1, 1, errNoManifest, "no rollback"},
		{"APX2", 2, 1, ErrManifestVersion, "unsupported version"},
		{"APX2", 1, 0, ErrInvalidManifest, "entry count"},
		{"APX2", 1, 1, ErrInvalidManifest, "checksum"},
	} {
		data := make([]byte, 32)
		copy(data[16:], tc.magic)
		data[20], data[22], data[24] = tc.version, tc.count, 32
		original := bytes.Clone(data)
		_, err := restoreCaveBlock(data, &peImage{slackSize: 32, textEndFO: 32})
		if !errors.Is(err, tc.err) || !strings.Contains(err.Error(), tc.message) || !bytes.Equal(data, original) {
			t.Fatalf("got %v, want %v and unchanged input", err, tc.err)
		}
	}
}

type badJournal struct{ Transformer }

func (badJournal) Required() bool { return false }
func (badJournal) Restore([]byte) StepReport {
	return StepReport{State: StepFailed, Err: ErrManifestVersion}
}

func TestManifestErrorStopsPartialWrite(t *testing.T) {
	path := tempData(t, t.TempDir(), "data.txt", "UPPER")
	e := testEngine(t)
	e.plan.steps = append(e.plan.steps, badJournal{})
	rep, err := e.Restore(context.Background(), path)
	if !errors.Is(err, ErrInvalidManifest) || rep.Modified || len(rep.Steps) != 1 {
		t.Fatalf("report=%+v err=%v", rep, err)
	}
	expectText(t, path, "UPPER")
}
