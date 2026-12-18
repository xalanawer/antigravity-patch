package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"antipatch"
)

func TestCLIStatusFormats(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "данные с пробелами.txt")
	const content = "alpha beta"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		flags             []string
		wantJSON, summary bool
	}{
		{nil, false, false},
		{[]string{"-summary"}, false, true},
		{[]string{"-json"}, true, false},
		{[]string{"-json", "-summary"}, true, true},
	} {
		args := append([]string{"status", "-field-new", content}, tc.flags...)
		var out, diagnostics bytes.Buffer
		if code := run(append(args, path), &out, &diagnostics); code != 0 || diagnostics.Len() != 0 {
			t.Fatalf("exit=%d, stderr=%q", code, diagnostics.String())
		}
		if tc.wantJSON {
			var got document
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if len(got.Files) != 1 || got.Files[0].Path != path || got.Files[0].Status != antipatch.StatusPatched ||
				(got.Summary != nil) != tc.summary {
				t.Fatalf("unexpected document %s", out.String())
			}
			if tc.summary && (got.Summary.State != "complete" || got.Summary.Total != 1 || got.Summary.Counts[antipatch.StatusPatched] != 1) {
				t.Fatalf("unexpected summary %s", out.String())
			}
		} else {
			want := path + ": patched\n"
			if tc.summary {
				want += "state=complete total=1 patched=1 original=0 unrecognized=0 unreadable=0 deferred=0\n"
			}
			if out.String() != want {
				t.Fatalf("got %q, want %q", out.String(), want)
			}
		}
	}
	after, err := os.ReadFile(path)
	if err != nil || string(after) != content {
		t.Fatal("status changed input")
	}
}

func TestCLIStatusErrors(t *testing.T) {
	var out bytes.Buffer
	rows := antipatch.Inventory{{Path: "no access", Status: antipatch.StatusUnreadable, Err: errors.New("access denied")}}
	if err := writeJSON(&out, rows, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"error":"access denied"`) {
		t.Fatal(out.String())
	}
	for _, encode := range []func(io.Writer, antipatch.Inventory, bool) error{writeText, writeJSON} {
		if err := encode(io.Discard, rows, true); err != nil {
			t.Fatal(err)
		}
		if err := encode(brokenPipe{}, rows, true); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("expected output error, got %v", err)
		}
	}
}

type brokenPipe struct{}

func (brokenPipe) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestCLIExitCodes(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent")
	for _, tc := range []struct {
		args []string
		code int
	}{
		{nil, 2},
		{[]string{"status", "-help"}, 0},
		{[]string{"status", "-unknown"}, 2},
		{[]string{"status", missing}, 1},
		{[]string{"status", "-summary", t.TempDir()}, 1},
	} {
		if got := run(tc.args, io.Discard, io.Discard); got != tc.code {
			t.Fatalf("%v: got %d, want %d", tc.args, got, tc.code)
		}
	}
}

func TestCLIFailedWriteShowsDiskOutcome(t *testing.T) {
	report := antipatch.PlanReport{Path: "sample", Steps: []antipatch.StepReport{{Name: "in-memory", State: antipatch.StepApplied}}}
	var out, diagnostics bytes.Buffer
	printPlanReport(&out, &diagnostics, report, errors.New("simulated write error"))
	if out.Len() != 0 || strings.Contains(diagnostics.String(), "applied") ||
		!strings.Contains(diagnostics.String(), "outcome=failed modified=false") {
		t.Fatalf("misleading report: %q, %q", out.String(), diagnostics.String())
	}
}
