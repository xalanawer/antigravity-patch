package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"slices"

	"antipatch/inspection"
)

func showStatus(rows inspection.Batch, out, errOut io.Writer, asJSON, summary bool) int {
	encode := writeText
	if asJSON {
		encode = writeJSON
	}
	if err := encode(out, rows, summary); err != nil {
		fmt.Fprintf(errOut, "status output: %v\n", err)
		return 1
	}
	if slices.ContainsFunc(rows, func(o inspection.Observation) bool { return o.Err != nil }) {
		return 1
	}
	return 0
}

// Формат CLI отделён от библиотечных типов, в том числе от ошибок Win32.
type observation struct {
	Path    string             `json:"path"`
	Status  inspection.Verdict `json:"status"`
	Problem string             `json:"error,omitempty"`
}

type breakdown struct {
	State  string                  `json:"state"`
	Total  int                     `json:"total"`
	Counts inspection.Distribution `json:"counts"`
}

type document struct {
	Files   []observation `json:"files"`
	Summary *breakdown    `json:"summary,omitempty"`
}

func writeJSON(dest io.Writer, files inspection.Batch, includeSummary bool) error {
	doc := document{Files: make([]observation, len(files))}
	for i, row := range files {
		item := observation{Path: row.Path, Status: row.Status}
		if row.Err != nil {
			item.Problem = row.Err.Error()
		}
		doc.Files[i] = item
	}
	if includeSummary {
		s := files.Summary()
		doc.Summary = &breakdown{State: s.State(), Total: s.Total(), Counts: s}
	}
	return json.NewEncoder(dest).Encode(doc)
}

func writeText(dest io.Writer, files inspection.Batch, includeSummary bool) error {
	w := bufio.NewWriter(dest)
	for _, row := range files {
		fmt.Fprintf(w, "%s: %s", row.Path, row.Status)
		if row.Err != nil {
			fmt.Fprintf(w, " (%v)", row.Err)
		}
		fmt.Fprintln(w)
	}
	if includeSummary {
		s := files.Summary()
		fmt.Fprintf(w, "state=%s total=%d patched=%d original=%d unrecognized=%d unreadable=%d deferred=%d\n",
			s.State(), s.Total(), s[inspection.Patched], s[inspection.Original],
			s[inspection.Unknown], s[inspection.Unreadable], s[inspection.Deferred])
	}
	return w.Flush()
}
