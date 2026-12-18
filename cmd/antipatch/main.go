package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"

	"antipatch"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, out, errOut io.Writer) int {
	if len(args) < 1 {
		printUsage(errOut)
		return 2
	}

	subcmd := args[0]
	fs := flag.NewFlagSet(subcmd, flag.ContinueOnError)
	fs.SetOutput(errOut)

	opts := antipatch.DefaultOptions()
	fs.StringVar(&opts.FieldNew, "field-new", opts.FieldNew, "10-byte ASCII replacement for ineligible")
	fs.StringVar(&opts.ProxyEnvNew, "proxy-new", opts.ProxyEnvNew, "11-byte ASCII replacement for https_proxy")
	portsCSV := fs.String("ports", "10808,10809", "comma-separated allowed 127.0.0.1 TCP ports")
	fs.BoolVar(&opts.EnablePEHooks, "pe-hooks", opts.EnablePEHooks, "enable PE64 embedded proxy hooks")
	fs.BoolVar(&opts.TerminateHolders, "kill", opts.TerminateHolders, "terminate holding process on file lock")
	verbose := fs.Bool("v", false, "verbose stderr logging")
	summary := fs.Bool("summary", false, "print totals after individual file results")
	var asJSON bool
	if subcmd == "status" {
		fs.BoolVar(&asJSON, "json", false, "emit one JSON document with per-file results")
	}

	if err := fs.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() < 1 {
		printUsage(errOut)
		return 2
	}
	inputPath := fs.Arg(0)

	ports, err := parsePortList(*portsCSV)
	if err != nil {
		fmt.Fprintf(errOut, "invalid -ports: %v\n", err)
		return 2
	}

	opts.AllowedPorts = ports
	if *verbose {
		opts.Logger = slog.New(slog.NewTextHandler(errOut, nil))
	}

	var engine *antipatch.Engine
	if subcmd == "status" {
		err = opts.NormalizeAndValidate()
	} else {
		engine, err = antipatch.NewEngine(opts)
	}
	if err != nil {
		fmt.Fprintf(errOut, "options error: %v\n", err)
		return 2
	}

	targets, err := antipatch.LocateTargets(inputPath)
	if err != nil {
		fmt.Fprintf(errOut, "locate targets: %v\n", err)
		return 1
	}
	if len(targets) == 0 {
		fmt.Fprintf(errOut, "no target binaries found under %s\n", inputPath)
		return 1
	}

	ctx := context.Background()
	exitCode := 0

	switch subcmd {
	case "status":
		reader := antipatch.NewInspector(opts.FieldOld, opts.FieldNew)
		return showStatus(reader.Inspect(targets), out, errOut, asJSON, *summary)

	case "patch", "restore":
		action := engine.Patch
		if subcmd == "restore" {
			action = engine.Restore
		}
		totals := make(map[antipatch.Outcome]int)
		for _, bin := range targets {
			rep, err := action(ctx, bin)
			totals[rep.Outcome(err)]++
			printPlanReport(out, errOut, rep, err)
			if err != nil {
				exitCode = 1
			}
		}
		if *summary {
			fmt.Fprintf(out, "total=%d modified=%d unchanged=%d missing=%d deferred=%d failed=%d\n",
				len(targets), totals[antipatch.Modified], totals[antipatch.Unchanged],
				totals[antipatch.Missing], totals[antipatch.Deferred], totals[antipatch.Failed])
		}

	default:
		fmt.Fprintf(errOut, "unknown subcommand %q\n", subcmd)
		printUsage(errOut)
		return 2
	}

	return exitCode
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: antipatch <status|patch|restore> [flags] <exe-or-install-dir>")
}

func printPlanReport(out, errOut io.Writer, rep antipatch.PlanReport, err error) {
	if err != nil {
		fmt.Fprintf(errOut, "%s: ERROR %v | outcome=%s modified=%t\n", rep.Path, err, rep.Outcome(err), rep.Modified)
		return
	}
	var parts []string
	for _, s := range rep.Steps {
		item := fmt.Sprintf("%s=%s", s.Name, s.State)
		if s.Count > 0 {
			item += fmt.Sprintf("(%d)", s.Count)
		}
		if s.Details != "" {
			item += "[" + s.Details + "]"
		}
		parts = append(parts, item)
	}
	fmt.Fprintf(out, "%s: modified=%v | %s\n", rep.Path, rep.Modified, strings.Join(parts, " "))
}

func parsePortList(csv string) ([]uint16, error) {
	csv = strings.TrimSpace(csv)
	if csv == "" {
		return nil, nil
	}
	var out []uint16
	for _, token := range strings.Split(csv, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		v, err := strconv.ParseUint(token, 10, 16)
		if err != nil || v == 0 {
			return nil, fmt.Errorf("bad port %q", token)
		}
		out = append(out, uint16(v))
	}
	return out, nil
}
