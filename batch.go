package main

// batch.go — directory batch inspection and a CI severity gate. Inspects every
// file in a folder as an X.509 certificate (falling back to a DER conformance
// lint), prints one aggregate posture table, and optionally fails a pipeline.
// Offline only. Authorized testing only.

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// failRank maps a --fail-on keyword to a severity rank. 0 = disabled, -1 = invalid.
func failRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "none":
		return 0
	case "low":
		return sevRank(SevLow)
	case "medium", "med":
		return sevRank(SevMedium)
	case "high":
		return sevRank(SevHigh)
	case "critical", "crit":
		return sevRank(SevCritical)
	}
	return -1
}

// gateExit returns 3 if any finding meets/exceeds the --fail-on threshold,
// matching the exit code --cert/--key/--lint already use for HIGH/CRITICAL.
func gateExit(r *Report, failOn string) int {
	fr := failRank(failOn)
	if fr <= 0 {
		return 0
	}
	for _, f := range r.Findings {
		if sevRank(f.Severity) >= fr {
			return 3
		}
	}
	return 0
}

// runBatch inspects every regular file in dir and prints an aggregate table.
// Returns an exit code (3 if the --fail-on gate trips on any file, else 0).
func runBatch(dir, failOn string) int {
	if failRank(failOn) < 0 {
		errMsg("--fail-on must be one of: critical|high|medium|low|none")
		return 2
	}
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		errMsg("--batch requires a directory: " + dir)
		return 2
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		errMsg(err.Error())
		return 2
	}
	var files []string
	for _, e := range ents {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		files = append(files, filepath.Join(dir, e.Name()))
	}
	sort.Strings(files)
	if len(files) == 0 {
		warnMsg("No files found in " + dir)
		return 0
	}
	fmt.Println()
	fmt.Println("  " + color(fmt.Sprintf("%s — Batch inspection (%d files)", appName, len(files)), cCyan+cBold))
	fmt.Println()
	rows := [][]string{}
	gate, okN, badN := 0, 0, 0
	now := time.Now()
	for _, fp := range files {
		base := filepath.Base(fp)
		in, err := readInput(fp)
		if err != nil {
			rows = append(rows, []string{base, "ERR", "-", "-", "-", "-"})
			badN++
			continue
		}
		r, err := runCert(in, base, now)
		if err != nil || r == nil {
			r, _, err = runDecode(in, base, false) // fall back to DER lint
			if err != nil || r == nil {
				rows = append(rows, []string{base, "ERR", "-", "-", "-", "-"})
				badN++
				continue
			}
		}
		r.Finalize()
		c := severityCounts(r.Findings)
		grade := r.Grade
		if grade == "" {
			grade = "A+"
		}
		rows = append(rows, []string{base, grade,
			strconv.Itoa(c[SevCritical]), strconv.Itoa(c[SevHigh]),
			strconv.Itoa(c[SevMedium]), strconv.Itoa(c[SevLow])})
		okN++
		if gateExit(r, failOn) != 0 {
			gate = 3
		}
	}
	table([]string{"FILE", "GRADE", "C", "H", "M", "L"}, rows, nil)
	fmt.Println()
	okMsg(fmt.Sprintf("Inspected %d file(s); %d could not be parsed.", okN, badN))
	if gate != 0 {
		warnMsg("--fail-on " + failOn + ": threshold met — exiting non-zero for CI.")
	}
	return gate
}
