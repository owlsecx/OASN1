// ============================================================
//
//	              OASN1 — ASN.1 / DER / X.509 Lab
//	  Decode | Lint | Certificates | Keys | CSR | CRL
//	      OID | Canonical DER | Builder | strparse
//
//	Author  : khaled.s.haddad
//	Website : owlsec.org
//	Version : 2.0.0  — Professional Edition
//	License : GPL-3.0
//	Go      : 1.21+  (standard library only)
//
//	Changelog v1.0.0
//	─────────────────────────────────────────────────────────
//	[NEW]  OWL Professional UI: cyan/magenta palette, ANSI
//	       Shadow banner, ◈ headers, ┌─ sections, help screen
//	[NEW]  Input auto-detection: DER, PEM (multi-block), base64,
//	       hex (spaces, colons, 0x…) — from file, paste or stdin
//	[NEW]  Encapsulated content: DER hidden inside OCTET STRING /
//	       BIT STRING (X.509 extensions, keys) is decoded inline
//	[NEW]  Strict DER linter: non-minimal lengths and tags, padded
//	       INTEGERs, BOOLEAN/NULL/BIT STRING rules, SET ordering,
//	       constructed strings, time formats, string charsets
//	[NEW]  X.509 inspector: chain order and signatures, validity,
//	       key strength, SAN, usages, fingerprints — with findings
//	       (expired, SHA-1/MD5, RSA < 2048, no SAN, long validity…)
//	[NEW]  Key / CSR / CRL inspector (PKCS#1, PKCS#8, SEC1, PKIX)
//	[NEW]  OID lookup by number or name, nearest parent, encode
//	[NEW]  BER → canonical DER re-encoder, strparse by offset
//	[NEW]  ASN.1 builder language:  SEQUENCE { INTEGER 5, OID … }
//	[NEW]  openssl asn1parse–style listing and JSON tree export
//	[NEW]  Reports: TXT/JSON/Markdown/CSV/SARIF, clipboard,
//	       history, settings; full CLI mode
//	[FIX]  OIDs with first arc 2 and second arc ≥ 40 (e.g. 2.999)
//	       were decoded and encoded incorrectly
//	[FIX]  Deep / hostile inputs could exhaust the stack
//
// ============================================================
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"time"
)

// ═══════════════════════════════════════════════════════════════
// CLI MODE
// ═══════════════════════════════════════════════════════════════

func cliUsage() {
	u := cliUsageWriter{}
	u.Title()
	u.P("Usage: OASN1 [ACTION] [FILE|-] [OPTIONS]        (no arguments = interactive menu)")
	u.H("Actions (default: --decode)")
	u.F("--decode FILE", "Tree view (add --asn1parse for openssl style)")
	u.F("--cert FILE", "X.509 certificate / chain inspection")
	u.F("--key FILE", "Key, CSR or CRL inspection")
	u.F("--lint FILE", "DER conformance findings only")
	u.F("--oid QUERY", "OID by number, name or DER hex")
	u.F("--der FILE --out OUT", "Re-encode to canonical DER")
	u.F("--strparse OFF FILE", "Extract the element at offset OFF")
	u.F("--build SPEC", "Build DER from text (see Help)")
	u.F("--tree-json [FILE]", "Print the tree as JSON")
	u.F("--demo DIR", "Write demo samples")
	u.F("--batch DIR", "Inspect every file in DIR into one posture table")
	u.F("--fail-on SEV", "CI gate: exit 3 if any finding >= critical|high|medium|low")
	u.H("Input & output")
	u.F("--hex STRING / --b64 STRING", "Decode data given on the command line")
	u.F("--out FILE", "Write raw DER (for --der, --strparse, --build)")
	u.F("--pem LABEL", "Wrap --build output in PEM")
	u.F("--no-encaps", "Do not decode DER inside OCTET/BIT STRINGs")
	u.F("--json", "Print the report as JSON")
	u.F("--save FILE", "Save as .txt .json .md .csv .sarif")
	u.F("--no-color", "Disable ANSI colours")
	u.F("--version", "Show version")
	u.P("")
	u.P("Exit status for --cert/--key/--lint: 0 = clean, 3 = HIGH/CRITICAL findings.")
}

func cliMain(args []string) int {
	fs := flag.NewFlagSet(appName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		decode, cert, key, lint, oid, der, build, demo, hexS, b64S, out, pemL, saveFile string
		batchDir, failOn                                                                string
		strparse                                                                        int
		asn1parse, noEncaps, treeJSON, jsonOut, noCol, version, help                    bool
	)
	fs.StringVar(&batchDir, "batch", "", "")
	fs.StringVar(&failOn, "fail-on", "", "")
	fs.StringVar(&decode, "decode", "", "")
	fs.StringVar(&cert, "cert", "", "")
	fs.StringVar(&key, "key", "", "")
	fs.StringVar(&lint, "lint", "", "")
	fs.StringVar(&oid, "oid", "", "")
	fs.StringVar(&der, "der", "", "")
	fs.IntVar(&strparse, "strparse", -1, "")
	fs.StringVar(&build, "build", "", "")
	fs.BoolVar(&treeJSON, "tree-json", false, "")
	fs.StringVar(&demo, "demo", "", "")
	fs.StringVar(&hexS, "hex", "", "")
	fs.StringVar(&b64S, "b64", "", "")
	fs.StringVar(&out, "out", "", "")
	fs.StringVar(&pemL, "pem", "", "")
	fs.BoolVar(&asn1parse, "asn1parse", false, "")
	fs.BoolVar(&noEncaps, "no-encaps", false, "")
	fs.BoolVar(&jsonOut, "json", false, "")
	fs.StringVar(&saveFile, "save", "", "")
	fs.BoolVar(&noCol, "no-color", false, "")
	fs.BoolVar(&version, "version", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			cliUsage()
			return 0
		}
		return cliFail(err.Error())
	}
	if noCol || jsonOut {
		noColor = true
	}
	if help {
		cliUsage()
		return 0
	}
	if version {
		fmt.Println(appName, appVersion)
		return 0
	}
	if noEncaps {
		CFG.Encapsulate = false
	}
	writeRaw := func(data []byte) error {
		if out == "" {
			return nil
		}
		return os.WriteFile(cleanPath(out), data, 0o644)
	}
	strongExit := func(r *Report, err error) int {
		code := cliFinish(r, err, jsonOut, saveFile)
		if code == 0 && r != nil {
			for _, f := range r.Findings {
				if sevRank(f.Severity) >= 4 {
					return 3
				}
			}
		}
		return code
	}
	// resolve the input source for actions that take one
	load := func(path string) (*input, string, error) {
		switch {
		case hexS != "":
			b, err := hex.DecodeString(hexCleaner.Replace(hexS))
			if err != nil {
				return nil, "", fmt.Errorf("invalid --hex: %v", err)
			}
			return &input{Data: b, Kind: "hex"}, "hex argument", nil
		case b64S != "":
			in, err := detectInput([]byte(b64S))
			return in, "base64 argument", err
		case path == "" && len(pos) > 0:
			path = pos[0]
		}
		if path == "" {
			if !isTTY(os.Stdin) {
				path = "-"
			} else {
				return nil, "", errors.New("no input: give a FILE, - for stdin, --hex or --b64")
			}
		}
		if path != "-" {
			path = cleanPath(path)
		}
		in, err := readInput(path)
		return in, path, err
	}
	switch {
	case batchDir != "":
		return runBatch(batchDir, failOn)
	case demo != "":
		files, err := demoFiles()
		if err == nil {
			err = os.MkdirAll(cleanPath(demo), 0o755)
		}
		if err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		r := newReport("Generate Demo", demo)
		for n, data := range files {
			if err := os.WriteFile(filepath.Join(cleanPath(demo), n), data, 0o644); err != nil {
				return cliFinish(nil, err, jsonOut, "")
			}
			r.Add(n, fmt.Sprintf("%d bytes", len(data)))
		}
		return cliFinish(r, nil, jsonOut, saveFile)
	case oid != "":
		r, err := runOID(oid)
		return cliFinish(r, err, jsonOut, saveFile)
	case build != "":
		r, data, err := runBuild(build, pemL)
		if err == nil {
			err = writeRaw(data)
		}
		return cliFinish(r, err, jsonOut, saveFile)
	case cert != "":
		in, src, err := load(cert)
		if err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		r, err := runCert(in, src, time.Now())
		return strongExit(r, err)
	case key != "":
		in, src, err := load(key)
		if err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		r, err := runKeyLike(in, src, time.Now())
		return strongExit(r, err)
	case der != "":
		in, src, err := load(der)
		if err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		r, data, err := runCanonical(in, src)
		if err == nil {
			if out == "" {
				return cliFail("--der needs --out FILE")
			}
			err = writeRaw(data)
		}
		return cliFinish(r, err, jsonOut, saveFile)
	case strparse >= 0:
		in, src, err := load("")
		if err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		r, data, err := runStrparse(in, src, strparse)
		if err == nil {
			err = writeRaw(data)
		}
		return cliFinish(r, err, jsonOut, saveFile)
	case treeJSON:
		in, _, err := load("")
		if err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		nodes, err := parseAll(in.Data, CFG.Encapsulate)
		if err != nil && len(nodes) == 0 {
			return cliFinish(nil, err, jsonOut, "")
		}
		data, _ := json.MarshalIndent(toJSONTree(nodes), "", "  ")
		fmt.Println(string(data))
		return 0
	}
	path := decode
	if lint != "" {
		path = lint
	}
	in, src, err := load(path)
	if err != nil {
		return cliFinish(nil, err, jsonOut, "")
	}
	r, nodes, err := runDecode(in, src, asn1parse)
	if err != nil {
		return cliFinish(nil, err, jsonOut, "")
	}
	if lint != "" {
		r.Test = "DER Conformance"
		r.Body = ""
		if len(r.Findings) == 0 {
			r.AddFinding(Finding{Severity: SevInfo, Title: "Input is valid, canonical DER", Subject: src})
		}
		return strongExit(r, nil)
	}
	if !jsonOut {
		printTree(nodes, asn1parse)
		r.Body = ""
	}
	return cliFinish(r, nil, jsonOut, saveFile)
}

// ── CLI helpers ─────────────────────────────────────────────────

// parseArgs parses flags placed anywhere on the command line (Go's flag
// package stops at the first positional value) and returns the positionals.
// Everything after a literal "--" is positional.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var tail []string
	for i, a := range args {
		if a == "--" {
			args, tail = args[:i], args[i+1:]
			break
		}
	}
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
	return append(pos, tail...), nil
}

func cliFail(msg string) int {
	fmt.Fprintln(os.Stderr, color("[✘] ", cRed+cBold)+msg)
	fmt.Fprintln(os.Stderr, color("    Run '"+appName+" --help' for usage.", cDim))
	return 2
}

// cliFinish prints a report (text or JSON), logs it and optionally saves it.
func cliFinish(r *Report, err error, jsonOut bool, saveFile string) int {
	restoreTerminal()
	if err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, color("\n[!] Cancelled.", cOrange))
			return 130
		}
		fmt.Fprintln(os.Stderr, color("[✘] ", cRed+cBold)+err.Error())
		return 1
	}
	if r == nil {
		return 0
	}
	if jsonOut {
		fmt.Println(r.JSON())
	} else if !r.SkipPrint {
		r.Print()
		fmt.Println()
	}
	logResult(r.Test, r.Target, r.Summary())
	if saveFile != "" {
		content := r.export(formatFromExt(saveFile))
		target := cleanPath(saveFile)
		err := os.MkdirAll(filepath.Dir(target), 0o755)
		if err == nil {
			err = os.WriteFile(target, []byte(content), 0o644)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, color("[✘] ", cRed+cBold)+"save failed: "+err.Error())
			return 1
		}
		if !jsonOut {
			okMsg("Saved → " + color(target, cCyan))
		}
	}
	if r.exitCode != 0 {
		return r.exitCode
	}
	return 0
}

type cliUsageWriter struct{}

func (cliUsageWriter) Title() {
	fmt.Println(color(fmt.Sprintf("%s v%s — %s", appName, appVersion, appTagline), cCyan+cBold))
	fmt.Println(color(appAuthor+"  │  "+appWebsite, cDim))
	fmt.Println()
}

func (cliUsageWriter) H(s string) { fmt.Println(); fmt.Println(color(s, cYellow+cBold)) }

func (cliUsageWriter) F(flag, desc string) {
	fmt.Printf("  %s %s\n", color(padRight(flag, 30), cGreen), color(desc, cWhite))
}

func (cliUsageWriter) E(s string) { fmt.Println("  " + color(s, cDim)) }

func (cliUsageWriter) P(s string) { fmt.Println(s) }

func main() {
	loadConfig()
	if len(os.Args) > 1 {
		os.Exit(cliMain(os.Args[1:]))
	}
	installSignals()
	defer restoreTerminal()
	defer func() {
		if rec := recover(); rec != nil {
			if _, ok := rec.(eofSignal); ok {
				fmt.Println(color("\n\n  [✔] Goodbye! — "+appWebsite+"\n", cGreen))
				return
			}
			restoreTerminal()
			fmt.Println(color(fmt.Sprintf("\n  [✘] Fatal error: %v", rec), cRed))
			fmt.Println(string(debug.Stack()))
			os.Exit(1)
		}
	}()
	mainMenu()
}
