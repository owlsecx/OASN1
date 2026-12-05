package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ═══════════════════════════════════════════════════════════════
// INTERACTIVE MODULES
// ═══════════════════════════════════════════════════════════════

func askInput() (*input, string, bool) {
	section("Input")
	ch := menuChoice([][2]string{{"1", "File (DER, PEM, base64 or hex text)"}, {"2", "Paste hex / base64 / PEM"}}, "Source")
	if ch == "1" {
		p := askFile("File path")
		in, err := readInput(p)
		if !handleErr(err) {
			return nil, "", false
		}
		if len(in.Blocks) > 1 {
			infoMsg(fmt.Sprintf("%d PEM blocks found — using the first (%s).", len(in.Blocks), in.PEMType))
		}
		return in, p, true
	}
	text := askMultiline("Paste data")
	in, err := detectInput([]byte(text))
	if !handleErr(err) {
		return nil, "", false
	}
	return in, "pasted " + in.Kind, true
}

func moduleDecode(ctx context.Context) {
	printHeader("Decode ASN.1 — DER / BER / PEM")
	in, src, ok := askInput()
	if !ok {
		return
	}
	style := askYN("openssl asn1parse style listing?", false)
	r, nodes, err := runDecode(in, src, style)
	if !handleErr(err) {
		return
	}
	printTree(nodes, style)
	r.SkipPrint = false
	finishReport(r)
}

func moduleCert(ctx context.Context) {
	printHeader("X.509 Certificate Inspector")
	hintMsg("PEM files may hold a whole chain (leaf first). DER files hold one certificate.")
	in, src, ok := askInput()
	if !ok {
		return
	}
	r, err := runCert(in, src, time.Now())
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleKey(ctx context.Context) {
	printHeader("Key · CSR · CRL Inspector")
	in, src, ok := askInput()
	if !ok {
		return
	}
	r, err := runKeyLike(in, src, time.Now())
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleLint(ctx context.Context) {
	printHeader("DER Conformance Check")
	hintMsg("Finds BER-only and non-canonical encodings that break signatures and parsers.")
	in, src, ok := askInput()
	if !ok {
		return
	}
	r, nodes, err := runDecode(in, src, false)
	if !handleErr(err) {
		return
	}
	r.Test = "DER Conformance"
	r.Body = ""
	if len(r.Findings) == 0 {
		r.AddFinding(Finding{Severity: SevInfo, Title: "Input is valid, canonical DER", Subject: src})
	}
	_ = nodes
	finishReport(r)
}

func moduleOID(ctx context.Context) {
	printHeader("OID Lookup")
	hintMsg("Enter 1.2.840.113549.1.1.11, a name like sha256WithRSAEncryption / commonName, or DER hex (06 09 2a 86 …).")
	section("Query")
	r, err := runOID(askRequired("OID, name or hex"))
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleCanonical(ctx context.Context) {
	printHeader("Canonical DER — re-encode BER")
	in, src, ok := askInput()
	if !ok {
		return
	}
	r, out, err := runCanonical(in, src)
	if !handleErr(err) {
		return
	}
	finishReport(r)
	if askYN("Save the canonical DER to a file?", true) {
		saveToLocation(out, "canonical.der")
	}
}

func moduleStrparse(ctx context.Context) {
	printHeader("strparse — extract an element by offset")
	in, src, ok := askInput()
	if !ok {
		return
	}
	nodes, _ := parseAll(in.Data, CFG.Encapsulate)
	if len(nodes) > 0 {
		printTree(nodes, true)
	}
	off := askInt("Offset of the element", 0, 0, len(in.Data))
	r, data, err := runStrparse(in, src, off)
	if !handleErr(err) {
		return
	}
	finishReport(r)
	if askYN("Save this element's bytes to a file?", false) {
		saveToLocation(data, fmt.Sprintf("element_%d.der", off))
	}
}

func moduleBuild(ctx context.Context) {
	printHeader("ASN.1 Builder")
	section("Syntax")
	hintMsg(`SEQUENCE { … } · SET { … } · INTEGER 65537 · BOOLEAN true · NULL · ENUM 1`)
	hintMsg(`OID 1.2.840.113549.1.1.1 or OID rsaEncryption · UTF8 "text" · PRINTABLE "x" · IA5 "x"`)
	hintMsg(`OCTET 0a0b · OCTET 'text' · OCTET { … } · BITSTRING 00ff · UTCTIME now · GENTIME now`)
	hintMsg(`[0] { … } explicit context tag · [1] 0a0b implicit primitive`)
	hintMsg(`Example: SEQUENCE { INTEGER 1, OID commonName, UTF8 "owl", [0] { BOOLEAN true } }`)
	section("Input")
	spec := askMultiline("Structure")
	pemLabel := ask("PEM label (Enter = none, e.g. CERTIFICATE)")
	r, out, err := runBuild(spec, pemLabel)
	if !handleErr(err) {
		return
	}
	finishReport(r)
	if askYN("Save the DER to a file?", false) {
		saveToLocation(out, "built.der")
	}
}

func moduleTags(ctx context.Context) {
	printHeader("Universal Tag Reference")
	var rows [][]string
	keys := make([]int, 0, len(universalTagNames))
	for k := range universalTagNames {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	for _, k := range keys {
		cons := "prim"
		if k == 16 || k == 17 || k == 8 || k == 11 || k == 29 {
			cons = "cons"
		}
		rows = append(rows, []string{strconv.Itoa(k), fmt.Sprintf("0x%02X", k|map[bool]int{true: 0x20}[cons == "cons"]), universalTagNames[k], cons})
	}
	table([]string{"Tag", "Byte", "Type", "Form"}, rows, []string{cCyan, cYellow, cWhite, cDim})
	section("Identifier octet")
	kv("Bits 8-7", "class: 00 universal · 01 application · 10 context [n] · 11 private")
	kv("Bit 6", "0 primitive · 1 constructed")
	kv("Bits 5-1", "tag number (11111 = high-tag-number form follows)")
	section("Length octets")
	kv("0x00-0x7F", "short form: the length itself")
	kv("0x81-0x84", "long form: next 1-4 octets hold the length")
	kv("0x80", "indefinite (BER only), content ends with 00 00")
}

func moduleDemo(ctx context.Context) {
	printHeader("Generate Demo Samples")
	hintMsg("Creates a good certificate chain, a weak expired certificate, a key, a CSR and a BER sample.")
	files, err := demoFiles()
	if !handleErr(err) {
		return
	}
	dir := cleanPath(askDefault("Output directory", filepath.Join(CFG.SaveDir, "oasn1_demo")))
	if err := os.MkdirAll(dir, 0o755); !handleErr(err) {
		return
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), files[n], 0o644); err != nil {
			errMsg(err.Error())
			continue
		}
		okMsg(filepath.Join(dir, n))
	}
	logResult("Generate Demo", dir, fmt.Sprintf("%d files", len(files)))
}

var menuItems []menuItem

func init() {
	menuItems = []menuItem{
		{"1", cGreen, "Decode", "DER / BER / PEM / hex / base64 → tree", moduleDecode},
		{"2", cGreen, "Certificate Inspector", "X.509 chain, validity, weaknesses", moduleCert},
		{"3", cGreen, "Key · CSR · CRL", "PKCS#1/#8, SEC1, PKIX, PKCS#10, CRL", moduleKey},
		{"4", cCyan, "DER Conformance", "Strict linter for non-canonical encodings", moduleLint},
		{"5", cCyan, "OID Lookup", "2,719 OIDs — by number, name or hex", moduleOID},
		{"6", cCyan, "Canonical DER", "Re-encode BER into canonical DER", moduleCanonical},
		{"7", cMagenta, "strparse", "Extract / decode an element by offset", moduleStrparse},
		{"8", cMagenta, "Builder", "Write ASN.1 in text, get DER/PEM", moduleBuild},
		{"9", cOrange, "Tag Reference", "Universal tags, identifier & length octets", moduleTags},
		{"A", cOrange, "Generate Demo Samples", "Certs, weak cert, key, CSR, BER", moduleDemo},
		{"S", cYellow, "Settings", "Depth, encapsulation, preview width", moduleSettings},
		{"H", cYellow, "History", "View & search past operations", showHistory},
		{"?", cBlue, "Help", "Usage guide", showHelp},
		{"X", cRed, "Exit", "", nil},
	}
}

func toolHelp(h helpBox) {
	h.Hdr("INPUT")
	h.Rows("Binary DER, PEM (several blocks), base64 or hex (spaces, colons, 0x) —",
		"detected automatically. Use - as the file to read standard input.",
		"⤷ marks OCTET/BIT STRINGs whose content was decoded as nested DER.")
	h.End()
	h.Hdr("CLI USAGE  (scripting)")
	h.Rows("OASN1 --help",
		"OASN1 cert.der                       (decode tree)",
		"OASN1 --decode cert.pem --asn1parse   OASN1 --decode - < blob.b64",
		"OASN1 --cert chain.pem --save report.sarif",
		"OASN1 --key server.key               OASN1 --lint ber.bin",
		"OASN1 --oid 1.2.840.113549.1.1.11    OASN1 --oid sha256",
		"OASN1 --der ber.bin --out canonical.der",
		"OASN1 --strparse 4 cert.der --out tbs.der",
		`OASN1 --build 'SEQUENCE { INTEGER 5, UTF8 "owl" }' --pem DATA`,
		"OASN1 --tree-json cert.der > tree.json      OASN1 --demo ./samples")
	h.End()
}

// ═══════════════════════════════════════════════════════════════
// HELP BOX
// ═══════════════════════════════════════════════════════════════

type helpBox struct{ inner int }

func (h helpBox) Line(content string) {
	if visLen(content) > h.inner {
		content = trunc(stripANSI(content), h.inner)
	}
	fmt.Println(color("║", cCyan) + padRight(content, h.inner) + color("║", cCyan))
}

func (h helpBox) Sep() { fmt.Println(color("╠"+strings.Repeat("═", h.inner)+"╣", cCyan)) }

func (h helpBox) Hdr(t string) { h.Line(color(" ◈  "+t, cBold+cWhite)); h.Line("") }

func (h helpBox) Row(t string) { h.Line(color("  "+t, cDim)) }

func (h helpBox) End() { h.Line(""); h.Sep() }

func (h helpBox) Rows(t ...string) {
	for _, s := range t {
		h.Row(s)
	}
}

func showHelp(ctx context.Context) {
	w := min(terminalWidth(), 78)
	h := helpBox{inner: w - 2}
	fmt.Println()
	fmt.Println(color("╔"+strings.Repeat("═", h.inner)+"╗", cCyan))
	h.Line(color(fmt.Sprintf("  %s v%s  ─  %s", appName, appVersion, appTagline), cBold+cCyan))
	h.Line(color(fmt.Sprintf("  %s   │   %s", appAuthor, appWebsite), cDim))
	h.Sep()
	h.Hdr("MODULES")
	for _, m := range menuItems {
		if m.fn == nil {
			continue
		}
		d := ""
		if m.desc != "" {
			d = color("─ "+m.desc, cDim)
		}
		h.Line(fmt.Sprintf("  %s  %s %s", color("["+m.key+"]", m.clr), color(m.label, cWhite+cBold), d))
	}
	h.End()
	toolHelp(h)
	h.Hdr("SAVE RESULTS")
	h.Rows("After each operation you can save the report as TXT or JSON to:",
		"  [1] Default save directory (see Settings)",
		"  [2] Current working directory",
		"  [3] Home directory",
		"  [4] Any custom path you type",
		"You can also copy the result to the clipboard.",
		"Ctrl+C cancels a running operation and returns to the menu.")
	h.End()
	h.Hdr("FILES")
	h.Rows("History : "+historyFile, "Config  : "+configFile)
	h.Line("")
	fmt.Println(color("╚"+strings.Repeat("═", h.inner)+"╝", cCyan))
	fmt.Println()
}

// ═══════════════════════════════════════════════════════════════
// MAIN MENU & ENTRY POINT
// ═══════════════════════════════════════════════════════════════

type menuItem struct {
	key, clr, label, desc string
	fn                    func(context.Context)
}

func runModule(fn func(context.Context)) {
	ctx := beginOp()
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				restoreTerminal()
				switch rec.(type) {
				case cancelSignal:
					fmt.Println()
					warnMsg("Operation cancelled.")
				case eofSignal:
					panic(rec)
				default:
					fmt.Println()
					errMsg(fmt.Sprintf("Unexpected error: %v", rec))
					fmt.Println(color(string(debug.Stack()), cDim))
				}
			}
		}()
		fn(ctx)
	}()
	endOp()
	pause()
}

func mainMenu() {
	for {
		clearScreen()
		banner()
		lw := 0
		for _, m := range menuItems {
			lw = max(lw, visLen(m.label))
		}
		for _, m := range menuItems {
			d := ""
			if m.desc != "" {
				d = color("─ "+m.desc, cDim)
			}
			fmt.Printf("  %s  %s %s\n", color("["+m.key+"]", m.clr), color(padRight(m.label, lw), cWhite), d)
		}
		fmt.Println()
		fmt.Println(color(strings.Repeat("─", lineWidth()), cCyan))
		fmt.Print(color("[»] Select option: ", cYellow))
		choice := strings.ToUpper(strings.TrimSpace(readLine(context.Background())))
		if choice == "X" || choice == "Q" || choice == "EXIT" {
			fmt.Println(color("\n  [✔] Goodbye! — "+appWebsite+"\n", cGreen))
			return
		}
		var fn func(context.Context)
		for _, m := range menuItems {
			if m.key == choice {
				fn = m.fn
			}
		}
		if fn == nil {
			if choice != "" {
				errMsg(fmt.Sprintf("Unknown option '%s'. Type ? for help.", choice))
				time.Sleep(time.Second)
			}
			continue
		}
		clearScreen()
		runModule(fn)
	}
}
