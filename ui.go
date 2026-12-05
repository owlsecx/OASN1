package main

import (
	"fmt"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
	"unsafe"
)

const (
	appName    = "OASN1"
	appVersion = "1.0.0"
	appAuthor  = "khaled.s.haddad"
	appWebsite = "owlsec.org"
	appTagline = "ASN.1 · DER · BER · X.509 Decoder Lab"
	appModules = "Decode │ Lint │ Certificates │ Keys │ OID │ DER │ Builder"
	bannerWord = "OASN1"
)

// ═══════════════════════════════════════════════════════════════
// OWL CORE — shared UI kit (colours, banner, input, reports)
// ═══════════════════════════════════════════════════════════════

const (
	cRed     = "\033[91m"
	cGreen   = "\033[92m"
	cYellow  = "\033[93m"
	cCyan    = "\033[96m"
	cWhite   = "\033[97m"
	cBold    = "\033[1m"
	cReset   = "\033[0m"
	cMagenta = "\033[95m"
	cBlue    = "\033[94m"
	cDim     = "\033[2m"
	cOrange  = "\033[38;5;214m"

	cursorHide = "\033[?25l"
	cursorShow = "\033[?25h"
	eraseLine  = "\033[2K"
)

var (
	stdoutTTY = isTTY(os.Stdout)
	noColor   = os.Getenv("NO_COLOR") != "" || !stdoutTTY
	ansiRe    = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
)

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func color(text string, clrs ...string) string {
	if noColor || len(clrs) == 0 {
		return text
	}
	return strings.Join(clrs, "") + text + cReset
}

// stripANSI removes escape codes so widths can be measured.
func stripANSI(s string) string { return ansiRe.ReplaceAllString(s, "") }

func visLen(s string) int { return utf8.RuneCountInString(stripANSI(s)) }

func padRight(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return s + strings.Repeat(" ", d)
	}
	return s
}

func padLeft(s string, n int) string {
	if d := n - visLen(s); d > 0 {
		return strings.Repeat(" ", d) + s
	}
	return s
}

func trunc(s string, n int) string {
	r := []rune(s)
	if n < 2 || len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

func clearScreen() {
	if stdoutTTY {
		fmt.Print("\033[H\033[2J\033[3J")
	}
}

type winsize struct{ Row, Col, Xpixel, Ypixel uint16 }

func terminalWidth() int {
	ws := &winsize{}
	for _, fd := range []uintptr{os.Stdout.Fd(), os.Stdin.Fd(), os.Stderr.Fd()} {
		r, _, _ := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(ws)))
		if r == 0 && ws.Col > 0 {
			return int(ws.Col)
		}
	}
	if c, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && c > 0 {
		return c
	}
	return 80
}

func lineWidth() int { return min(terminalWidth(), 70) }

// ═══════════════════════════════════════════════════════════════
// BANNER (ANSI Shadow block font)
// ═══════════════════════════════════════════════════════════════

var glyphs = map[rune][]string{
	'A': {" █████╗ ", "██╔══██╗", "███████║", "██╔══██║", "██║  ██║", "╚═╝  ╚═╝"},
	'B': {"██████╗ ", "██╔══██╗", "██████╔╝", "██╔══██╗", "██████╔╝", "╚═════╝ "},
	'C': {" ██████╗", "██╔════╝", "██║     ", "██║     ", "╚██████╗", " ╚═════╝"},
	'D': {"██████╗ ", "██╔══██╗", "██║  ██║", "██║  ██║", "██████╔╝", "╚═════╝ "},
	'E': {"███████╗", "██╔════╝", "█████╗  ", "██╔══╝  ", "███████╗", "╚══════╝"},
	'F': {"███████╗", "██╔════╝", "█████╗  ", "██╔══╝  ", "██║     ", "╚═╝     "},
	'G': {" ██████╗ ", "██╔════╝ ", "██║  ███╗", "██║   ██║", "╚██████╔╝", " ╚═════╝ "},
	'H': {"██╗  ██╗", "██║  ██║", "███████║", "██╔══██║", "██║  ██║", "╚═╝  ╚═╝"},
	'I': {"██╗", "██║", "██║", "██║", "██║", "╚═╝"},
	'K': {"██╗  ██╗", "██║ ██╔╝", "█████╔╝ ", "██╔═██╗ ", "██║  ██╗", "╚═╝  ╚═╝"},
	'M': {"███╗   ███╗", "████╗ ████║", "██╔████╔██║", "██║╚██╔╝██║", "██║ ╚═╝ ██║", "╚═╝     ╚═╝"},
	'N': {"███╗   ██╗", "████╗  ██║", "██╔██╗ ██║", "██║╚██╗██║", "██║ ╚████║", "╚═╝  ╚═══╝"},
	'O': {" ██████╗ ", "██╔═══██╗", "██║   ██║", "██║   ██║", "╚██████╔╝", " ╚═════╝ "},
	'R': {"██████╗ ", "██╔══██╗", "██████╔╝", "██╔══██╗", "██║  ██║", "╚═╝  ╚═╝"},
	'S': {"███████╗", "██╔════╝", "███████╗", "╚════██║", "███████║", "╚══════╝"},
	'T': {"████████╗", "╚══██╔══╝", "   ██║   ", "   ██║   ", "   ██║   ", "   ╚═╝   "},
	'U': {"██╗   ██╗", "██║   ██║", "██║   ██║", "██║   ██║", "╚██████╔╝", " ╚═════╝ "},
	'V': {"██╗   ██╗", "██║   ██║", "██║   ██║", "╚██╗ ██╔╝", " ╚████╔╝ ", "  ╚═══╝  "},
	'W': {"██╗    ██╗", "██║    ██║", "██║ █╗ ██║", "██║███╗██║", "╚███╔███╔╝", " ╚══╝╚══╝ "},
	'Y': {"██╗   ██╗", "╚██╗ ██╔╝", " ╚████╔╝ ", "  ╚██╔╝  ", "   ██║   ", "   ╚═╝   "},
	'J': {"     ██╗", "     ██║", "     ██║", "██   ██║", "╚█████╔╝", " ╚════╝ "},
	'L': {"██╗     ", "██║     ", "██║     ", "██║     ", "███████╗", "╚══════╝"},
	'P': {"██████╗ ", "██╔══██╗", "██████╔╝", "██╔═══╝ ", "██║     ", "╚═╝     "},
	'1': {" ██╗", "███║", "╚██║", " ██║", " ██║", " ╚═╝"},
	'3': {"██████╗ ", "╚════██╗", " █████╔╝", " ╚═══██╗", "██████╔╝", "╚═════╝ "},
}

func bigText(word string) []string {
	rows := make([]string, 6)
	for _, ch := range word {
		g, ok := glyphs[ch]
		if !ok {
			g = []string{"  ", "  ", "  ", "  ", "  ", "  "}
		}
		w := 0
		for _, l := range g {
			w = max(w, utf8.RuneCountInString(l))
		}
		for i := range rows {
			rows[i] += padRight(g[i], w)
		}
	}
	return rows
}

func banner() {
	w := terminalWidth()
	art := bigText(bannerWord)
	if visLen(art[0])+3 > w {
		half := (len([]rune(bannerWord)) + 1) / 2
		r := []rune(bannerWord)
		art = append(bigText(string(r[:half])), bigText(string(r[half:]))...)
	}
	fmt.Println()
	for _, l := range art {
		fmt.Println(color(" "+strings.TrimRight(l, " "), cCyan))
	}
	fmt.Println(color(fmt.Sprintf("  %s  v%s", appTagline, appVersion), cMagenta+cBold))
	fmt.Println(color("  "+appModules, cWhite))
	fmt.Println()
	fmt.Println(color("  Author  : ", cDim) + color(appAuthor, cCyan) +
		color("   │   Website : ", cDim) + color(appWebsite, cCyan))
	fmt.Println(color(strings.Repeat("─", lineWidth()), cCyan))
	fmt.Println()
}

// ═══════════════════════════════════════════════════════════════
// UI PRIMITIVES
// ═══════════════════════════════════════════════════════════════

func printHeader(title string) {
	w := lineWidth()
	fmt.Println()
	fmt.Println(color(strings.Repeat("─", w), cCyan))
	fmt.Println(color("  ◈  "+title, cBold+cCyan))
	fmt.Println(color(strings.Repeat("─", w), cCyan))
}

func section(title string) {
	fmt.Println()
	fmt.Println(color("  ┌─ "+title, cYellow+cBold))
}

func okMsg(msg string) { fmt.Printf("  %s %s\n", color("[✔]", cGreen), color(msg, cWhite)) }

func errMsg(msg string) { fmt.Printf("  %s %s\n", color("[✘]", cRed+cBold), color(msg, cWhite)) }

func warnMsg(msg string) { fmt.Printf("  %s %s\n", color("[!]", cOrange), color(msg, cOrange)) }

func infoMsg(msg string) { fmt.Printf("  %s %s\n", color("[*]", cYellow), color(msg, cDim)) }

func hintMsg(msg string) { fmt.Printf("  %s %s\n", color("[→]", cBlue), color(msg, cDim)) }

func kv(label, value string) {
	fmt.Printf("    %s %s\n", color(padRight(label, 11)+":", cCyan), color(value, cWhite))
}

func kvHL(label, value string) {
	fmt.Printf("    %s %s\n", color(padRight(label, 11)+":", cCyan), color(value, cGreen+cBold))
}

// resultBlock prints text inside a "│" gutter, truncating very long output.
func resultBlock(text string, limit int) {
	r := []rune(text)
	more := 0
	if limit > 0 && len(r) > limit {
		more = len(r) - limit
		r = r[:limit]
	}
	for _, l := range strings.Split(string(r), "\n") {
		fmt.Println(color("  │  ", cDim) + color(l, cWhite))
	}
	if more > 0 {
		fmt.Println(color(fmt.Sprintf("  │  … [%s more characters]", groupDigits(int64(more))), cDim))
	}
}

func stamp() string {
	t := time.Now()
	if CFG.UTC {
		t = t.UTC()
	}
	return t.Format("2006-01-02 15:04:05")
}

func progressBar(frac float64, width int) string {
	frac = math.Max(0, math.Min(1, frac))
	n := int(frac * float64(width))
	return color(strings.Repeat("█", n), cGreen) + color(strings.Repeat("░", width-n), cDim)
}

func liveLine(s string) {
	if stdoutTTY {
		fmt.Print("\r" + eraseLine + s)
	}
}

func endLive() {
	if stdoutTTY {
		fmt.Print("\r" + eraseLine)
	}
}

func restoreTerminal() {
	if stdoutTTY {
		fmt.Print(cursorShow)
	}
}

var spinFrames = []rune("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")

// withSpinner runs fn while animating a spinner and returns its result.
func withSpinner[T any](msg string, fn func() (T, error)) (T, error) {
	if !stdoutTTY {
		return fn()
	}
	var res T
	var ferr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		res, ferr = fn()
	}()
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	fmt.Print(cursorHide)
	defer fmt.Print(cursorShow)
	for i := 0; ; i++ {
		select {
		case <-done:
			endLive()
			return res, ferr
		case <-t.C:
			liveLine(fmt.Sprintf("  %s %s", color(string(spinFrames[i%len(spinFrames)]), cCyan), color(msg, cDim)))
		}
	}
}

// progressTracker renders a live progress line for long jobs (files, bytes).
type progressTracker struct {
	label       string
	total, done atomic.Int64
	items       atomic.Int64
	itemsTotal  int64
	start       time.Time
	stop, fin   chan struct{}
	show        bool
}

func startProgress(label string, totalBytes, totalItems int64, show bool) *progressTracker {
	p := &progressTracker{label: label, itemsTotal: totalItems, start: time.Now(),
		stop: make(chan struct{}), fin: make(chan struct{}), show: show && stdoutTTY}
	p.total.Store(totalBytes)
	if p.show {
		fmt.Print(cursorHide)
	}
	go func() {
		defer close(p.fin)
		t := time.NewTicker(150 * time.Millisecond)
		defer t.Stop()
		for i := 0; ; i++ {
			select {
			case <-p.stop:
				return
			case <-t.C:
				if p.show {
					p.render(i)
				}
			}
		}
	}()
	return p
}

func (p *progressTracker) render(i int) {
	done, total := p.done.Load(), p.total.Load()
	el := time.Since(p.start).Seconds()
	frac := 0.0
	if total > 0 {
		frac = float64(done) / float64(total)
	} else if p.itemsTotal > 0 {
		frac = float64(p.items.Load()) / float64(p.itemsTotal)
	}
	sep := color(" │ ", cDim)
	line := fmt.Sprintf("  %s %s %s", color(string(spinFrames[i%len(spinFrames)]), cCyan),
		progressBar(frac, 22), color(fmt.Sprintf("%5.1f%%", frac*100), cWhite))
	if p.itemsTotal > 0 {
		line += sep + color(fmt.Sprintf("%d/%d %s", p.items.Load(), p.itemsTotal, p.label), cWhite)
	} else if p.label != "" {
		line += sep + color(p.label, cWhite)
	}
	if done > 0 {
		line += sep + color(humanBytes(float64(done)), cWhite)
		if el > 0 {
			line += sep + color(humanBytes(float64(done)/el)+"/s", cGreen+cBold)
		}
	}
	liveLine(line)
}

func (p *progressTracker) Stop() time.Duration {
	select {
	case <-p.stop:
	default:
		close(p.stop)
	}
	<-p.fin
	if p.show {
		endLive()
		fmt.Print(cursorShow)
	}
	return time.Since(p.start)
}

func table(headers []string, rows [][]string, colColors []string) {
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = visLen(h)
	}
	for _, row := range rows {
		for i, cell := range row {
			if i < len(widths) {
				widths[i] = max(widths[i], visLen(cell))
			}
		}
	}
	hdr := make([]string, len(headers))
	sep := make([]string, len(headers))
	for i, h := range headers {
		hdr[i] = color(padRight(h, widths[i]), cCyan+cBold)
		sep[i] = strings.Repeat("─", widths[i])
	}
	fmt.Println("  " + strings.Join(hdr, " │ "))
	fmt.Println(color("  "+strings.Join(sep, "─┼─"), cDim))
	for _, row := range rows {
		cells := make([]string, len(headers))
		for i := range headers {
			v := ""
			if i < len(row) {
				v = row[i]
			}
			clr := cWhite
			if i < len(colColors) && colColors[i] != "" {
				clr = colColors[i]
			}
			if strings.Contains(v, "\033[") {
				cells[i] = padRight(v, widths[i])
			} else {
				cells[i] = color(v, clr) + strings.Repeat(" ", max(0, widths[i]-visLen(v)))
			}
		}
		fmt.Println("  " + strings.Join(cells, color(" │ ", cDim)))
	}
}
