package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	MaxDepth    int    `json:"max_depth"`
	Encapsulate bool   `json:"decode_encapsulated"`
	ValueWidth  int    `json:"value_width"`
	SaveDir     string `json:"save_dir"`
	Clipboard   bool   `json:"clipboard"`
	MaxHistory  int    `json:"max_history"`
	UTC         bool   `json:"utc_timestamps"`
}

func defaultConfig() Config {
	return Config{MaxDepth: 48, Encapsulate: true, ValueWidth: 60,
		SaveDir: filepath.Join(homeDir, "Documents"), Clipboard: true, MaxHistory: 500}
}

func (c *Config) sanitize() {
	c.MaxDepth = max(4, min(c.MaxDepth, 200))
	c.ValueWidth = max(20, min(c.ValueWidth, 400))
}

func toolSettings() []setting {
	return []setting{
		{"Decode encapsulated DER", func() string { return onOff(CFG.Encapsulate) }, func() { CFG.Encapsulate = !CFG.Encapsulate }},
		{"Maximum nesting depth", func() string { return strconv.Itoa(CFG.MaxDepth) }, func() {
			CFG.MaxDepth = askInt("Maximum nesting depth", CFG.MaxDepth, 4, 200)
		}},
		{"Value preview width", func() string { return strconv.Itoa(CFG.ValueWidth) }, func() {
			CFG.ValueWidth = askInt("Value preview width", CFG.ValueWidth, 20, 400)
		}},
	}
}

func loadConfig() {
	CFG = defaultConfig()
	if data, err := os.ReadFile(configFile); err == nil {
		_ = json.Unmarshal(data, &CFG)
	}
	CFG.sanitize()
	if CFG.MaxHistory < 10 {
		CFG.MaxHistory = 500
	}
	if strings.TrimSpace(CFG.SaveDir) == "" {
		CFG.SaveDir = filepath.Join(homeDir, "Documents")
	}
}

func saveConfig() error {
	data, _ := json.MarshalIndent(CFG, "", "  ")
	return os.WriteFile(configFile, data, 0o600)
}

type HistoryEntry struct {
	Timestamp string `json:"timestamp"`
	Operation string `json:"operation"`
	Target    string `json:"target"`
	Result    string `json:"result"`
}

func readHistory() []HistoryEntry {
	var h []HistoryEntry
	if data, err := os.ReadFile(historyFile); err == nil {
		_ = json.Unmarshal(data, &h)
	}
	return h
}

func logResult(op, target, result string) {
	h := append(readHistory(), HistoryEntry{Timestamp: stamp(), Operation: op,
		Target: trunc(stripANSI(target), 200), Result: trunc(stripANSI(result), 200)})
	if len(h) > CFG.MaxHistory {
		h = h[len(h)-CFG.MaxHistory:]
	}
	if data, err := json.MarshalIndent(h, "", "  "); err == nil {
		_ = os.WriteFile(historyFile, data, 0o600)
	}
}

func showHistory(ctx context.Context) {
	printHeader("Operation History")
	h := readHistory()
	if len(h) == 0 {
		infoMsg("History is empty.")
		return
	}
	fmt.Println()
	f := strings.ToLower(ask("Filter by keyword (Enter to skip)"))
	if f != "" {
		var out []HistoryEntry
		for _, e := range h {
			if strings.Contains(strings.ToLower(e.Operation+" "+e.Target+" "+e.Result), f) {
				out = append(out, e)
			}
		}
		h = out
	}
	if len(h) == 0 {
		warnMsg("No matching records.")
		return
	}
	section(fmt.Sprintf("Records — %d total (last 40 shown)", len(h)))
	start := max(0, len(h)-40)
	var rows [][]string
	for i, e := range h[start:] {
		rows = append(rows, []string{strconv.Itoa(i + 1), e.Timestamp, trunc(e.Operation, 22), trunc(e.Target, 24), trunc(e.Result, 24)})
	}
	table([]string{"#", "Timestamp", "Operation", "Target", "Result"}, rows, []string{cDim, cWhite, cCyan, cDim, cGreen})
	fmt.Println()
	fmt.Print(color("  [»] Clear history? [y/N]: ", cRed))
	if strings.ToLower(strings.TrimSpace(readLine(ctx))) == "y" {
		if err := os.WriteFile(historyFile, []byte("[]"), 0o600); err != nil {
			errMsg("Could not clear: " + err.Error())
		} else {
			okMsg("History cleared.")
		}
	}
}

// ═══════════════════════════════════════════════════════════════
// SETTINGS (tool items + common items)
// ═══════════════════════════════════════════════════════════════

type setting struct {
	label string
	value func() string
	edit  func()
}

func onOff(b bool) string {
	if b {
		return color("on", cGreen)
	}
	return color("off", cRed)
}

func moduleSettings(ctx context.Context) {
	for {
		printHeader("Settings")
		section("Current values  —  " + configFile)
		items := append(toolSettings(), []setting{
			{"Save directory", func() string { return CFG.SaveDir }, func() {
				d := cleanPath(askDefault("Save directory", CFG.SaveDir))
				if err := os.MkdirAll(d, 0o755); err != nil {
					errMsg("Cannot create directory: " + err.Error())
					return
				}
				abs, _ := filepath.Abs(d)
				CFG.SaveDir = abs
				infoMsg("Resolved: " + abs)
			}},
			{"Clipboard prompt", func() string { return onOff(CFG.Clipboard) }, func() { CFG.Clipboard = !CFG.Clipboard }},
			{"Max history entries", func() string { return strconv.Itoa(CFG.MaxHistory) }, func() {
				CFG.MaxHistory = askInt("Max history entries", CFG.MaxHistory, 10, 100000)
			}},
			{"UTC timestamps", func() string { return onOff(CFG.UTC) }, func() { CFG.UTC = !CFG.UTC }},
		}...)
		keys := "123456789ABCDEFGIJKLMNOPQTUVWYZ"
		for i, it := range items {
			fmt.Printf("  %s  %s %s\n", color("["+string(keys[i])+"]", cGreen), color(padRight(it.label, 24), cWhite), color(trunc(stripANSI(it.value()), 44), cCyan))
		}
		fmt.Printf("  %s  %s\n", color("[R]", cOrange), color("Reset to defaults", cWhite))
		fmt.Printf("  %s  %s\n", color("[0]", cRed), color("Back", cWhite))
		fmt.Println()
		ch := strings.ToUpper(ask("Setting to change"))
		if ch == "0" || ch == "" {
			return
		}
		changed := false
		if ch == "R" {
			if askYN("Reset every setting to its default?", false) {
				CFG = defaultConfig()
				changed = true
			}
		} else if i := strings.Index(keys, ch); i >= 0 && len(ch) == 1 && i < len(items) {
			items[i].edit()
			changed = true
		} else {
			errMsg("Invalid choice.")
		}
		if changed {
			CFG.sanitize()
			if err := saveConfig(); err != nil {
				errMsg("Could not save settings: " + err.Error())
			} else {
				okMsg("Saved.")
			}
		}
		time.Sleep(600 * time.Millisecond)
		clearScreen()
	}
}
