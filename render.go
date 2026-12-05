package main

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// ═══════════════════════════════════════════════════════════════
// RENDERING
// ═══════════════════════════════════════════════════════════════

func classColor(n *node) string {
	switch n.Class {
	case classContext:
		return cMagenta + cBold
	case classApplication:
		return cYellow + cBold
	case classPrivate:
		return cOrange + cBold
	}
	if n.Constructed {
		return cCyan + cBold
	}
	return cCyan
}

func treeLines(nodes []*node, colored bool) []string {
	var out []string
	var walk func(n *node, prefix string, last bool, top bool)
	walk = func(n *node, prefix string, last bool, top bool) {
		branch, next := "", ""
		if !top {
			if last {
				branch, next = "└─ ", "   "
			} else {
				branch, next = "├─ ", "│  "
			}
		}
		lbl := n.shortLabel()
		if n.Encapsulated {
			lbl += " ⤷"
		}
		meta := fmt.Sprintf("(%d)", n.Length)
		if len(n.Children) > 0 {
			meta = fmt.Sprintf("(%d elem, %d bytes)", len(n.Children), n.Length)
		}
		val := ""
		if n.Interp != "" && (len(n.Children) == 0) {
			val = trunc(n.Interp, CFG.ValueWidth)
		}
		issues := ""
		if len(n.Issues) > 0 {
			issues = " [!" + strconv.Itoa(len(n.Issues)) + "]"
		}
		if colored {
			out = append(out, fmt.Sprintf("  %s %s%s %s %s%s", color(fmt.Sprintf("%05x", n.Offset), cDim), color(prefix+branch, cDim),
				color(lbl, classColor(n)), color(meta, cDim), color(val, cWhite), color(issues, cOrange+cBold)))
		} else {
			out = append(out, strings.TrimRight(fmt.Sprintf("  %05x %s%s %s %s%s", n.Offset, prefix+branch, lbl, meta, val, issues), " "))
		}
		for i, c := range n.Children {
			walk(c, prefix+next, i == len(n.Children)-1, false)
		}
	}
	for _, n := range nodes {
		walk(n, "", true, true)
	}
	return out
}

// asn1parseLines mimics `openssl asn1parse -i` output.
func asn1parseLines(nodes []*node) []string {
	var out []string
	var walk func(n *node)
	walk = func(n *node) {
		kind := "prim"
		if n.Constructed {
			kind = "cons"
		}
		lbl := n.label()
		if n.Class == classContext {
			lbl = fmt.Sprintf("cont [ %d ]", n.Tag)
		}
		val := ""
		if len(n.Children) == 0 && n.Interp != "" {
			val = ":" + trunc(n.Interp, 80)
		}
		l := strconv.Itoa(n.Length)
		if n.Indefinite {
			l = "inf"
		}
		out = append(out, fmt.Sprintf("%5d:d=%-2d hl=%d l=%4s %s: %s%s%s", n.Offset, n.Depth, n.HeaderLen, l, kind,
			strings.Repeat(" ", n.Depth), lbl, val))
		for _, c := range n.Children {
			walk(c)
		}
	}
	for _, n := range nodes {
		walk(n)
	}
	return out
}

type jsonNode struct {
	Offset       int         `json:"offset"`
	Class        string      `json:"class"`
	Tag          int         `json:"tag"`
	Type         string      `json:"type"`
	Constructed  bool        `json:"constructed"`
	Length       int         `json:"length"`
	Value        string      `json:"value,omitempty"`
	Hex          string      `json:"hex,omitempty"`
	Encapsulated bool        `json:"encapsulated,omitempty"`
	Issues       []string    `json:"issues,omitempty"`
	Children     []*jsonNode `json:"children,omitempty"`
}

func toJSONTree(nodes []*node) []*jsonNode {
	var out []*jsonNode
	for _, n := range nodes {
		j := &jsonNode{Offset: n.Offset, Class: map[int]string{0: "universal", 1: "application", 2: "context", 3: "private"}[n.Class],
			Tag: n.Tag, Type: n.label(), Constructed: n.Constructed, Length: n.Length, Value: n.Interp,
			Encapsulated: n.Encapsulated, Issues: n.Issues, Children: toJSONTree(n.Children)}
		if len(n.Children) == 0 && len(n.Content) <= 4096 {
			j.Hex = hex.EncodeToString(n.Content)
		}
		out = append(out, j)
	}
	return out
}

func walkNodes(nodes []*node, fn func(*node)) {
	for _, n := range nodes {
		fn(n)
		walkNodes(n.Children, fn)
	}
}
