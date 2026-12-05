package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"
)

// ═══════════════════════════════════════════════════════════════
// ENGINES — DECODE / LINT / STRPARSE / DER
// ═══════════════════════════════════════════════════════════════

var lastTree struct {
	in    *input
	nodes []*node
	src   string
}

func identifyStructure(nodes []*node) string {
	if len(nodes) == 0 {
		return ""
	}
	oids := map[string]bool{}
	walkNodes(nodes, func(n *node) {
		if n.Class == 0 && n.Tag == 6 {
			oids[decodeOID(n.Content)] = true
		}
	})
	root := nodes[0]
	switch {
	case oids["1.2.840.113549.1.7.2"]:
		return "PKCS#7 / CMS SignedData"
	case oids["1.2.840.113549.1.7.3"]:
		return "PKCS#7 / CMS EnvelopedData"
	case oids["1.2.840.113549.1.12.10.1.2"] || oids["1.2.840.113549.1.7.6"] && oids["1.2.840.113549.1.12.10.1.3"]:
		return "PKCS#12 key store"
	case oids["1.2.840.113549.1.5.13"]:
		return "Encrypted private key (PKCS#8 / PBES2)"
	}
	if root.Tag == 16 && len(root.Children) == 3 && len(root.Children[0].Children) >= 6 {
		if len(root.Children[0].Children) > 0 && root.Children[0].Children[0].Class == classContext {
			return "X.509 certificate"
		}
		if oids["1.2.840.113549.1.9.14"] || root.Children[0].Children[0].Tag == 2 && len(root.Children[0].Children) == 4 {
			return "PKCS#10 certificate request"
		}
		return "X.509 certificate or CRL"
	}
	if root.Tag == 16 && len(root.Children) == 3 && len(root.Children[0].Children) == 4 && root.Children[0].Children[0].Tag == 2 {
		return "PKCS#10 certificate request"
	}
	if root.Tag == 16 && len(root.Children) == 2 && root.Children[1].Tag == 3 {
		return "SubjectPublicKeyInfo (public key)"
	}
	if root.Tag == 16 && len(root.Children) >= 3 && root.Children[0].Tag == 2 && root.Children[2].Tag == 4 {
		return "PKCS#8 private key"
	}
	if root.Tag == 16 && len(root.Children) == 9 && root.Children[0].Tag == 2 {
		return "PKCS#1 RSA private key"
	}
	if oids["1.2.840.10045.2.1"] && root.Tag == 16 && len(root.Children) >= 2 && root.Children[1].Tag == 4 {
		return "SEC1 EC private key"
	}
	return ""
}

func runDecode(in *input, src string, asn1parse bool) (*Report, []*node, error) {
	nodes, err := parseAll(in.Data, CFG.Encapsulate)
	r := newReport("ASN.1 Decode", src)
	r.Add("Input", fmt.Sprintf("%s · %s bytes", in.Kind, groupDigits(int64(len(in.Data)))))
	if in.PEMType != "" {
		r.Add("PEM block", fmt.Sprintf("%s (1 of %d)", in.PEMType, len(in.Blocks)))
	}
	if err != nil && len(nodes) == 0 {
		return nil, nil, fmt.Errorf("not valid BER/DER: %v", err)
	}
	count, maxD, encaps := 0, 0, 0
	issues := 0
	walkNodes(nodes, func(n *node) {
		count++
		maxD = max(maxD, n.Depth)
		if n.Encapsulated {
			encaps++
		}
		issues += len(n.Issues)
	})
	if s := identifyStructure(nodes); s != "" {
		r.AddHL("Looks like", s)
	}
	r.Add("Elements", fmt.Sprintf("%s · depth %d · %d encapsulated", groupDigits(int64(count)), maxD, encaps))
	enc := "DER (canonical)"
	if issues > 0 {
		enc = fmt.Sprintf("BER / non-canonical — %d issue(s)", issues)
	}
	r.Add("Encoding", enc)
	if err != nil {
		r.AddFinding(Finding{ID: "ASN-TRUNC", Severity: SevHigh, Title: "Decoding stopped: " + err.Error(), Subject: src,
			Description: "The data after this point is truncated or corrupt."})
	}
	lintFindings(r, nodes, src)
	var lines []string
	if asn1parse {
		lines = asn1parseLines(nodes)
	} else {
		lines = treeLines(nodes, false)
	}
	r.Body = strings.Join(lines, "\n")
	lastTree.in, lastTree.nodes, lastTree.src = in, nodes, src
	return r, nodes, nil
}

func lintFindings(r *Report, nodes []*node, src string) {
	walkNodes(nodes, func(n *node) {
		for _, is := range n.Issues {
			sev := SevLow
			if strings.Contains(is, "must") || strings.Contains(is, "invalid") || strings.Contains(is, "not valid") {
				sev = SevMedium
			}
			r.AddFinding(Finding{ID: "ASN-DER", Severity: sev, Title: is, Subject: fmt.Sprintf("offset %d (0x%x) %s", n.Offset, n.Offset, n.label()),
				Evidence: hex.EncodeToString(n.Raw[:min(len(n.Raw), 24)]), CWE: "CWE-1286",
				Remediation: "Re-encode in canonical DER (menu: Canonical DER) — signature checks fail on non-DER data."})
		}
	})
}

func printTree(nodes []*node, asn1parse bool) {
	section("Structure")
	var lines []string
	if asn1parse {
		lines = asn1parseLines(nodes)
	} else {
		lines = treeLines(nodes, true)
	}
	for i, l := range lines {
		if i >= 400 {
			hintMsg(fmt.Sprintf("%d more lines — save the report for the full tree.", len(lines)-400))
			break
		}
		fmt.Println(l)
	}
}

func findAt(nodes []*node, off int) *node {
	var found *node
	walkNodes(nodes, func(n *node) {
		if n.Offset == off && found == nil {
			found = n
		}
	})
	return found
}

func runStrparse(in *input, src string, off int) (*Report, []byte, error) {
	nodes, err := parseAll(in.Data, CFG.Encapsulate)
	if err != nil && len(nodes) == 0 {
		return nil, nil, err
	}
	n := findAt(nodes, off)
	if n == nil {
		var offs []string
		walkNodes(nodes, func(x *node) {
			if len(offs) < 12 {
				offs = append(offs, strconv.Itoa(x.Offset))
			}
		})
		return nil, nil, fmt.Errorf("no element starts at offset %d (valid offsets include %s …)", off, strings.Join(offs, ", "))
	}
	data := n.Raw
	target := n.Content
	if n.Tag == 3 && n.Class == 0 && len(target) > 0 {
		target = target[1:]
	}
	r := newReport("strparse", fmt.Sprintf("%s @ %d", src, off))
	r.Add("Element", fmt.Sprintf("%s (%d bytes)", n.label(), n.Length))
	if sub, err := parseAll(target, CFG.Encapsulate); err == nil && !n.Constructed && (n.Tag == 3 || n.Tag == 4) {
		r.AddHL("Decoded content", "inner DER structure")
		r.Body = strings.Join(treeLines(sub, false), "\n")
		data = target
	} else {
		r.Body = strings.Join(treeLines([]*node{n}, false), "\n")
	}
	r.Copy = hex.EncodeToString(data)
	return r, data, nil
}

// canonical re-encodes a node as DER: definite lengths, minimal headers,
// flattened constructed strings, sorted SETs, normalised BOOLEAN/INTEGER.
func canonical(n *node) []byte {
	var content []byte
	stringTypes := map[int]bool{3: true, 4: true, 12: true, 18: true, 19: true, 20: true, 22: true, 26: true, 30: true}
	constructed := n.Constructed
	switch {
	case n.Class == 0 && stringTypes[n.Tag] && n.Constructed:
		for i, c := range n.Children {
			cc := c.Content
			if n.Tag == 3 && len(cc) > 0 {
				if i < len(n.Children)-1 {
					cc = cc[1:]
				} else {
					content = append([]byte{cc[0]}, content...)
					cc = cc[1:]
				}
			}
			content = append(content, cc...)
		}
		constructed = false
	case len(n.Children) > 0 && n.Constructed:
		parts := make([][]byte, len(n.Children))
		for i, c := range n.Children {
			parts[i] = canonical(c)
		}
		if n.Class == 0 && n.Tag == 17 {
			sort.Slice(parts, func(i, j int) bool { return bytes.Compare(parts[i], parts[j]) < 0 })
		}
		for _, p := range parts {
			content = append(content, p...)
		}
	case n.Encapsulated:
		var inner []byte
		for _, c := range n.Children {
			inner = append(inner, canonical(c)...)
		}
		if n.Tag == 3 {
			inner = append([]byte{0}, inner...)
		}
		content = inner
	default:
		content = append([]byte(nil), n.Content...)
		if n.Class == 0 {
			switch n.Tag {
			case 1:
				if len(content) == 1 && content[0] != 0 {
					content[0] = 0xff
				}
			case 2, 10:
				for len(content) > 1 && ((content[0] == 0 && content[1]&0x80 == 0) || (content[0] == 0xff && content[1]&0x80 != 0)) {
					content = content[1:]
				}
			case 3: // DER: unused padding bits must be zero
				if len(content) > 1 && content[0] > 0 && content[0] < 8 {
					content[len(content)-1] &^= 1<<content[0] - 1
				}
			}
		}
	}
	return encodeTLV(n.Class, constructed, n.Tag, content)
}

func encodeTLV(class int, constructed bool, tag int, content []byte) []byte {
	first := byte(class<<6) & 0xc0
	if constructed {
		first |= 0x20
	}
	var out []byte
	if tag < 31 {
		out = append(out, first|byte(tag))
	} else {
		out = append(out, first|0x1f)
		out = append(out, base128(big.NewInt(int64(tag)))...)
	}
	out = append(out, encodeLength(len(content))...)
	return append(out, content...)
}

func encodeLength(l int) []byte {
	if l < 0x80 {
		return []byte{byte(l)}
	}
	var tmp []byte
	for l > 0 {
		tmp = append([]byte{byte(l)}, tmp...)
		l >>= 8
	}
	return append([]byte{0x80 | byte(len(tmp))}, tmp...)
}

func runCanonical(in *input, src string) (*Report, []byte, error) {
	nodes, err := parseAll(in.Data, CFG.Encapsulate)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot re-encode broken input: %v", err)
	}
	before := 0
	walkNodes(nodes, func(n *node) { before += len(n.Issues) })
	var out []byte
	for _, n := range nodes {
		out = append(out, canonical(n)...)
	}
	after := 0
	if again, err := parseAll(out, CFG.Encapsulate); err == nil {
		walkNodes(again, func(n *node) { after += len(n.Issues) })
	}
	r := newReport("Canonical DER", src)
	r.Add("Input", fmt.Sprintf("%s bytes · %d issue(s)", groupDigits(int64(len(in.Data))), before))
	r.AddHL("Output", fmt.Sprintf("%s bytes · %d issue(s)", groupDigits(int64(len(out))), after))
	if bytes.Equal(out, in.Data) {
		r.Add("Changed", "no — input was already canonical DER")
	} else {
		r.Add("Changed", "yes")
		s1, s2 := sha256.Sum256(in.Data), sha256.Sum256(out)
		r.Add("SHA-256 before", hex.EncodeToString(s1[:]))
		r.Add("SHA-256 after", hex.EncodeToString(s2[:]))
	}
	if after > 0 {
		r.Note("Some issues remain (e.g. PrintableString characters) — those need the source data fixed, not just re-encoding.")
	}
	r.Copy = hex.EncodeToString(out)
	return r, out, nil
}
