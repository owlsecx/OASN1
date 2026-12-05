package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// ═══════════════════════════════════════════════════════════════
// ASN.1 MODEL & PARSER
// ═══════════════════════════════════════════════════════════════

const (
	classUniversal   = 0
	classApplication = 1
	classContext     = 2
	classPrivate     = 3
)

var universalTagNames = map[int]string{
	0: "EOC", 1: "BOOLEAN", 2: "INTEGER", 3: "BIT STRING", 4: "OCTET STRING", 5: "NULL", 6: "OBJECT IDENTIFIER",
	7: "ObjectDescriptor", 8: "EXTERNAL", 9: "REAL", 10: "ENUMERATED", 11: "EMBEDDED PDV", 12: "UTF8String",
	13: "RELATIVE-OID", 14: "TIME", 16: "SEQUENCE", 17: "SET", 18: "NumericString", 19: "PrintableString",
	20: "T61String", 21: "VideotexString", 22: "IA5String", 23: "UTCTime", 24: "GeneralizedTime",
	25: "GraphicString", 26: "VisibleString", 27: "GeneralString", 28: "UniversalString", 29: "CHARACTER STRING",
	30: "BMPString", 31: "DATE", 32: "TIME-OF-DAY", 33: "DATE-TIME", 34: "DURATION",
}

type node struct {
	Offset, HeaderLen, Length int
	Class                     int
	Constructed               bool
	Tag                       int
	Indefinite                bool
	Raw                       []byte // header + content
	Content                   []byte
	Children                  []*node
	Encapsulated              bool
	Interp                    string
	Issues                    []string
	Depth                     int
}

func (n *node) label() string {
	if n.Class == classUniversal {
		if name, ok := universalTagNames[n.Tag]; ok {
			return name
		}
		return fmt.Sprintf("UNIVERSAL %d", n.Tag)
	}
	return fmt.Sprintf("[%s %d]", map[int]string{1: "APPLICATION", 2: "", 3: "PRIVATE"}[n.Class], n.Tag)
}

func (n *node) shortLabel() string {
	l := n.label()
	if n.Class == classContext {
		l = fmt.Sprintf("[%d]", n.Tag)
	}
	return l
}

type parseError struct {
	Offset int
	Msg    string
}

func (e parseError) Error() string {
	return fmt.Sprintf("offset %d (0x%x): %s", e.Offset, e.Offset, e.Msg)
}

type parser struct {
	data   []byte
	nodes  int
	encaps bool
}

func (p *parser) parse(pos, depth int) (*node, int, error) {
	if depth > CFG.MaxDepth {
		return nil, pos, parseError{pos, fmt.Sprintf("nesting deeper than %d levels", CFG.MaxDepth)}
	}
	p.nodes++
	if p.nodes > 500000 {
		return nil, pos, parseError{pos, "too many elements (limit 500,000)"}
	}
	data := p.data
	start := pos
	if pos >= len(data) {
		return nil, pos, parseError{pos, "unexpected end of data"}
	}
	first := data[pos]
	pos++
	n := &node{Offset: start, Depth: depth, Class: int(first >> 6), Constructed: first&0x20 != 0, Tag: int(first & 0x1f)}
	if n.Tag == 0x1f {
		n.Tag = 0
		k := 0
		for {
			if pos >= len(data) {
				return nil, pos, parseError{pos, "truncated high-tag-number form"}
			}
			b := data[pos]
			pos++
			if k == 0 && b == 0x80 {
				n.Issues = append(n.Issues, "tag number has a leading 0x80 octet (non-minimal)")
			}
			k++
			if k > 4 {
				return nil, pos, parseError{pos, "tag number too large"}
			}
			n.Tag = n.Tag<<7 | int(b&0x7f)
			if b&0x80 == 0 {
				break
			}
		}
		if n.Tag < 31 {
			n.Issues = append(n.Issues, fmt.Sprintf("tag %d uses the high-tag-number form (DER needs the short form)", n.Tag))
		}
	}
	if pos >= len(data) {
		return nil, pos, parseError{pos, "missing length octet"}
	}
	lb := data[pos]
	pos++
	length := 0
	switch {
	case lb == 0x80:
		n.Indefinite = true
		if !n.Constructed {
			return nil, pos, parseError{start, "indefinite length on a primitive element"}
		}
		n.Issues = append(n.Issues, "indefinite length (BER only, not DER)")
	case lb == 0xff:
		return nil, pos, parseError{pos - 1, "reserved length octet 0xFF"}
	case lb&0x80 == 0:
		length = int(lb)
	default:
		nb := int(lb & 0x7f)
		if nb > 4 {
			return nil, pos, parseError{pos, fmt.Sprintf("length uses %d octets (too large)", nb)}
		}
		if pos+nb > len(data) {
			return nil, pos, parseError{pos, "truncated long-form length"}
		}
		if data[pos] == 0 {
			n.Issues = append(n.Issues, "length has leading zero octets (non-minimal)")
		}
		for i := 0; i < nb; i++ {
			length = length<<8 | int(data[pos])
			pos++
		}
		if length < 0x80 {
			n.Issues = append(n.Issues, fmt.Sprintf("length %d encoded in long form (DER needs the short form)", length))
		}
	}
	n.HeaderLen = pos - start
	if n.Indefinite {
		for {
			if pos+1 < len(data) && data[pos] == 0 && data[pos+1] == 0 {
				pos += 2
				break
			}
			if pos >= len(data) {
				return nil, pos, parseError{start, "indefinite-length element is not terminated (missing 00 00)"}
			}
			c, next, err := p.parse(pos, depth+1)
			if err != nil {
				return nil, pos, err
			}
			n.Children = append(n.Children, c)
			pos = next
		}
		n.Length = pos - start - n.HeaderLen - 2
		n.Content = data[start+n.HeaderLen : pos-2]
		n.Raw = data[start:pos]
		n.check()
		return n, pos, nil
	}
	end := pos + length
	if end > len(data) || end < pos {
		return nil, pos, parseError{start, fmt.Sprintf("length %d runs past the end of the data (%d bytes left)", length, len(data)-pos)}
	}
	n.Length = length
	n.Content = data[pos:end]
	n.Raw = data[start:end]
	if n.Constructed {
		cp := pos
		for cp < end {
			c, next, err := p.parse(cp, depth+1)
			if err != nil {
				return nil, cp, err
			}
			if next > end {
				return nil, cp, parseError{cp, "child element overruns its parent"}
			}
			n.Children = append(n.Children, c)
			cp = next
		}
	} else {
		n.interpret()
		if p.encaps {
			p.tryEncapsulated(n, depth)
		}
	}
	n.check()
	return n, end, nil
}

// tryEncapsulated decodes DER hidden in OCTET/BIT STRING content when it parses exactly.
func (p *parser) tryEncapsulated(n *node, depth int) {
	if n.Class != classUniversal || (n.Tag != 3 && n.Tag != 4) {
		return
	}
	content := n.Content
	base := n.Offset + n.HeaderLen
	if n.Tag == 3 {
		if len(content) < 3 || content[0] != 0 {
			return
		}
		content, base = content[1:], base+1
	}
	if len(content) < 2 {
		return
	}
	first := content[0]
	if first&0xc0 != 0 && first&0xc0 != 0x80 { // only universal or context-specific starts
		return
	}
	if first == 0 || first == 0x05 && len(content) != 2 {
		return
	}
	sub := &parser{data: p.data, nodes: p.nodes, encaps: p.encaps}
	var kids []*node
	pos := base
	end := base + len(content)
	for pos < end {
		c, next, err := sub.parse(pos, depth+1)
		if err != nil || next > end {
			return
		}
		kids = append(kids, c)
		pos = next
	}
	if len(kids) == 0 || len(kids) > 64 {
		return
	}
	// a lone tiny primitive is more likely to be raw bytes than DER
	if len(kids) == 1 && !kids[0].Constructed && len(content) < 4 {
		return
	}
	p.nodes = sub.nodes
	n.Children = kids
	n.Encapsulated = true
}

func parseAll(data []byte, encaps bool) ([]*node, error) {
	p := &parser{data: data, encaps: encaps}
	var nodes []*node
	pos := 0
	for pos < len(data) {
		n, next, err := p.parse(pos, 0)
		if err != nil {
			return nodes, err
		}
		nodes = append(nodes, n)
		pos = next
	}
	if len(nodes) == 0 {
		return nil, errors.New("no data")
	}
	return nodes, nil
}

var printableRe = regexp.MustCompile(`^[A-Za-z0-9 '()+,\-./:=?]*$`)

// check records DER conformance problems for a single element.
func (n *node) check() {
	if n.Class != classUniversal {
		return
	}
	c := n.Content
	stringTypes := map[int]bool{3: true, 4: true, 12: true, 18: true, 19: true, 20: true, 21: true, 22: true, 25: true, 26: true, 27: true, 28: true, 30: true}
	if n.Constructed && stringTypes[n.Tag] && !n.Encapsulated {
		n.Issues = append(n.Issues, "constructed string encoding (DER requires primitive)")
		return
	}
	if !n.Constructed && (n.Tag == 16 || n.Tag == 17) {
		n.Issues = append(n.Issues, "SEQUENCE/SET must be constructed")
	}
	switch n.Tag {
	case 1:
		if len(c) != 1 {
			n.Issues = append(n.Issues, "BOOLEAN must be exactly one octet")
		} else if c[0] != 0 && c[0] != 0xff {
			n.Issues = append(n.Issues, fmt.Sprintf("BOOLEAN TRUE encoded as 0x%02X (DER requires 0xFF)", c[0]))
		}
	case 2, 10:
		if len(c) == 0 {
			n.Issues = append(n.Issues, "INTEGER has no content octets")
		} else if len(c) > 1 && ((c[0] == 0 && c[1]&0x80 == 0) || (c[0] == 0xff && c[1]&0x80 != 0)) {
			n.Issues = append(n.Issues, "INTEGER has a redundant leading octet (non-minimal)")
		}
	case 3:
		if len(c) == 0 {
			n.Issues = append(n.Issues, "BIT STRING has no unused-bits octet")
		} else if c[0] > 7 {
			n.Issues = append(n.Issues, fmt.Sprintf("BIT STRING unused-bits value %d is > 7", c[0]))
		} else if c[0] > 0 && len(c) == 1 {
			n.Issues = append(n.Issues, "empty BIT STRING must declare 0 unused bits")
		} else if c[0] > 0 && c[len(c)-1]&(1<<c[0]-1) != 0 {
			n.Issues = append(n.Issues, "BIT STRING padding bits are not zero (DER)")
		}
	case 5:
		if len(c) != 0 {
			n.Issues = append(n.Issues, "NULL must have no content")
		}
	case 6, 13:
		if len(c) == 0 {
			n.Issues = append(n.Issues, "OBJECT IDENTIFIER is empty")
		} else if c[len(c)-1]&0x80 != 0 {
			n.Issues = append(n.Issues, "OBJECT IDENTIFIER ends inside a sub-identifier")
		} else {
			for i, b := range c {
				if b == 0x80 && (i == 0 || c[i-1]&0x80 == 0) {
					n.Issues = append(n.Issues, "OID sub-identifier has a leading 0x80 octet (non-minimal)")
					break
				}
			}
		}
	case 12:
		if !utf8.Valid(c) {
			n.Issues = append(n.Issues, "UTF8String is not valid UTF-8")
		}
	case 18:
		if strings.Trim(string(c), "0123456789 ") != "" {
			n.Issues = append(n.Issues, "NumericString contains characters other than digits and space")
		}
	case 19:
		if !printableRe.Match(c) {
			n.Issues = append(n.Issues, "PrintableString contains characters outside its alphabet (e.g. @, &, *, _)")
		}
	case 22:
		for _, b := range c {
			if b > 0x7f {
				n.Issues = append(n.Issues, "IA5String contains non-ASCII octets")
				break
			}
		}
	case 23:
		if !regexp.MustCompile(`^\d{12}Z$`).Match(c) {
			n.Issues = append(n.Issues, "UTCTime must be YYMMDDHHMMSSZ in DER")
		}
	case 24:
		if !regexp.MustCompile(`^\d{14}(\.\d*[1-9])?Z$`).Match(c) {
			n.Issues = append(n.Issues, "GeneralizedTime must be YYYYMMDDHHMMSS[.fff]Z without trailing zeros in DER")
		}
	case 17:
		for i := 1; i < len(n.Children); i++ {
			if bytes.Compare(n.Children[i-1].Raw, n.Children[i].Raw) > 0 {
				n.Issues = append(n.Issues, "SET elements are not in ascending DER order")
				break
			}
		}
	case 30:
		if len(c)%2 != 0 {
			n.Issues = append(n.Issues, "BMPString length is odd")
		}
	case 28:
		if len(c)%4 != 0 {
			n.Issues = append(n.Issues, "UniversalString length is not a multiple of 4")
		}
	}
}

// ── value interpretation ───────────────────────────────────────

func (n *node) interpret() {
	c := n.Content
	if n.Class != classUniversal {
		n.Interp = preview(c)
		return
	}
	switch n.Tag {
	case 1:
		if len(c) == 1 {
			n.Interp = map[bool]string{true: "TRUE", false: "FALSE"}[c[0] != 0]
		}
	case 2, 10:
		n.Interp = decodeInteger(c)
	case 3:
		n.Interp = decodeBitString(c)
	case 4:
		n.Interp = preview(c)
	case 5:
		n.Interp = ""
	case 6:
		oid := decodeOID(c)
		if name := oidName(oid); name != "" {
			n.Interp = oid + "  " + name
		} else {
			n.Interp = oid
		}
	case 13:
		n.Interp = decodeRelOID(c)
	case 12, 18, 19, 20, 21, 22, 25, 26, 27:
		n.Interp = strconv.Quote(string(c))
		n.Interp = n.Interp[1 : len(n.Interp)-1]
	case 30:
		u := make([]uint16, len(c)/2)
		for i := range u {
			u[i] = binary.BigEndian.Uint16(c[i*2:])
		}
		n.Interp = string(utf16.Decode(u))
	case 28:
		var rs []rune
		for i := 0; i+4 <= len(c); i += 4 {
			rs = append(rs, rune(binary.BigEndian.Uint32(c[i:])))
		}
		n.Interp = string(rs)
	case 23, 24:
		n.Interp = string(c)
		if t, err := parseASN1Time(string(c), n.Tag == 23); err == nil {
			n.Interp += "  (" + t.UTC().Format("2006-01-02 15:04:05 UTC") + ")"
		}
	case 9:
		n.Interp = fmt.Sprintf("REAL %s", hex.EncodeToString(c))
	default:
		n.Interp = preview(c)
	}
}

func parseASN1Time(s string, utc bool) (time.Time, error) {
	layouts := []string{"20060102150405Z0700", "20060102150405.999999999Z0700", "200601021504Z0700"}
	if utc {
		layouts = []string{"060102150405Z0700", "0601021504Z0700"}
	}
	for _, l := range layouts {
		if t, err := time.Parse(l, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, errors.New("bad time")
}

func decodeInteger(b []byte) string {
	if len(b) == 0 {
		return "0"
	}
	i := new(big.Int).SetBytes(b)
	if b[0]&0x80 != 0 {
		i.Sub(i, new(big.Int).Lsh(big.NewInt(1), uint(len(b)*8)))
	}
	if len(b) <= 8 {
		if i.IsInt64() && (i.Int64() > 9 || i.Int64() < 0) {
			return fmt.Sprintf("%s (0x%s)", i.String(), hex.EncodeToString(b))
		}
		return i.String()
	}
	return fmt.Sprintf("0x%s (%d bytes)", trunc(hex.EncodeToString(b), 64), len(b))
}

func decodeBitString(b []byte) string {
	if len(b) == 0 {
		return "(empty)"
	}
	unused := int(b[0])
	bits := (len(b)-1)*8 - unused
	if len(b) <= 3 {
		var sb strings.Builder
		for i := 0; i < bits; i++ {
			if b[1+i/8]&(0x80>>(i%8)) != 0 {
				sb.WriteByte('1')
			} else {
				sb.WriteByte('0')
			}
		}
		return fmt.Sprintf("%d bits  %s", bits, sb.String())
	}
	return fmt.Sprintf("%d bits  %s", bits, trunc(hex.EncodeToString(b[1:]), 48))
}

// decodeOID handles a first sub-identifier of any size (2.999 etc.).
func decodeOID(b []byte) string {
	var arcs []*big.Int
	v := new(big.Int)
	for _, c := range b {
		v.Lsh(v, 7)
		v.Or(v, big.NewInt(int64(c&0x7f)))
		if c&0x80 == 0 {
			arcs = append(arcs, v)
			v = new(big.Int)
		}
	}
	if len(arcs) == 0 {
		return ""
	}
	first := arcs[0]
	var a, b2 *big.Int
	switch {
	case first.Cmp(big.NewInt(40)) < 0:
		a, b2 = big.NewInt(0), first
	case first.Cmp(big.NewInt(80)) < 0:
		a, b2 = big.NewInt(1), new(big.Int).Sub(first, big.NewInt(40))
	default:
		a, b2 = big.NewInt(2), new(big.Int).Sub(first, big.NewInt(80))
	}
	parts := []string{a.String(), b2.String()}
	for _, x := range arcs[1:] {
		parts = append(parts, x.String())
	}
	return strings.Join(parts, ".")
}

func decodeRelOID(b []byte) string {
	var parts []string
	v := new(big.Int)
	for _, c := range b {
		v.Lsh(v, 7)
		v.Or(v, big.NewInt(int64(c&0x7f)))
		if c&0x80 == 0 {
			parts = append(parts, v.String())
			v = new(big.Int)
		}
	}
	return "." + strings.Join(parts, ".")
}

func encodeOIDContent(oid string) ([]byte, error) {
	parts := strings.Split(strings.TrimSpace(oid), ".")
	if len(parts) < 2 {
		return nil, errors.New("an OID needs at least two arcs")
	}
	arcs := make([]*big.Int, len(parts))
	for i, p := range parts {
		v, ok := new(big.Int).SetString(p, 10)
		if !ok || v.Sign() < 0 {
			return nil, fmt.Errorf("invalid arc %q", p)
		}
		arcs[i] = v
	}
	if arcs[0].Cmp(big.NewInt(2)) > 0 {
		return nil, errors.New("first arc must be 0, 1 or 2")
	}
	if arcs[0].Cmp(big.NewInt(2)) < 0 && arcs[1].Cmp(big.NewInt(39)) > 0 {
		return nil, errors.New("second arc must be 0–39 when the first arc is 0 or 1")
	}
	first := new(big.Int).Mul(arcs[0], big.NewInt(40))
	first.Add(first, arcs[1])
	out := base128(first)
	for _, a := range arcs[2:] {
		out = append(out, base128(a)...)
	}
	return out, nil
}

func base128(v *big.Int) []byte {
	if v.Sign() == 0 {
		return []byte{0}
	}
	var out []byte
	x := new(big.Int).Set(v)
	mask := big.NewInt(0x7f)
	for x.Sign() > 0 {
		out = append([]byte{byte(new(big.Int).And(x, mask).Int64())}, out...)
		x.Rsh(x, 7)
	}
	for i := 0; i < len(out)-1; i++ {
		out[i] |= 0x80
	}
	return out
}

func preview(b []byte) string {
	if len(b) == 0 {
		return "(empty)"
	}
	if utf8.Valid(b) && printableRatio(b) == 1 && len(b) <= 120 {
		return `"` + string(b) + `"`
	}
	return trunc(hex.EncodeToString(b), 64) + map[bool]string{true: fmt.Sprintf("  (%d bytes)", len(b)), false: ""}[len(b) > 32]
}
