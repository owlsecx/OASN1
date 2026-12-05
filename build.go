package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// ═══════════════════════════════════════════════════════════════
// BUILDER LANGUAGE
//   SEQUENCE { INTEGER 5, OID rsaEncryption, NULL, UTF8 "hi",
//              [0] { BOOLEAN true }, [1] 0a0b, OCTET 'text' … }
// ═══════════════════════════════════════════════════════════════

type tokenizer struct {
	toks []string
	pos  int
}

func tokenize(s string) ([]string, error) {
	var toks []string
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',' || c == ';':
			i++
		case c == '{' || c == '}' || c == '[' || c == ']':
			toks = append(toks, string(c))
			i++
		case c == '"' || c == '\'':
			j := i + 1
			var sb strings.Builder
			for j < len(s) && s[j] != c {
				if s[j] == '\\' && j+1 < len(s) {
					j++
				}
				sb.WriteByte(s[j])
				j++
			}
			if j >= len(s) {
				return nil, errors.New("unterminated string")
			}
			toks = append(toks, "\x00"+sb.String())
			i = j + 1
		default:
			j := i
			for j < len(s) && !strings.ContainsRune(" \t\n\r,;{}[]\"'", rune(s[j])) {
				j++
			}
			toks = append(toks, s[i:j])
			i = j
		}
	}
	return toks, nil
}

func (t *tokenizer) next() (string, bool) {
	if t.pos >= len(t.toks) {
		return "", false
	}
	t.pos++
	return t.toks[t.pos-1], true
}

func (t *tokenizer) peek() string {
	if t.pos >= len(t.toks) {
		return ""
	}
	return t.toks[t.pos]
}

func (t *tokenizer) arg(what string) (string, error) {
	a, ok := t.next()
	if !ok || a == "{" || a == "}" {
		return "", fmt.Errorf("%s needs a value", what)
	}
	return strings.TrimPrefix(a, "\x00"), nil
}

func (t *tokenizer) list() ([]byte, error) {
	elems, err := t.elements()
	if err != nil {
		return nil, err
	}
	return bytes.Join(elems, nil), nil
}

func (t *tokenizer) elements() ([][]byte, error) {
	if tok, _ := t.next(); tok != "{" {
		return nil, errors.New(`expected "{"`)
	}
	var out [][]byte
	for {
		if t.peek() == "}" {
			t.next()
			return out, nil
		}
		if t.peek() == "" {
			return nil, errors.New(`missing "}"`)
		}
		v, err := t.value()
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
}

func (t *tokenizer) value() ([]byte, error) {
	tok, ok := t.next()
	if !ok {
		return nil, errors.New("unexpected end of input")
	}
	if tok == "[" {
		numS, _ := t.next()
		if end, _ := t.next(); end != "]" {
			return nil, errors.New(`expected "]" after a context tag number`)
		}
		num, err := strconv.Atoi(numS)
		if err != nil || num < 0 {
			return nil, fmt.Errorf("invalid context tag %q", numS)
		}
		if t.peek() == "{" {
			inner, err := t.list()
			if err != nil {
				return nil, err
			}
			return encodeTLV(classContext, true, num, inner), nil
		}
		raw, err := t.arg("implicit [n]")
		if err != nil {
			return nil, err
		}
		b, err := hex.DecodeString(hexCleaner.Replace(raw))
		if err != nil {
			b = []byte(raw)
		}
		return encodeTLV(classContext, false, num, b), nil
	}
	str := func(tag int) ([]byte, error) {
		a, err := t.arg(tok)
		if err != nil {
			return nil, err
		}
		return encodeTLV(0, false, tag, []byte(a)), nil
	}
	switch strings.ToUpper(tok) {
	case "SEQUENCE", "SEQ":
		inner, err := t.list()
		if err != nil {
			return nil, err
		}
		return encodeTLV(0, true, 16, inner), nil
	case "SET":
		elems, err := t.elements()
		if err != nil {
			return nil, err
		}
		sort.Slice(elems, func(i, j int) bool { return bytes.Compare(elems[i], elems[j]) < 0 }) // DER order
		return encodeTLV(0, true, 17, bytes.Join(elems, nil)), nil
	case "INTEGER", "INT", "ENUMERATED", "ENUM":
		a, err := t.arg(tok)
		if err != nil {
			return nil, err
		}
		n, ok := new(big.Int).SetString(strings.ReplaceAll(a, "_", ""), 0)
		if !ok {
			return nil, fmt.Errorf("invalid integer %q", a)
		}
		tag := 2
		if strings.HasPrefix(strings.ToUpper(tok), "ENUM") {
			tag = 10
		}
		return encodeTLV(0, false, tag, intBytes(n)), nil
	case "BOOLEAN", "BOOL":
		a, err := t.arg(tok)
		if err != nil {
			return nil, err
		}
		v := byte(0)
		if strings.EqualFold(a, "true") || a == "1" {
			v = 0xff
		}
		return encodeTLV(0, false, 1, []byte{v}), nil
	case "NULL":
		return []byte{0x05, 0x00}, nil
	case "OID":
		a, err := t.arg(tok)
		if err != nil {
			return nil, err
		}
		if !regexp.MustCompile(`^\d+(\.\d+)+$`).MatchString(a) {
			if o := lookupOIDName(a); o != "" {
				a = o
			} else {
				return nil, fmt.Errorf("unknown OID name %q", a)
			}
		}
		c, err := encodeOIDContent(a)
		if err != nil {
			return nil, err
		}
		return encodeTLV(0, false, 6, c), nil
	case "UTF8", "UTF8STRING":
		return str(12)
	case "PRINTABLE", "PRINTABLESTRING":
		return str(19)
	case "IA5", "IA5STRING":
		return str(22)
	case "NUMERIC", "NUMERICSTRING":
		return str(18)
	case "VISIBLE":
		return str(26)
	case "UTCTIME", "GENTIME", "GENERALIZEDTIME":
		a, err := t.arg(tok)
		if err != nil {
			return nil, err
		}
		gen := !strings.EqualFold(tok, "UTCTIME")
		if strings.EqualFold(a, "now") {
			if gen {
				a = time.Now().UTC().Format("20060102150405Z")
			} else {
				a = time.Now().UTC().Format("060102150405Z")
			}
		}
		tag := 23
		if gen {
			tag = 24
		}
		return encodeTLV(0, false, tag, []byte(a)), nil
	case "BMP", "BMPSTRING":
		a, err := t.arg(tok)
		if err != nil {
			return nil, err
		}
		var b []byte
		for _, u := range utf16.Encode([]rune(a)) {
			b = binary.BigEndian.AppendUint16(b, u)
		}
		return encodeTLV(0, false, 30, b), nil
	case "OCTET", "OCTETSTRING", "BITSTRING", "BIT":
		bit := strings.HasPrefix(strings.ToUpper(tok), "BIT")
		var content []byte
		if t.peek() == "{" { // encapsulate DER
			inner, err := t.list()
			if err != nil {
				return nil, err
			}
			content = inner
		} else {
			raw, okArg := t.next()
			if !okArg {
				return nil, fmt.Errorf("%s needs a value", tok)
			}
			if strings.HasPrefix(raw, "\x00") {
				content = []byte(raw[1:])
			} else {
				b, err := hex.DecodeString(hexCleaner.Replace(raw))
				if err != nil {
					return nil, fmt.Errorf("%s value must be hex, 'text' or { … }", tok)
				}
				content = b
			}
		}
		if bit {
			return encodeTLV(0, false, 3, append([]byte{0}, content...)), nil
		}
		return encodeTLV(0, false, 4, content), nil
	}
	return nil, fmt.Errorf("unknown type %q", tok)
}

func intBytes(n *big.Int) []byte {
	if n.Sign() == 0 {
		return []byte{0}
	}
	if n.Sign() > 0 {
		b := n.Bytes()
		if b[0]&0x80 != 0 {
			b = append([]byte{0}, b...)
		}
		return b
	}
	// two's complement for negatives
	bits := n.BitLen() + 1
	size := (bits + 7) / 8
	mod := new(big.Int).Lsh(big.NewInt(1), uint(size*8))
	v := new(big.Int).Add(mod, n)
	b := v.FillBytes(make([]byte, size))
	for len(b) > 1 && b[0] == 0xff && b[1]&0x80 != 0 {
		b = b[1:]
	}
	return b
}

func runBuild(spec, pemLabel string) (*Report, []byte, error) {
	toks, err := tokenize(spec)
	if err != nil {
		return nil, nil, err
	}
	t := &tokenizer{toks: toks}
	var out []byte
	for t.peek() != "" {
		v, err := t.value()
		if err != nil {
			return nil, nil, err
		}
		out = append(out, v...)
	}
	if len(out) == 0 {
		return nil, nil, errors.New("nothing to build")
	}
	nodes, _ := parseAll(out, CFG.Encapsulate)
	r := newReport("ASN.1 Builder", trunc(spec, 80))
	r.AddHL("DER (hex)", trunc(hex.EncodeToString(out), 200))
	r.Add("Base64", trunc(base64.StdEncoding.EncodeToString(out), 200))
	r.Add("Size", fmt.Sprintf("%d bytes", len(out)))
	body := strings.Join(treeLines(nodes, false), "\n")
	if pemLabel != "" {
		p := string(pem.EncodeToMemory(&pem.Block{Type: strings.ToUpper(pemLabel), Bytes: out}))
		body += "\n\n" + p
		r.Copy = p
	} else {
		r.Copy = hex.EncodeToString(out)
	}
	r.Body = body
	return r, out, nil
}
