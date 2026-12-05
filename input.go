package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"strings"
	"unicode/utf8"
)

// ═══════════════════════════════════════════════════════════════
// INPUT DETECTION
// ═══════════════════════════════════════════════════════════════

type input struct {
	Data     []byte
	Kind     string // DER, PEM, base64, hex
	PEMType  string
	PEMIndex int
	Blocks   []*pem.Block
}

var hexCleaner = strings.NewReplacer(" ", "", "\n", "", "\r", "", "\t", "", ":", "", ",", "", "0x", "", "0X", "")

func detectInput(raw []byte) (*input, error) {
	trim := bytes.TrimSpace(raw)
	if len(trim) == 0 {
		return nil, errors.New("empty input")
	}
	if bytes.Contains(trim, []byte("-----BEGIN ")) {
		var blocks []*pem.Block
		rest := trim
		for {
			var b *pem.Block
			b, rest = pem.Decode(rest)
			if b == nil {
				break
			}
			blocks = append(blocks, b)
		}
		if len(blocks) == 0 {
			return nil, errors.New("PEM header found but no valid PEM block")
		}
		return &input{Data: blocks[0].Bytes, Kind: "PEM", PEMType: blocks[0].Type, Blocks: blocks}, nil
	}
	if trim[0] == 0x30 || trim[0] == 0x31 || trim[0] == 0xa0 || !utf8.Valid(trim) || printableRatio(trim) < 0.9 {
		return &input{Data: raw, Kind: "DER"}, nil
	}
	s := string(trim)
	if h := hexCleaner.Replace(s); len(h) >= 4 && len(h)%2 == 0 && strings.Trim(h, "0123456789abcdefABCDEF") == "" {
		b, err := hex.DecodeString(h)
		if err == nil {
			return &input{Data: b, Kind: "hex"}, nil
		}
	}
	clean := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			return -1
		}
		return r
	}, s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(clean); err == nil && len(b) > 1 {
			return &input{Data: b, Kind: "base64"}, nil
		}
	}
	return &input{Data: raw, Kind: "DER"}, nil
}

func readInput(path string) (*input, error) {
	var raw []byte
	var err error
	if path == "-" {
		raw, err = io.ReadAll(io.LimitReader(os.Stdin, 64<<20))
	} else {
		var st os.FileInfo
		if st, err = os.Stat(path); err == nil && st.Size() > 64<<20 {
			return nil, errors.New("file is larger than 64 MiB")
		}
		raw, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}
	return detectInput(raw)
}
