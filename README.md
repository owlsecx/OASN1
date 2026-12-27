<h1 align="center">🦉 OASN1</h1>

<p align="center"><b>ASN.1 · DER · BER · X.509 Decoder Lab</b><br/>
A single Go binary for taking encoded structures apart and putting them back together — DER / BER / PEM / base64 / hex in; tree, OID names and DER-conformance findings out.</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OCrypto-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OCrypto"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Go 1.22+"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000" alt="Deps stdlib only"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 2.0.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OASN1/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Inspect only certificates, keys and data you are authorised to handle. OASN1 is offline and makes no network connections. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OASN1 is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

I kept reaching for `openssl asn1parse` and `dumpasn1` and a hex editor and a scratch Go program, all in the same sitting, just to understand one blob. OASN1 is the one tool I wanted instead: give it DER, BER, PEM, base64 or raw hex and it shows you the tree, names the OIDs, interprets the values, and flags the places where the encoding breaks the DER rules. Then it goes the other way too — build DER from a short text spec, or re-encode a sloppy structure into canonical form.

It leans entirely on the Go standard library (`encoding/asn1` is *not* used for parsing — the TLV walker is hand-written so it can show you malformed input instead of refusing it). `crypto/x509` does the certificate heavy lifting.

---

## ✨ Features

| Action | Purpose |
|--------|---------|
| `--decode`   | tree view of any structure (`--asn1parse` for the openssl-style offset listing) |
| `--cert`     | X.509 certificate / chain inspection with findings |
| `--key`      | key, CSR or CRL inspection |
| `--lint`     | DER conformance findings only (exit 3 on HIGH/CRITICAL) |
| `--oid`      | resolve an OID by number, name, or DER hex |
| `--der`      | re-encode to canonical DER |
| `--strparse` | pull out the element at a byte offset |
| `--build`    | build DER from a text spec |
| `--tree-json`| emit the parse tree as JSON |
| `--demo`     | drop a set of sample files to play with |
| `--batch`    | inspect every file in a directory into one posture table |
| `--fail-on`  | CI gate: exit 3 if any finding reaches `critical\|high\|medium\|low` |

Input can come from a file, stdin (`-`), or straight on the command line with `--hex` / `--b64`.

```bash
OASN1 cert.pem --cert
OASN1 --hex 300d06092a864886f70d0101010500
OASN1 --oid 1.3.6.1.5.5.7.3.1
OASN1 --build 'SEQUENCE { INTEGER 1, UTF8String "hi" }' --out out.der
OASN1 --batch ./certs --fail-on high    # audit a folder of certificates
OASN1                       # interactive lab
```

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OASN1` from the
[v2.0.0 release](https://github.com/owlsecx/OASN1/releases/tag/v2.0.0):

```bash
chmod +x OASN1
./OASN1
```

**From source:**

```bash
git clone https://github.com/owlsecx/OASN1.git
cd OASN1
go build -o OASN1 .
./OASN1
```

---

## 🚀 Usage

```bash
OASN1 cert.pem --cert
OASN1 --hex 300d06092a864886f70d0101010500
OASN1 --oid 1.3.6.1.5.5.7.3.1
OASN1 --build 'SEQUENCE { INTEGER 1, UTF8String "hi" }' --out out.der
OASN1                       # interactive lab
```

---

## 🗂️ Project layout

A single Go module (`package main`), standard library only:

```
asn1.go
build.go
cert.go
config.go
decode.go
demo.go
input.go
main.go
oid.go
prompt.go
render.go
report.go
tui.go
ui.go
util.go
```

---

## 🔍 Transparency

OASN1 is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses
only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OASN1/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
