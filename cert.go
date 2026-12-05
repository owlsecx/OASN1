package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ═══════════════════════════════════════════════════════════════
// ENGINES — X.509 / KEYS / CSR / CRL
// ═══════════════════════════════════════════════════════════════

func keyDesc(pub any) (string, int) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d bits (e=%d)", k.N.BitLen(), k.E), k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name, k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	}
	return fmt.Sprintf("%T", pub), 0
}

func keyFindings(r *Report, pub any, subject string) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		bits := k.N.BitLen()
		switch {
		case bits < 1024:
			r.AddFinding(Finding{ID: "X509-RSA", Severity: SevCritical, Title: fmt.Sprintf("RSA key of %d bits — trivially breakable", bits), Subject: subject,
				CWE: "CWE-326", Remediation: "Use RSA ≥ 3072 bits or ECDSA P-256."})
		case bits < 2048:
			r.AddFinding(Finding{ID: "X509-RSA", Severity: SevHigh, Title: fmt.Sprintf("RSA key of %d bits — below the 2048-bit minimum", bits), Subject: subject,
				CWE: "CWE-326", Remediation: "Re-key with RSA ≥ 2048 (3072 recommended) or ECDSA P-256."})
		}
		if k.E < 65537 {
			r.AddFinding(Finding{ID: "X509-RSAE", Severity: SevMedium, Title: fmt.Sprintf("Small RSA public exponent e=%d", k.E), Subject: subject, CWE: "CWE-326"})
		}
	case *ecdsa.PublicKey:
		if k.Curve.Params().BitSize < 256 {
			r.AddFinding(Finding{ID: "X509-EC", Severity: SevMedium, Title: "Weak elliptic curve " + k.Curve.Params().Name, Subject: subject, CWE: "CWE-326"})
		}
	}
}

func fingerprint(b []byte, h string) string {
	var sum []byte
	switch h {
	case "sha1":
		s := sha1.Sum(b)
		sum = s[:]
	case "md5":
		s := md5.Sum(b)
		sum = s[:]
	default:
		s := sha256.Sum256(b)
		sum = s[:]
	}
	parts := make([]string, len(sum))
	for i, c := range sum {
		parts[i] = fmt.Sprintf("%02X", c)
	}
	return strings.Join(parts, ":")
}

func nameStr(n pkix.Name) string {
	s := n.String()
	if s == "" {
		return "(empty)"
	}
	return s
}

var kuNames = []struct {
	ku   x509.KeyUsage
	name string
}{{x509.KeyUsageDigitalSignature, "digitalSignature"}, {x509.KeyUsageContentCommitment, "nonRepudiation"},
	{x509.KeyUsageKeyEncipherment, "keyEncipherment"}, {x509.KeyUsageDataEncipherment, "dataEncipherment"},
	{x509.KeyUsageKeyAgreement, "keyAgreement"}, {x509.KeyUsageCertSign, "keyCertSign"}, {x509.KeyUsageCRLSign, "cRLSign"},
	{x509.KeyUsageEncipherOnly, "encipherOnly"}, {x509.KeyUsageDecipherOnly, "decipherOnly"}}

var ekuNames = map[x509.ExtKeyUsage]string{x509.ExtKeyUsageAny: "any", x509.ExtKeyUsageServerAuth: "serverAuth",
	x509.ExtKeyUsageClientAuth: "clientAuth", x509.ExtKeyUsageCodeSigning: "codeSigning", x509.ExtKeyUsageEmailProtection: "emailProtection",
	x509.ExtKeyUsageTimeStamping: "timeStamping", x509.ExtKeyUsageOCSPSigning: "OCSPSigning", x509.ExtKeyUsageIPSECEndSystem: "ipsecEndSystem"}

func certBlocks(in *input) [][]byte {
	if in.Kind == "PEM" {
		var out [][]byte
		for _, b := range in.Blocks {
			if strings.Contains(b.Type, "CERTIFICATE") && !strings.Contains(b.Type, "REQUEST") {
				out = append(out, b.Bytes)
			}
		}
		return out
	}
	return [][]byte{in.Data}
}

func runCert(in *input, src string, now time.Time) (*Report, error) {
	blocks := certBlocks(in)
	if len(blocks) == 0 {
		return nil, errors.New("no CERTIFICATE block found")
	}
	var certs []*x509.Certificate
	for i, b := range blocks {
		c, err := x509.ParseCertificate(b)
		if err != nil {
			return nil, fmt.Errorf("certificate %d: %v", i+1, err)
		}
		certs = append(certs, c)
	}
	r := newReport("X.509 Certificate", src)
	if len(certs) > 1 {
		r.AddHL("Chain", fmt.Sprintf("%d certificates", len(certs)))
	}
	var rows [][]string
	for i, c := range certs {
		tag := ""
		if len(certs) > 1 {
			tag = fmt.Sprintf("#%d ", i+1)
		}
		subj := c.Subject.CommonName
		if subj == "" {
			subj = nameStr(c.Subject)
		}
		kd, _ := keyDesc(c.PublicKey)
		// CheckSignatureFrom rejects non-CA parents, so verify the self-signature directly
		selfSigned := bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
		days := c.NotAfter.Sub(now).Hours() / 24
		valid := color(fmt.Sprintf("%.0f days left", days), cGreen)
		switch {
		case now.After(c.NotAfter):
			valid = color(fmt.Sprintf("EXPIRED %.0f days ago", -days), cRed+cBold)
		case now.Before(c.NotBefore):
			valid = color("NOT YET VALID", cOrange)
		case days < 30:
			valid = color(fmt.Sprintf("%.0f days left", days), cOrange)
		}
		if i == 0 || len(certs) == 1 {
			r.AddHL(tag+"Subject", nameStr(c.Subject))
			r.Add(tag+"Issuer", nameStr(c.Issuer))
			r.Add(tag+"Serial", fmt.Sprintf("%X", c.SerialNumber))
			r.Add(tag+"Validity", fmt.Sprintf("%s → %s  (%s)", c.NotBefore.UTC().Format("2006-01-02"), c.NotAfter.UTC().Format("2006-01-02"), valid))
			r.Add(tag+"Public key", kd)
			r.Add(tag+"Signature", c.SignatureAlgorithm.String())
			var sans []string
			sans = append(sans, c.DNSNames...)
			for _, ip := range c.IPAddresses {
				sans = append(sans, ip.String())
			}
			sans = append(sans, c.EmailAddresses...)
			for _, u := range c.URIs {
				sans = append(sans, u.String())
			}
			if len(sans) > 0 {
				r.Add(tag+"SAN", trunc(strings.Join(sans, ", "), 200))
			}
			var ku []string
			for _, k := range kuNames {
				if c.KeyUsage&k.ku != 0 {
					ku = append(ku, k.name)
				}
			}
			if len(ku) > 0 {
				r.Add(tag+"Key usage", strings.Join(ku, ", "))
			}
			var eku []string
			for _, e := range c.ExtKeyUsage {
				eku = append(eku, firstNonEmpty(ekuNames[e], fmt.Sprint(e)))
			}
			if len(eku) > 0 {
				r.Add(tag+"Ext key usage", strings.Join(eku, ", "))
			}
			if c.BasicConstraintsValid {
				bc := fmt.Sprintf("CA=%v", c.IsCA)
				if c.IsCA && (c.MaxPathLen > 0 || c.MaxPathLenZero) {
					bc += fmt.Sprintf(", pathlen=%d", c.MaxPathLen)
				}
				r.Add(tag+"Basic constraints", bc)
			}
			if len(c.OCSPServer) > 0 {
				r.Add(tag+"OCSP", strings.Join(c.OCSPServer, ", "))
			}
			if len(c.CRLDistributionPoints) > 0 {
				r.Add(tag+"CRL", strings.Join(c.CRLDistributionPoints, ", "))
			}
			sct := false
			for _, e := range c.Extensions {
				if e.Id.String() == "1.3.6.1.4.1.11129.2.4.2" {
					sct = true
				}
			}
			r.Add(tag+"CT (SCTs)", map[bool]string{true: "embedded", false: "none"}[sct])
			r.Add(tag+"SHA-256", fingerprint(c.Raw, "sha256"))
			r.Add(tag+"SHA-1", fingerprint(c.Raw, "sha1"))
		}
		role := "leaf"
		if c.IsCA {
			role = "CA"
			if selfSigned {
				role = "root CA"
			}
		}
		rows = append(rows, []string{strconv.Itoa(i + 1), trunc(subj, 34), trunc(c.Issuer.CommonName, 30), role, kd,
			c.NotAfter.UTC().Format("2006-01-02"), stripANSI(valid)})
		certFindings(r, c, i, len(certs), selfSigned, now)
		if i+1 < len(certs) {
			next := certs[i+1]
			if !bytes.Equal(c.RawIssuer, next.RawSubject) {
				r.AddFinding(Finding{ID: "X509-ORDER", Severity: SevMedium, Title: fmt.Sprintf("Chain order: certificate %d is not issued by certificate %d", i+1, i+2),
					Subject: subj, Remediation: "Serve the chain leaf first, then each issuer in order."})
			} else if err := c.CheckSignatureFrom(next); err != nil {
				r.AddFinding(Finding{ID: "X509-SIG", Severity: SevHigh, Title: fmt.Sprintf("Signature of certificate %d does not verify with certificate %d", i+1, i+2),
					Subject: subj, Description: err.Error()})
			}
		}
	}
	if len(certs) > 1 {
		r.SetTable([]string{"#", "Subject", "Issuer", "Role", "Key", "Expires", "Status"}, rows)
	}
	if len(r.Findings) == 0 {
		r.AddFinding(Finding{Severity: SevInfo, Title: "No weaknesses found in the certificate", Subject: nameStr(certs[0].Subject)})
	}
	return r, nil
}

func certFindings(r *Report, c *x509.Certificate, idx, total int, selfSigned bool, now time.Time) {
	subj := firstNonEmpty(c.Subject.CommonName, nameStr(c.Subject))
	leaf := !c.IsCA
	switch {
	case now.After(c.NotAfter):
		r.AddFinding(Finding{ID: "X509-EXPIRED", Severity: SevHigh, Title: "Certificate expired on " + c.NotAfter.UTC().Format("2006-01-02"),
			Subject: subj, CWE: "CWE-298", Remediation: "Renew the certificate."})
	case now.Before(c.NotBefore):
		r.AddFinding(Finding{ID: "X509-NOTYET", Severity: SevMedium, Title: "Certificate not valid until " + c.NotBefore.UTC().Format("2006-01-02"), Subject: subj})
	case c.NotAfter.Sub(now) < 30*24*time.Hour:
		r.AddFinding(Finding{ID: "X509-SOON", Severity: SevMedium, Title: fmt.Sprintf("Certificate expires in %.0f days", c.NotAfter.Sub(now).Hours()/24),
			Subject: subj, Remediation: "Renew before expiry; automate renewal (ACME)."})
	}
	switch c.SignatureAlgorithm {
	case x509.MD5WithRSA, x509.MD2WithRSA:
		sev := SevCritical
		if selfSigned {
			sev = SevLow
		}
		r.AddFinding(Finding{ID: "X509-SIGALG", Severity: sev, Title: "Signed with " + c.SignatureAlgorithm.String() + " (collisions are practical)", Subject: subj, CWE: "CWE-327"})
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1:
		sev := SevHigh
		if selfSigned {
			sev = SevLow // a root's self-signature is not checked by clients
		}
		r.AddFinding(Finding{ID: "X509-SIGALG", Severity: sev, Title: "Signed with SHA-1 (deprecated, collisions shown in 2017)", Subject: subj, CWE: "CWE-327",
			Remediation: "Reissue with SHA-256 or better."})
	}
	keyFindings(r, c.PublicKey, subj)
	if leaf {
		if len(c.DNSNames) == 0 && len(c.IPAddresses) == 0 && len(c.EmailAddresses) == 0 && len(c.URIs) == 0 {
			r.AddFinding(Finding{ID: "X509-NOSAN", Severity: SevMedium, Title: "No Subject Alternative Name — browsers ignore the CN", Subject: subj,
				Remediation: "Add the host names as DNS SANs."})
		}
		if c.NotAfter.Sub(c.NotBefore) > 398*24*time.Hour {
			r.AddFinding(Finding{ID: "X509-LIFETIME", Severity: SevLow, Title: fmt.Sprintf("Validity of %.0f days exceeds the 398-day public CA limit", c.NotAfter.Sub(c.NotBefore).Hours()/24),
				Subject: subj, Reference: "CA/Browser Forum Baseline Requirements"})
		}
		if selfSigned {
			r.AddFinding(Finding{ID: "X509-SELFSIGNED", Severity: SevMedium, Title: "Self-signed end-entity certificate (not trusted by clients)", Subject: subj, CWE: "CWE-295"})
		}
		for _, n := range c.DNSNames {
			if strings.HasPrefix(n, "*.") {
				r.AddFinding(Finding{ID: "X509-WILDCARD", Severity: SevInfo, Title: "Wildcard name " + n, Subject: subj,
					Description: "A stolen wildcard key impersonates every sub-domain."})
				break
			}
		}
	} else {
		if c.KeyUsage != 0 && c.KeyUsage&x509.KeyUsageCertSign == 0 {
			r.AddFinding(Finding{ID: "X509-CAKU", Severity: SevMedium, Title: "CA certificate without keyCertSign usage", Subject: subj})
		}
		if !c.BasicConstraintsValid {
			r.AddFinding(Finding{ID: "X509-BC", Severity: SevMedium, Title: "CA without a critical Basic Constraints extension", Subject: subj})
		}
	}
	if c.Version < 3 {
		r.AddFinding(Finding{ID: "X509-V1", Severity: SevLow, Title: fmt.Sprintf("X.509 v%d certificate (no extensions)", c.Version), Subject: subj})
	}
	if c.SerialNumber.Sign() <= 0 {
		r.AddFinding(Finding{ID: "X509-SERIAL", Severity: SevLow, Title: "Serial number is not a positive integer", Subject: subj})
	} else if len(c.SerialNumber.Bytes()) < 8 && !selfSigned {
		r.AddFinding(Finding{ID: "X509-SERIAL", Severity: SevLow, Title: "Serial number has less than 64 bits of entropy", Subject: subj,
			Reference: "CA/Browser Forum BR 7.1"})
	}
}

func runKeyLike(in *input, src string, now time.Time) (*Report, error) {
	blocks := []*pem.Block{{Type: "", Bytes: in.Data}}
	if in.Kind == "PEM" {
		blocks = in.Blocks
	}
	r := newReport("Key / CSR / CRL", src)
	found := 0
	for i, b := range blocks {
		tag := ""
		if len(blocks) > 1 {
			tag = fmt.Sprintf("#%d ", i+1)
		}
		if strings.Contains(b.Type, "ENCRYPTED") || (b.Headers != nil && b.Headers["Proc-Type"] != "") {
			found++
			r.AddHL(tag+"Type", b.Type+" (encrypted)")
			r.AddFinding(Finding{Severity: SevInfo, Title: "Private key is encrypted at rest", Subject: tag + b.Type})
			continue
		}
		if k, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
			found++
			kd, _ := keyDesc(&k.PublicKey)
			r.AddHL(tag+"Type", "PKCS#1 RSA private key")
			r.Add(tag+"Key", kd)
			keyFindings(r, &k.PublicKey, tag+"RSA private key")
			privFinding(r, tag)
			continue
		}
		if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
			found++
			var pub any
			switch kk := k.(type) {
			case *rsa.PrivateKey:
				pub = &kk.PublicKey
			case *ecdsa.PrivateKey:
				pub = &kk.PublicKey
			case ed25519.PrivateKey:
				pub = kk.Public()
			}
			kd, _ := keyDesc(pub)
			r.AddHL(tag+"Type", "PKCS#8 private key")
			r.Add(tag+"Key", kd)
			keyFindings(r, pub, tag+"private key")
			privFinding(r, tag)
			continue
		}
		if k, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
			found++
			kd, _ := keyDesc(&k.PublicKey)
			r.AddHL(tag+"Type", "SEC1 EC private key")
			r.Add(tag+"Key", kd)
			keyFindings(r, &k.PublicKey, tag+"EC private key")
			privFinding(r, tag)
			continue
		}
		if k, err := x509.ParsePKIXPublicKey(b.Bytes); err == nil {
			found++
			kd, _ := keyDesc(k)
			r.AddHL(tag+"Type", "Public key (SubjectPublicKeyInfo)")
			r.Add(tag+"Key", kd)
			r.Add(tag+"SHA-256", fingerprint(b.Bytes, "sha256"))
			keyFindings(r, k, tag+"public key")
			continue
		}
		if k, err := x509.ParsePKCS1PublicKey(b.Bytes); err == nil {
			found++
			kd, _ := keyDesc(k)
			r.AddHL(tag+"Type", "PKCS#1 RSA public key")
			r.Add(tag+"Key", kd)
			keyFindings(r, k, tag+"public key")
			continue
		}
		if csr, err := x509.ParseCertificateRequest(b.Bytes); err == nil {
			found++
			kd, _ := keyDesc(csr.PublicKey)
			r.AddHL(tag+"Type", "PKCS#10 certificate request")
			r.Add(tag+"Subject", nameStr(csr.Subject))
			r.Add(tag+"Key", kd)
			r.Add(tag+"Signature", csr.SignatureAlgorithm.String())
			if len(csr.DNSNames) > 0 {
				r.Add(tag+"SAN", strings.Join(csr.DNSNames, ", "))
			}
			if err := csr.CheckSignature(); err != nil {
				r.AddFinding(Finding{ID: "CSR-SIG", Severity: SevHigh, Title: "CSR self-signature does not verify", Subject: nameStr(csr.Subject), Description: err.Error()})
			} else {
				r.Add(tag+"Self-signature", color("valid", cGreen))
			}
			keyFindings(r, csr.PublicKey, nameStr(csr.Subject))
			continue
		}
		if crl, err := x509.ParseRevocationList(b.Bytes); err == nil {
			found++
			r.AddHL(tag+"Type", "X.509 CRL")
			r.Add(tag+"Issuer", nameStr(crl.Issuer))
			r.Add(tag+"This update", crl.ThisUpdate.UTC().Format("2006-01-02 15:04"))
			r.Add(tag+"Next update", crl.NextUpdate.UTC().Format("2006-01-02 15:04"))
			r.Add(tag+"Revoked", groupDigits(int64(len(crl.RevokedCertificateEntries))))
			if crl.Number != nil {
				r.Add(tag+"CRL number", crl.Number.String())
			}
			if !crl.NextUpdate.IsZero() && now.After(crl.NextUpdate) {
				r.AddFinding(Finding{ID: "CRL-STALE", Severity: SevMedium, Title: "CRL is stale (nextUpdate has passed)", Subject: nameStr(crl.Issuer)})
			}
			var rows [][]string
			for j, e := range crl.RevokedCertificateEntries {
				if j >= 200 {
					break
				}
				rows = append(rows, []string{fmt.Sprintf("%X", e.SerialNumber), e.RevocationTime.UTC().Format("2006-01-02"), strconv.Itoa(e.ReasonCode)})
			}
			if len(rows) > 0 {
				r.SetTable([]string{"Serial", "Revoked", "Reason"}, rows)
			}
			continue
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			found++
			r.AddHL(tag+"Type", "X.509 certificate — use the Certificate inspector for details")
			r.Add(tag+"Subject", nameStr(c.Subject))
		}
	}
	if found == 0 {
		return nil, errors.New("not a key, CSR, CRL or certificate (try the generic decoder)")
	}
	return r, nil
}

func privFinding(r *Report, tag string) {
	r.AddFinding(Finding{ID: "KEY-PLAIN", Severity: SevMedium, Title: tag + "Private key stored unencrypted", CWE: "CWE-312",
		Remediation: "Protect it with a passphrase (openssl pkcs8 -topk8 -v2 aes-256-cbc) and chmod 600."})
}
