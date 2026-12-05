package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"time"
)

// ═══════════════════════════════════════════════════════════════
// DEMO SAMPLES
// ═══════════════════════════════════════════════════════════════

func demoFiles() (map[string][]byte, error) {
	files := map[string][]byte{}
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(0).SetBytes(randBytes(16)), Subject: pkix.Name{CommonName: "OWL Demo Root CA", Organization: []string{"owlsec.org"}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLen: 1,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	ca, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTpl := &x509.Certificate{SerialNumber: big.NewInt(0).SetBytes(randBytes(16)), Subject: pkix.Name{CommonName: "www.owlsec.org"},
		DNSNames: []string{"www.owlsec.org", "owlsec.org"}, IPAddresses: []net.IP{net.ParseIP("192.0.2.10")},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(0, 3, 0), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, OCSPServer: []string{"http://ocsp.owlsec.org"}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	files["good_chain.pem"] = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...)
	files["good_leaf.der"] = leafDER
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		return nil, err
	}
	weakTpl := &x509.Certificate{SerialNumber: big.NewInt(1234), Subject: pkix.Name{CommonName: "legacy.intranet.local"},
		NotBefore: now.AddDate(-3, 0, 0), NotAfter: now.AddDate(0, -2, 0), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment}
	if weakDER, err := x509.CreateCertificate(rand.Reader, weakTpl, weakTpl, &weakKey.PublicKey, weakKey); err == nil {
		files["weak_selfsigned.pem"] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: weakDER})
	}
	files["weak_key.pem"] = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(weakKey)})
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "api.owlsec.org"},
		DNSNames: []string{"api.owlsec.org"}}, leafKey)
	if err == nil {
		files["request.csr"] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	}
	// a hand-made BER blob with DER violations, for the linter
	// SEQUENCE(indefinite){ INTEGER 5, BOOLEAN 0x01, INTEGER 00 7f, OCTET long-form len, PrintableString "a@b.c", SET unsorted, BIT STRING dirty padding }
	files["ber_sample.hex"] = []byte("30 80 02 01 05 01 01 01 02 02 00 7f 04 81 03 61 62 63 13 05 61 40 62 2e 63 31 06 02 01 02 02 01 01 03 02 03 ff 00 00\n")
	return files, nil
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	b[0] &= 0x7f
	b[0] |= 0x40
	return b
}
