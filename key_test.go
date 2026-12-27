package gechko

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// handshake runs a TLS 1.3 handshake between a client using configList
// and a server using keys, and returns the client connection state and error.
func handshake(t *testing.T, configList []byte, keys []tls.EncryptedClientHelloKey) (tls.ConnectionState, error) {
	t.Helper()

	cert := selfSigned(t, "public.example.com", "inner.example.com")

	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)

	server := &tls.Config{
		MinVersion:               tls.VersionTLS13,
		Certificates:             []tls.Certificate{cert},
		EncryptedClientHelloKeys: keys,
	}

	client := &tls.Config{
		MinVersion:                     tls.VersionTLS13,
		ServerName:                     "inner.example.com",
		RootCAs:                        pool,
		EncryptedClientHelloConfigList: configList,
	}

	c, s := net.Pipe()

	defer func() { _ = c.Close() }()

	go func() {
		defer func() { _ = s.Close() }()

		_ = tls.Server(s, server).Handshake()
	}()

	conn := tls.Client(c, client)

	err := conn.Handshake()

	return conn.ConnectionState(), err
}

func TestGenerateKey_handshake(t *testing.T) {
	key, err := GenerateKey(7, "public.example.com")
	if err != nil {
		t.Fatal(err)
	}

	list, err := MarshalConfigList(key.Config)
	if err != nil {
		t.Fatal(err)
	}

	state, err := handshake(t, list, []tls.EncryptedClientHelloKey{key.TLSKey(true)})
	if err != nil {
		t.Fatal(err)
	}

	if !state.ECHAccepted {
		t.Error("ECH was not accepted")
	}
}

func TestGenerateKey_publicName(t *testing.T) {
	testCases := map[string]bool{
		"public.example.com":             true,
		"a.b":                            true,
		"localhost":                      false,
		"example":                        false,
		"":                               false,
		strings.Repeat("a.", 126) + "a":  true,
		strings.Repeat("a.", 126) + "ab": false,
	}

	for name, valid := range testCases {
		_, err := GenerateKey(1, name)
		if got := err == nil; got != valid {
			t.Errorf("GenerateKey(%q): err = %v, want valid %v", name, err, valid)
		}
	}
}

func TestGenerateKey_retiredKeyStillDecrypts(t *testing.T) {
	old, err := GenerateKey(1, "public.example.com")
	if err != nil {
		t.Fatal(err)
	}

	current, err := GenerateKey(2, "public.example.com")
	if err != nil {
		t.Fatal(err)
	}

	// A client with the old DNS record still connects with ECH during the grace period.
	list, err := MarshalConfigList(old.Config)
	if err != nil {
		t.Fatal(err)
	}

	state, err := handshake(t, list, []tls.EncryptedClientHelloKey{current.TLSKey(true), old.TLSKey(false)})
	if err != nil {
		t.Fatal(err)
	}

	if !state.ECHAccepted {
		t.Error("ECH was not accepted with the retired key")
	}
}

func TestGenerateKey_removedKeyGetsRetryConfigs(t *testing.T) {
	old, err := GenerateKey(1, "public.example.com")
	if err != nil {
		t.Fatal(err)
	}

	current, err := GenerateKey(2, "public.example.com")
	if err != nil {
		t.Fatal(err)
	}

	list, err := MarshalConfigList(old.Config)
	if err != nil {
		t.Fatal(err)
	}

	// After the grace period, the server sends the current config as a retry config.
	_, err = handshake(t, list, []tls.EncryptedClientHelloKey{current.TLSKey(true)})

	var rejection *tls.ECHRejectionError
	if !errors.As(err, &rejection) {
		t.Fatalf("expected an ECH rejection, got %v", err)
	}

	retry, err := ParseConfigList(rejection.RetryConfigList)
	if err != nil {
		t.Fatal(err)
	}

	if len(retry) != 1 || !bytes.Equal(retry[0], current.Config) {
		t.Error("the retry configs are not the current key")
	}
}

func selfSigned(t *testing.T, names ...string) tls.Certificate {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: names[0]},
		DNSNames:              names,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}

	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}
}
