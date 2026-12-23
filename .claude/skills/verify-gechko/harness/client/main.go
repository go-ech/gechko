// Command client drives the verification server as an ECH client, and inspects published values.
//
//	client connect -dir RUN_DIR -config NAME [-name inner.example.test]
//	client inspect -dir RUN_DIR -config NAME
//
// NAME is a published value in RUN_DIR/NAME.b64: current, retired, or removed,
// or in keyring mode ring-N and upcoming. A rejection is compared with current.b64.
//
// It prints one JSON object. The exit code is 0 when the JSON was produced, even for a rejected handshake.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-ech/gechko"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: client connect|inspect -dir RUN_DIR -config NAME")
	}

	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	dir := fs.String("dir", "", "run directory")
	config := fs.String("config", "current", "published value to use: the NAME of RUN_DIR/NAME.b64")
	name := fs.String("name", "inner.example.test", "inner server name")
	_ = fs.Parse(os.Args[2:])

	list := readB64(*dir, *config)

	var out map[string]any

	switch os.Args[1] {
	case "connect":
		out = connect(*dir, *name, *config, list)
	case "inspect":
		out = inspect(*config, list)
	default:
		log.Fatalf("unknown command %q", os.Args[1])
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
}

func connect(dir, name, config string, list []byte) map[string]any {
	addr := strings.TrimSpace(string(read(dir, "addr")))

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(read(dir, "ca.pem")) {
		log.Fatal("invalid ca.pem")
	}

	var state tls.ConnectionState

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion:                     tls.VersionTLS13,
			RootCAs:                        pool,
			EncryptedClientHelloConfigList: list,
		},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
		DialTLSContext: nil,
	}

	transport.TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		state = cs

		return nil
	}

	out := map[string]any{"command": "connect", "config": config, "name": name, "addr": addr}

	resp, err := (&http.Client{Transport: transport}).Get("https://" + name + "/")
	if err != nil {
		var rejection *tls.ECHRejectionError
		if errors.As(err, &rejection) {
			current := readB64(dir, "current")
			out["result"] = "ech-rejected"
			out["retryConfigList"] = base64.StdEncoding.EncodeToString(rejection.RetryConfigList)
			out["retryEqualsCurrent"] = string(rejection.RetryConfigList) == string(current)

			return out
		}

		log.Fatalf("connect: %v", err)
	}

	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Fatal(err)
	}

	var server map[string]any
	_ = json.Unmarshal(body, &server)

	out["result"] = "connected"
	out["clientECHAccepted"] = state.ECHAccepted
	out["server"] = server

	return out
}

func inspect(config string, list []byte) map[string]any {
	configs, err := gechko.ParseConfigList(list)
	if err != nil {
		log.Fatalf("inspect: %v", err)
	}

	var parsed []map[string]any

	for _, raw := range configs {
		c, err := gechko.ParseConfig(raw)
		if err != nil {
			log.Fatalf("inspect: %v", err)
		}

		again, err := c.Marshal()
		if err != nil {
			log.Fatalf("inspect: %v", err)
		}

		parsed = append(parsed, map[string]any{
			"id":            c.ID,
			"kem":           c.KEM,
			"publicName":    c.PublicName,
			"cipherSuites":  c.CipherSuites,
			"publicKeySize": len(c.PublicKey),
			"roundTrip":     string(again) == string(raw),
		})
	}

	return map[string]any{"command": "inspect", "config": config, "configs": parsed}
}

func readB64(dir, name string) []byte {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(read(dir, name+".b64"))))
	if err != nil {
		log.Fatal(err)
	}

	return b
}

func read(dir, name string) []byte {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		log.Fatal(err)
	}

	return b
}
