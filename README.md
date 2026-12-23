<div align="center">
  <a href="./docs/static/images/gechko.png">
    <img alt="image" src="./docs/static/images/banner.svg" width="540">
  </a>
  <p>Encrypted Client Hello keys for every Go server.</p>
</div>

# gechko

[Encrypted Client Hello](https://www.rfc-editor.org/info/rfc9849) (ECH) key management for Go servers, in pure Go.

[![Go Reference](https://pkg.go.dev/badge/github.com/go-ech/gechko.svg)](https://pkg.go.dev/github.com/go-ech/gechko)
[![CI](https://github.com/go-ech/gechko/actions/workflows/ci.yml/badge.svg)](https://github.com/go-ech/gechko/actions/workflows/ci.yml)

ECH encrypts the name of the site a client connects to.
Go's `crypto/tls` can already decrypt it, but a server still needs keys:
create them, rotate them, keep the old ones for a while, and publish the current ones in DNS.
gechko does this part, for any Go server: `net/http`, a reverse proxy, a Kubernetes controller.

## Features

- ECH [RFC 9849](https://www.rfc-editor.org/info/rfc9849): `ECHConfig` and `ECHConfigList` encoding and parsing
- Key generation with the standard library only (`crypto/hpke`, X25519, HKDF-SHA256, AES-128-GCM)
- Keys ready for `tls.Config.EncryptedClientHelloKeys`
- [RFC 9934](https://www.rfc-editor.org/info/rfc9934) PEM files: `Key.MarshalPEM` writes one, `ParsePEM` reads one
- Key rotation: `Keyring` keeps a previous, a current, and a next key, so no client loses ECH while DNS caches expire,
  and `Dir` stores them as PEM files with fixed names for servers that load keys from files

Planned:

- A manager that rotates on a schedule and serves the keys to `tls.Config` without restart
- Shared storage, so several replicas use the same keys
- Publication in DNS HTTPS records ([RFC 9848](https://www.rfc-editor.org/info/rfc9848)) through DNS providers,
  without touching the other records

## Installation

```console
go get github.com/go-ech/gechko
```

Requires Go 1.26 or later.

## Usage

```go
key, err := gechko.GenerateKey(1, "public.example.com")
if err != nil {
	return err
}

server := &http.Server{
	TLSConfig: &tls.Config{
		MinVersion:               tls.VersionTLS13,
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{key.TLSKey(true)},
	},
}

// The value of the "ech" parameter of the DNS HTTPS record.
list, err := gechko.MarshalConfigList(key.Config)

// The key as an RFC 9934 PEM file, for a server that loads ECH keys from files.
pemData, err := key.MarshalPEM()
```

The server also needs a certificate for the public name (`public.example.com`):
a client that cannot use ECH falls back to it.

## Status

Early development: the API can change before v1.

## Name

gechko is a gecko with ECH inside: g**ech**ko.
A gecko changes its color to blend in, as ECH hides the real ClientHello behind the public name.

## License

[Apache License 2.0](LICENSE)
