---
title: "Getting started"
weight: 10
---

## Requirements

- Go 1.26 or later (`crypto/hpke`).
- A domain whose DNS you can edit: clients get the ECH key from a DNS HTTPS record.
- A certificate that covers your site names **and** the public name (see below).

## Install

```console
go get github.com/go-ech/gechko
```

## The two names

ECH uses two server names:

- the **inner name**: the real site, `www.example.com`. It is encrypted.
- the **public name**: the name visible on the network, `public.example.com`.
  Use one public name for many sites: the more sites share it, the less it tells an observer.
  It needs two labels or more: TLS clients reject a name like `localhost`, so `GenerateKey` refuses it.

The server needs a certificate for the public name.
When a client has an old or wrong key, the server cannot decrypt the inner name:
it completes the handshake for the public name and sends the current key, and the client retries with it.

## An ECH server

```go
package main

import (
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"log"
	"net/http"

	"github.com/go-ech/gechko"
)

func main() {
	// 1. Create an ECH key for the public name.
	key, err := gechko.GenerateKey(1, "public.example.com")
	if err != nil {
		log.Fatal(err)
	}

	// 2. Print the value of the DNS HTTPS record.
	list, err := gechko.MarshalConfigList(key.Config)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("ech=%s\n", base64.StdEncoding.EncodeToString(list))

	// 3. Give the key to the TLS server.
	server := &http.Server{
		Addr: ":443",
		TLSConfig: &tls.Config{
			MinVersion:               tls.VersionTLS13,
			EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{key.TLSKey(true)},
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "ECH accepted: %v\n", r.TLS.ECHAccepted)
		}),
	}

	// The certificate must cover the site names and the public name.
	log.Fatal(server.ListenAndServeTLS("cert.pem", "key.pem"))
}
```

The program prints a line like `ech=AEX+DQBB...`: this is the value to [publish in DNS](../guides/dns/).

`GenerateKey` takes a `config_id` (here `1`): a byte that lets the server find the right key.
It must be unique among the keys the server accepts at the same time.

## Keep the key across restarts

A new key at each start changes the value in DNS: clients with the old value fall back to the retry described above, which costs a round trip.
Until gechko has storage, save `key.Config` and `key.PrivateKey` (keep the private key secret, with file mode `0600`) and load them at start.
