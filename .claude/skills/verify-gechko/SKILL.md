---
name: verify-gechko
description: Verify gechko (github.com/go-ech/gechko, Go ECH key library) the way a user does - build a small HTTPS server and an ECH client against the current checkout, run real TLS 1.3 handshakes on a loopback port, and record evidence. Use after changing key generation, ECHConfig encoding, PEM files, the keyring and its rotation, or anything a server feeds to crypto/tls, and before calling a gechko change done.
---

# Verify gechko

gechko is a library: its users are Go programs. The verification target is a program that uses it like a user would.
`harness/server` loads gechko keys into `tls.Config.EncryptedClientHelloKeys` and serves HTTPS on `127.0.0.1`;
`harness/client` connects with a published `ECHConfigList`, the way a browser or a Go client does after reading the DNS HTTPS record.
`go test` proves the functions; this skill proves the user path: generated value, published value, real TCP handshake, server-side `r.TLS.ECHAccepted`.

The harness module (`harness/go.mod`) uses `replace github.com/go-ech/gechko => ../../../..`, so it always builds the checkout it lives in, including uncommitted changes.

Paths below are relative to the repository root. Requires Go 1.26+, `git`, `lsof`, `shasum`.

## Launch

```console
eval "$(.claude/skills/verify-gechko/bin/launch.sh)"
```

- Builds `server` and `client` into a fresh run directory, starts the server on a free loopback port, and waits for its `ready <addr>` line (up to 10 s).
- Prints and exports `RUN_DIR` and `EVIDENCE_DIR`. Both live under `${GECHKO_VERIFY_BASE:-$TMPDIR/gechko-verify}`; set `RUN_ID` to name the run.
- The server creates, from nothing, everything a run needs (no seed data, no network):
  - `ca.pem`: a self-signed certificate for `inner.example.test` (the site) and `public.example.test` (the ECH public name);
  - three keys for `public.example.test`, each written as the base64 `ECHConfigList` a user would publish in DNS:
    `current.b64` (config_id 2, loaded with `SendAsRetry: true`), `retired.b64` (config_id 1, loaded with `SendAsRetry: false`),
    `removed.b64` (config_id 3, generated but not loaded: a key the server no longer has);
  - `addr`: the listening address.
- `launch.sh keyring` starts the keyring mode instead, for [features/keyring.md](features/keyring.md):
  the rotator (`harness/rotator`, the guide's Load, Rotate, Save, publish steps) creates a `gechko.Dir` in `$RUN_DIR/keys` and publishes `ring-0.b64`,
  and the server loads `previous.pem`, `current.pem`, and `next.pem` with `ParsePEM`, as a file-loading server like Traefik does, and reloads them on SIGHUP.
  The baseline keys (`retired`, `removed`) do not exist in this mode.
- Instances are isolated by run directory and port: several runs can live side by side.

## Doctor

```console
.claude/skills/verify-gechko/bin/doctor.sh "$RUN_DIR"
```

Read-only. Requires `HEALTHY`: the pid is this run's server binary, the port is owned by that pid, the key and certificate files exist,
and the checkout (HEAD and uncommitted changes outside `.claude/`) is the one the binaries were built from.
In keyring mode it also requires the server's `loaded previous=… current=… next=…` line and no `load:` error.
On `FAIL the checkout changed since launch`, clean up and relaunch: the running server tests old code.
Never drive an instance this run did not launch.

## Drive

```console
.claude/skills/verify-gechko/bin/drive.sh "$RUN_DIR" "$EVIDENCE_DIR" <label> connect -config current|retired|removed [-name inner.example.test]
.claude/skills/verify-gechko/bin/drive.sh "$RUN_DIR" "$EVIDENCE_DIR" <label> inspect -config current|retired|removed
.claude/skills/verify-gechko/bin/drive.sh "$RUN_DIR" "$EVIDENCE_DIR" <label> rotate -label ring-N   # keyring mode
```

- `connect` dials `addr`, sends `GET https://<name>/` with the chosen `ECHConfigList`, and prints JSON:
  - `result: connected` with `clientECHAccepted` and the server's view (`server.echAccepted`, `server.serverName`), or
  - `result: ech-rejected` with `retryConfigList` and `retryEqualsCurrent` (the server answered with the public name and sent its current key).
- `inspect` parses the published value with `gechko.ParseConfigList` and `gechko.ParseConfig`, and reports each config's `id`, `kem`, `publicName`, `cipherSuites`, `publicKeySize`, and `roundTrip` (re-encoding gives the same bytes).
- `rotate` (keyring mode) runs the rotator with `-rotate`, sends SIGHUP to this run's server, waits for its new `loaded` line, and writes `<label>.b64`, `current.b64`, and `upcoming.b64` (the next key, not yet published).
- `drive.sh` exits non-zero only when the client itself failed (bad files, unexpected TLS error). A rejected handshake is a result, not a failure: read the JSON.

Feature recipes and the expected values are in [features/README.md](features/README.md).

## Evidence

- Each `drive.sh` call writes `$EVIDENCE_DIR/<label>.txt`: the command, stdout, stderr, and exit code. `launch.sh` writes `rev` (the commit built), and in keyring mode `keyring-create.txt`; cleanup adds `server.log`.
- A proof needs both sides of the handshake: `clientECHAccepted` from the client and `server.echAccepted` plus `server.serverName` from the server.
  A client-only `true` is not enough; a `serverName` of `public.example.test` means the server never saw the inner name.
- Exercise the public API only (`GenerateKey`, `Key.TLSKey`, `MarshalConfigList`, `ParseConfigList`, `ParseConfig`, `ParsePEM`, `NewKeyring`, `Keyring`, `Dir`). Do not add test-only hooks to gechko for the harness.
- If the checkout has uncommitted changes, say so in the report: `rev` names the base commit only.

## Cleanup

```console
.claude/skills/verify-gechko/bin/cleanup.sh "$RUN_DIR" "$EVIDENCE_DIR"
```

Stops the pid recorded in `$RUN_DIR/pid` only if it is this run's server binary, copies `server.log` into the evidence, and removes `$RUN_DIR`.
The evidence directory is kept and listed. Run cleanup after every run, failed ones included. Never kill by process name.

## Helpers

| Script | Use |
|---|---|
| `bin/launch.sh [keyring]` | build and start one instance; prints `RUN_DIR` and `EVIDENCE_DIR` |
| `bin/doctor.sh RUN_DIR` | read-only health check |
| `bin/drive.sh RUN_DIR EVIDENCE_DIR LABEL connect\|inspect\|rotate ...` | one client action or rotation, recorded |
| `bin/cleanup.sh RUN_DIR EVIDENCE_DIR` | stop and remove the instance, keep evidence |

When gechko gains a feature (rotation manager, DNS publication), extend `harness/` with a flag or subcommand that uses it through the public API, and add a feature file.
