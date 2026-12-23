# Keyring rotation with key files

A user keeps the keys in a `gechko.Dir` and runs the Rotate keys guide on a schedule:
`Dir.Load` (or `NewKeyring`), `Keyring.Rotate`, `Dir.Save`, reload the servers, then publish `Keyring.ConfigList` in DNS.
The servers load `previous.pem`, `current.pem`, and `next.pem` (RFC 9934) the way Traefik does:
`current.pem` sends retry configs, the other two only decrypt.
A client whose DNS cache holds the value of the last period keeps ECH. A value two periods old gets the current key as retry config.

## Sub-features

- `keyring-files`: `Dir.Save` writes the three PEM files and `state.json`, readable by the owner only, and a file-loading server loads them with `ParsePEM`.
- `keyring-upcoming`: the next key decrypts before DNS publishes it.
- `keyring-cached-one-period`: after one rotation, the value of the last period and the new value both get ECH.
- `keyring-two-periods-old`: after two rotations, the first value is rejected with the current key as retry config.

## How to get to it (user POV)

- Follow the "With a keyring" section of `docs/content/guides/rotation.md`, with a server that loads the files ("Servers that load files").

## Driving it with drive.sh

Preconditions: launch with `eval "$(.claude/skills/verify-gechko/bin/launch.sh keyring)"`.
Launch runs the rotator once, which creates the keyring in `$RUN_DIR/keys` and publishes `ring-0.b64`,
then starts the server with `-keys`. `bin/doctor.sh` prints `ok   server loaded the key files: loaded previous=… current=… next=…`.
Run the steps in order: each rotation changes what the later steps expect.

- **Files.** Read `$EVIDENCE_DIR/keyring-create.txt` (written by launch).
  Expect `created: true`, three distinct `configIDs`, and `files` with `previous.pem`, `current.pem`, `next.pem`, `state.json`, each `-rw-------`.
- **Upcoming.** Run `bin/drive.sh "$RUN_DIR" "$EVIDENCE_DIR" keyring-upcoming connect -config upcoming`.
  Expect `result: connected`, `clientECHAccepted: true`, `server.echAccepted: true`, `server.serverName: inner.example.test`.
- **Published value.** Run `bin/drive.sh "$RUN_DIR" "$EVIDENCE_DIR" keyring-ring0 connect -config ring-0`. Expect the same.
- **First rotation.** Run `bin/drive.sh "$RUN_DIR" "$EVIDENCE_DIR" keyring-rotate-1 rotate -label ring-1`.
  Expect exit `0`, `configIDs.previous` equal to the old `current`, `configIDs.current` equal to the old `next`,
  and a `server: loaded …` line with the same three IDs: the server loaded the saved files.
- **Cached value.** Run `bin/drive.sh "$RUN_DIR" "$EVIDENCE_DIR" keyring-ring0-after-1 connect -config ring-0`, then the same with `-config ring-1` and label `keyring-ring1`.
  Expect `result: connected` and `server.echAccepted: true` for both.
- **Second rotation.** Run `bin/drive.sh "$RUN_DIR" "$EVIDENCE_DIR" keyring-rotate-2 rotate -label ring-2`. Expect exit `0` and a new `server: loaded …` line.
- **Two periods old.** Run `bin/drive.sh "$RUN_DIR" "$EVIDENCE_DIR" keyring-ring0-after-2 connect -config ring-0`.
  Expect `result: ech-rejected` and `retryEqualsCurrent: true` (`current.b64` is `ring-2`).
  Then `-config ring-1` with label `keyring-ring1-after-2`: expect `result: connected`.

## Gotchas

- `rotate` forces `Keyring.Rotate` instead of waiting for `Due` and the 7-day policy. The schedule itself is covered by `go test`, not here.
- `rotate` sends SIGHUP to this run's server pid and waits up to 5 s for a new `loaded` line. Exit `1` with `server: server did not reload` means the server kept the old keys: read `server.log` for a `load:` error.
- The rotator writes `current.b64` after each save, so a rejection is compared with the latest published value.
- The order of the guide matters: drive.sh saves, reloads, then publishes. Do not connect with `ring-N` before its `rotate` step printed `server: loaded`.
