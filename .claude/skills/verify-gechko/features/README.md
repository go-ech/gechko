# gechko verification map

This directory is the maintained source for verifying what gechko users rely on. Read this index, then use the matching feature file as the recipe.

## Baseline preconditions

- Launch with `eval "$(.claude/skills/verify-gechko/bin/launch.sh)"` from the repository root.
- `bin/doctor.sh "$RUN_DIR"` prints `HEALTHY`.
- The run directory holds `current.b64`, `retired.b64`, `removed.b64`, `ca.pem`, and `addr`, written by this run's server.
- [keyring.md](keyring.md) needs its own instance: `launch.sh keyring`. The baseline keys do not exist in that mode.

## Driving conventions

- Drive only through `bin/drive.sh`, so every action lands in `$EVIDENCE_DIR`.
- Use the labels given in each recipe, so evidence files have stable names.
- Treat the published values as opaque base64 strings, as a DNS record would hold them.

## Proof and skip reporting

- Report the label, the JSON fields that prove the end state, and `$EVIDENCE_DIR`.
- A connect proof needs the client and the server side (`clientECHAccepted`, `server.echAccepted`, `server.serverName`).
- If a recipe cannot run (for example the docs site is not on this branch), report the command tried and the missing precondition.

## Features

| Feature | File | Entry points |
|---|---|---|
| Key generation and ECH handshake | [key-generation.md](key-generation.md) | `GenerateKey`, `Key.TLSKey` |
| Published value encoding | [config-encoding.md](config-encoding.md) | `MarshalConfigList`, `ParseConfigList`, `ParseConfig`, `Config.Marshal` |
| Rotation: retired key | [rotation.md](rotation.md) | `Key.TLSKey(false)` |
| Keyring rotation with key files | [keyring.md](keyring.md) | `Dir.Load`, `NewKeyring`, `Keyring.Rotate`, `Dir.Save`, `Keyring.ConfigList`, `ParsePEM` |
| Retry after key removal | [retry.md](retry.md) | current key with `SendAsRetry: true` |
| Documentation site | [docs-site.md](docs-site.md) | `docs/` Hugo site |
