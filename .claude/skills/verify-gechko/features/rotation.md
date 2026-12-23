# Rotation: retired key

During a rotation, the old key stays on the server with `SendAsRetry: false` until DNS caches expire. A client with the old published value must still connect with ECH.

## Sub-features

- `rotation-retired-accept`: a client with the retired key's value gets ECH accepted.

## How to get to it (user POV)

- Follow the Rotate keys guide: new key as current, old key as retired, publish the new value, wait the TTL.

## Driving it with drive.sh

Preconditions: baseline (the server loads `current` with `SendAsRetry: true` and `retired` with `SendAsRetry: false`).

- **Retired value.** Run `bin/drive.sh "$RUN_DIR" "$EVIDENCE_DIR" rotation-retired connect -config retired`.
  Expect `result: connected`, `clientECHAccepted: true`, `server.echAccepted: true`, `server.serverName: inner.example.test`.

## Gotchas

- This recipe checks the key states a user sets by hand. The keyring, which sets them, is in [keyring.md](keyring.md).
