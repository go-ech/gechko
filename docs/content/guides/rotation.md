---
title: "Rotate keys"
weight: 20
---

An ECH key protects the privacy of past and future connections: change it regularly.
The difficulty is the DNS cache: after a change, some clients still use the old value for up to the TTL of the record.

## The steps

Go's `crypto/tls` handles this with two kinds of keys:

- **current** keys (`SendAsRetry: true`): used to decrypt, and sent to clients that need to retry.
- **retired** keys (`SendAsRetry: false`): only used to decrypt.

To rotate:

1. Create a new key with a new `config_id`.
2. Use both keys on every server: the new one as current, the old one as retired.

   ```go
   keys := []tls.EncryptedClientHelloKey{
   	newKey.TLSKey(true),  // current
   	oldKey.TLSKey(false), // retired: only decrypts
   }
   ```

3. Publish the new value in DNS.
4. Wait at least the TTL of the record, plus a margin.
5. Remove the old key.

A client that still has the old value after step 5 is not broken:
the server answers with the public name and sends the current key, and the client retries.

## How often

RFC 9849 gives no period, and warns that very frequent changes make clients easier to tell apart (section 10.3).
Caddy rotates every 30 days.
gechko's `DefaultPolicy` rotates every 7 days: with a keyring, a key lives three periods (next, current, previous), so three weeks.
Set `RotateEvery` to 30 days to match Caddy.

## With a keyring

`Keyring` runs these steps with three keys.
The next key is on the servers one period before DNS publishes it,
and the previous key stays one period after DNS stopped publishing it.

| Slot | `SendAsRetry` | In DNS |
|---|---|---|
| previous | `false` | until the last rotation |
| current | `true` | now |
| next | `false` | from the next rotation |

```go
dir := gechko.Dir{Path: "/etc/ech"}

ring, err := dir.Load(time.Now())
if errors.Is(err, fs.ErrNotExist) {
	ring, err = gechko.NewKeyring("public.example.com", time.Now())
}
if err != nil {
	return err
}

if ring.Due(time.Now(), gechko.DefaultPolicy) {
	if err := ring.Rotate(time.Now()); err != nil {
		return err
	}
}

if err := dir.Save(ring); err != nil {
	return err
}

// 1. Reload the servers: they read previous.pem, current.pem, and next.pem.
// 2. Then publish the new value in DNS.
list, err := ring.ConfigList()
```

A Go server can use `ring.TLSKeys()` for `tls.Config.EncryptedClientHelloKeys` instead of the files.

The order matters: publish in DNS only after every server loaded the files.
A server that has not loaded them yet still decrypts the new value, because it was its next key,
but a server that misses two rotations rejects the published value, and every client pays a retry.

`Policy.Validate` checks that the period is longer than the TTL of the record plus the time a change takes to reach DNS.

## Servers that load files

`Dir` writes `previous.pem`, `current.pem`, and `next.pem` ([RFC 9934](https://www.rfc-editor.org/info/rfc9934)).
The names never change: configure the server once.
For Traefik, `current.pem` goes in `echKeys`, the two others in `echDecryptOnlyKeys`.

Each file is replaced atomically.
If a save stops halfway, `Dir.Load` returns the finished rotation and counts the period from the load,
so the next rotation still waits for the servers. Save it to complete the files.
`Dir.Load` never writes, so a server can load the keyring while another process saves it.

## Automation

gechko will run these steps on a schedule and give the keys to `tls.Config` without restart.
