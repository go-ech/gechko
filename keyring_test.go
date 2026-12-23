package gechko

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var start = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func newKeyring(t *testing.T) *Keyring {
	t.Helper()

	r, err := NewKeyring("public.example.com", start)
	if err != nil {
		t.Fatal(err)
	}

	return r
}

func rotate(t *testing.T, r *Keyring, now time.Time) {
	t.Helper()

	if err := r.Rotate(now); err != nil {
		t.Fatal(err)
	}
}

func configList(t *testing.T, k *Key) []byte {
	t.Helper()

	list, err := MarshalConfigList(k.Config)
	if err != nil {
		t.Fatal(err)
	}

	return list
}

func TestPolicy_Validate(t *testing.T) {
	if err := DefaultPolicy.Validate(); err != nil {
		t.Errorf("DefaultPolicy: %v", err)
	}

	short := Policy{RotateEvery: time.Hour, DNSTTL: time.Hour, PublishLag: time.Minute}
	if err := short.Validate(); err == nil {
		t.Error("a period shorter than the DNS cache was accepted")
	}

	if err := (Policy{}).Validate(); err == nil {
		t.Error("the zero policy was accepted")
	}
}

func TestKeyring_Due(t *testing.T) {
	r := newKeyring(t)

	if r.Due(start.Add(DefaultPolicy.RotateEvery-time.Second), DefaultPolicy) {
		t.Error("due before the period")
	}

	if !r.Due(start.Add(DefaultPolicy.RotateEvery), DefaultPolicy) {
		t.Error("not due after the period")
	}

	rotate(t, r, start.Add(DefaultPolicy.RotateEvery))

	if r.Due(start.Add(DefaultPolicy.RotateEvery), DefaultPolicy) {
		t.Error("due right after a rotation")
	}
}

func TestKeyring_rotateMovesKeys(t *testing.T) {
	r := newKeyring(t)
	current, next := r.Key(Current), r.Key(Next)

	rotate(t, r, start.Add(time.Hour))

	if r.Key(Previous) != current || r.Key(Current) != next {
		t.Error("rotate did not move current to previous and next to current")
	}

	if r.Key(Next) == next || r.Key(Next) == current {
		t.Error("rotate did not create a new next key")
	}

	if got := r.RotatedAt(); !got.Equal(start.Add(time.Hour)) {
		t.Errorf("RotatedAt: got %v", got)
	}
}

func TestKeyring_configIDsDiffer(t *testing.T) {
	r := newKeyring(t)

	for i := range 500 {
		ids := map[uint8]bool{}
		for _, s := range []Slot{Previous, Current, Next} {
			ids[configID(r.Key(s))] = true
		}

		if len(ids) != 3 {
			t.Fatalf("rotation %d: two keys share a config_id", i)
		}

		rotate(t, r, start)
	}
}

func TestKeyring_configListIsCurrent(t *testing.T) {
	r := newKeyring(t)

	list, err := r.ConfigList()
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(list, configList(t, r.Key(Current))) {
		t.Error("ConfigList is not the current key")
	}
}

// TestKeyring_clientsAcrossRotations follows the DNS value a client cached through rotations:
// a client keeps ECH with any value published since the last rotation, and a value cached
// longer than a period gets the current key as retry config.
func TestKeyring_clientsAcrossRotations(t *testing.T) {
	r := newKeyring(t)

	published, err := r.ConfigList()
	if err != nil {
		t.Fatal(err)
	}

	rotate(t, r, start.Add(DefaultPolicy.RotateEvery))

	// Still in DNS caches: the previous key decrypts it.
	state, err := handshake(t, published, r.TLSKeys())
	if err != nil || !state.ECHAccepted {
		t.Fatalf("value of the last period: accepted=%v err=%v", state.ECHAccepted, err)
	}

	// The new value, published after the servers loaded it.
	fresh, err := r.ConfigList()
	if err != nil {
		t.Fatal(err)
	}

	state, err = handshake(t, fresh, r.TLSKeys())
	if err != nil || !state.ECHAccepted {
		t.Fatalf("current value: accepted=%v err=%v", state.ECHAccepted, err)
	}

	rotate(t, r, start.Add(2*DefaultPolicy.RotateEvery))

	_, err = handshake(t, published, r.TLSKeys())

	var rejection *tls.ECHRejectionError
	if !errors.As(err, &rejection) {
		t.Fatalf("value two periods old: got %v, want an ECH rejection", err)
	}

	if !bytes.Equal(rejection.RetryConfigList, configList(t, r.Key(Current))) {
		t.Error("the retry config is not the current key")
	}
}

// TestKeyring_nextDecryptsBeforePublication checks the order the keyring relies on:
// servers load the next key one period before DNS publishes it.
func TestKeyring_nextDecryptsBeforePublication(t *testing.T) {
	r := newKeyring(t)
	loaded := r.TLSKeys()

	rotate(t, r, start.Add(DefaultPolicy.RotateEvery))

	published, err := r.ConfigList()
	if err != nil {
		t.Fatal(err)
	}

	// A server that has not loaded the rotation yet.
	state, err := handshake(t, published, loaded)
	if err != nil || !state.ECHAccepted {
		t.Fatalf("server one rotation behind: accepted=%v err=%v", state.ECHAccepted, err)
	}
}

func TestDir_saveLoad(t *testing.T) {
	d := Dir{Path: filepath.Join(t.TempDir(), "keys")}
	r := newKeyring(t)

	if err := d.Save(r); err != nil {
		t.Fatal(err)
	}

	got, err := d.Load(start.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}

	assertSameKeyring(t, got, r)

	if !got.RotatedAt().Equal(start) {
		t.Errorf("RotatedAt: got %v, want %v", got.RotatedAt(), start)
	}

	for _, s := range []Slot{Previous, Current, Next} {
		info, err := os.Stat(d.File(s))
		if err != nil {
			t.Fatal(err)
		}

		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v, want 0600", d.File(s), info.Mode().Perm())
		}
	}
}

func TestDir_loadEmpty(t *testing.T) {
	_, err := Dir{Path: t.TempDir()}.Load(start)
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("got %v, want fs.ErrNotExist", err)
	}
}

// TestDir_loadMissingKey runs the guide's "create a keyring if there is none" code
// on a keyring with a missing PEM file, and checks that it does not replace the keys in use.
func TestDir_loadMissingKey(t *testing.T) {
	d := Dir{Path: t.TempDir()}

	if err := d.Save(newKeyring(t)); err != nil {
		t.Fatal(err)
	}

	if err := os.Remove(d.File(Previous)); err != nil {
		t.Fatal(err)
	}

	_, err := d.Load(start)
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("got %v, want an error that does not wrap fs.ErrNotExist", err)
	}
}

// TestDir_filesAreRFC9934 reads the files the way a file-loading server does.
func TestDir_filesAreRFC9934(t *testing.T) {
	d := Dir{Path: t.TempDir()}
	r := newKeyring(t)

	if err := d.Save(r); err != nil {
		t.Fatal(err)
	}

	for _, s := range []Slot{Previous, Current, Next} {
		data, err := os.ReadFile(d.File(s))
		if err != nil {
			t.Fatal(err)
		}

		keys, _, err := ParsePEM(data)
		if err != nil {
			t.Fatal(err)
		}

		if len(keys) != 1 || !bytes.Equal(keys[0].PrivateKey, r.Key(s).PrivateKey) {
			t.Errorf("%s does not hold the %s key", d.File(s), s)
		}
	}
}

// TestDir_interruptedSave stops a Save after a Rotate after each file,
// and checks that Load finishes the rotation without losing a key a client may use,
// without writing, and that saving its result completes the directory.
func TestDir_interruptedSave(t *testing.T) {
	for written := range 3 {
		t.Run(Slot(written).String(), func(t *testing.T) {
			d := Dir{Path: t.TempDir()}
			r := newKeyring(t)

			if err := d.Save(r); err != nil {
				t.Fatal(err)
			}

			old := snapshot(r)
			rotate(t, r, start.Add(DefaultPolicy.RotateEvery))

			// What Save writes before it stops: previous.pem, then current.pem, then next.pem.
			for s := Previous; s <= Slot(written); s++ {
				data, err := r.Key(s).MarshalPEM()
				if err != nil {
					t.Fatal(err)
				}

				if err := os.WriteFile(d.File(s), data, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			now := start.Add(DefaultPolicy.RotateEvery + time.Hour)
			before := readDir(t, d)

			got, err := d.Load(now)
			if err != nil {
				t.Fatal(err)
			}

			if !sameKey(got.Key(Previous), old[Current]) || !sameKey(got.Key(Current), old[Next]) {
				t.Error("Load did not finish the rotation")
			}

			if sameKey(got.Key(Next), old[Next]) || sameKey(got.Key(Next), old[Current]) {
				t.Error("the next key is not new")
			}

			if Slot(written) == Next && !sameKey(got.Key(Next), r.Key(Next)) {
				t.Error("Load replaced a next key that was already written")
			}

			if !got.RotatedAt().Equal(now) {
				t.Errorf("RotatedAt: got %v, want the load time %v", got.RotatedAt(), now)
			}

			// Servers may call Load while the rotator saves: Load must not write.
			if after := readDir(t, d); !maps.Equal(after, before) {
				t.Error("Load changed the directory")
			}

			if err := d.Save(got); err != nil {
				t.Fatal(err)
			}

			again, err := d.Load(now.Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}

			assertSameKeyring(t, again, got)
		})
	}
}

func TestDir_mismatchedFiles(t *testing.T) {
	d := Dir{Path: t.TempDir()}

	if err := d.Save(newKeyring(t)); err != nil {
		t.Fatal(err)
	}

	stranger, err := GenerateKey(0, "public.example.com")
	if err != nil {
		t.Fatal(err)
	}

	data, err := stranger.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(d.File(Current), data, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := d.Load(start); err == nil {
		t.Error("Load accepted a current.pem from another keyring")
	}
}

// readDir returns the content of each file in d.
func readDir(t *testing.T, d Dir) map[string]string {
	t.Helper()

	entries, err := os.ReadDir(d.Path)
	if err != nil {
		t.Fatal(err)
	}

	files := make(map[string]string, len(entries))

	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(d.Path, e.Name()))
		if err != nil {
			t.Fatal(err)
		}

		files[e.Name()] = string(data)
	}

	return files
}

func snapshot(r *Keyring) [3]*Key {
	return [3]*Key{r.Key(Previous), r.Key(Current), r.Key(Next)}
}

func sameKey(a, b *Key) bool {
	return bytes.Equal(a.Config, b.Config) && bytes.Equal(a.PrivateKey, b.PrivateKey)
}

func assertSameKeyring(t *testing.T, got, want *Keyring) {
	t.Helper()

	if got.PublicName() != want.PublicName() {
		t.Errorf("PublicName: got %q, want %q", got.PublicName(), want.PublicName())
	}

	for _, s := range []Slot{Previous, Current, Next} {
		if !sameKey(got.Key(s), want.Key(s)) {
			t.Errorf("%s key differs", s)
		}
	}
}
