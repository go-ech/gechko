package gechko

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// stateFile records the keyring that the PEM files of a Dir hold.
const stateFile = "state.json"

type dirState struct {
	PublicName string    `json:"public_name"`
	RotatedAt  time.Time `json:"rotated_at"`
	// Configs are the ECHConfigs of the previous, current, and next keys.
	Configs [3][]byte `json:"configs"`
}

// Dir stores a Keyring as files with fixed names, for TLS servers that load ECH keys from files:
// previous.pem, current.pem, and next.pem (RFC 9934), and state.json.
//
// Configure the server once: current.pem sends retry configs, previous.pem and next.pem only decrypt.
// In Traefik, current.pem goes in echKeys, the other two in echDecryptOnlyKeys.
// The server must load the files again after each Save.
type Dir struct {
	Path string
}

// File returns the path of the PEM file of slot s.
func (d Dir) File(s Slot) string {
	return filepath.Join(d.Path, s.String()+".pem")
}

// Save writes the keyring: previous.pem, current.pem, next.pem, then state.json.
//
// Each file is replaced atomically, in that order, so an interrupted Save after a Rotate
// only overwrites a key that is retiring or already copied to the slot before:
// no key that a client may use is lost, and Load returns the finished rotation.
func (d Dir) Save(r *Keyring) error {
	if err := os.MkdirAll(d.Path, 0o700); err != nil {
		return fmt.Errorf("gechko: create key directory: %w", err)
	}

	for _, s := range []Slot{Previous, Current, Next} {
		data, err := r.keys[s].MarshalPEM()
		if err != nil {
			return err
		}

		if err := writeFile(d.File(s), data); err != nil {
			return err
		}
	}

	state, err := json.MarshalIndent(dirState{
		PublicName: r.publicName,
		RotatedAt:  r.rotatedAt,
		Configs:    [3][]byte{r.keys[Previous].Config, r.keys[Current].Config, r.keys[Next].Config},
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("gechko: encode key state: %w", err)
	}

	return writeFile(filepath.Join(d.Path, stateFile), append(state, '\n'))
}

// Load reads the keyring written by Save.
//
// Load never writes, so servers may call it while another process saves.
// If a Save after a Rotate was interrupted, Load returns the finished rotation with its time set to now:
// the servers may have loaded the new files late, so the next rotation waits a full period.
// Save the returned keyring to complete the directory.
// Load returns an error that wraps fs.ErrNotExist only when the directory has no state.json yet.
func (d Dir) Load(now time.Time) (*Keyring, error) {
	data, err := os.ReadFile(filepath.Join(d.Path, stateFile))
	if err != nil {
		return nil, fmt.Errorf("gechko: read key state: %w", err)
	}

	var state dirState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("gechko: decode %s: %w", stateFile, err)
	}

	var files [3]*Key

	for s := range files {
		files[s], err = d.loadKey(Slot(s))
		if err != nil {
			return nil, err
		}
	}

	r := &Keyring{publicName: state.PublicName, keys: files, rotatedAt: state.RotatedAt}

	// holds reports whether the file of slot file holds the key that state.json puts in slot key.
	holds := func(file, key Slot) bool {
		return bytes.Equal(files[file].Config, state.Configs[key])
	}

	if holds(Previous, Previous) && holds(Current, Current) && holds(Next, Next) {
		return r, nil
	}

	// A Save after a Rotate stopped before state.json. It writes previous.pem first,
	// so previous.pem already holds the old current key, and each later file holds
	// either the key of state.json or the key the rotation moved into its slot.
	var current, next *Key

	switch {
	case !holds(Previous, Current):
		return nil, fmt.Errorf("gechko: the key files of %s do not match %s", d.Path, stateFile)
	case holds(Current, Current) && holds(Next, Next):
		// Stopped after previous.pem: next.pem still holds the key that becomes current.
		current = files[Next]
	case holds(Current, Next) && holds(Next, Next):
		// Stopped after current.pem.
		current = files[Current]
	case holds(Current, Next) && !holds(Next, Current) && !holds(Next, Previous):
		// Stopped after next.pem: keep the new key.
		current, next = files[Current], files[Next]
	default:
		return nil, fmt.Errorf("gechko: the key files of %s do not match %s", d.Path, stateFile)
	}

	r.keys = [3]*Key{files[Previous], current, next}

	if next == nil {
		if r.keys[Next], err = r.newKey(); err != nil {
			return nil, err
		}
	}

	r.rotatedAt = now

	return r, nil
}

func (d Dir) loadKey(s Slot) (*Key, error) {
	data, err := os.ReadFile(d.File(s))
	if errors.Is(err, fs.ErrNotExist) {
		// Not fs.ErrNotExist: the keyring exists, and a caller that creates one would replace its keys.
		return nil, fmt.Errorf("gechko: %s is missing but %s exists", d.File(s), stateFile)
	}

	if err != nil {
		return nil, fmt.Errorf("gechko: read %s key: %w", s, err)
	}

	keys, _, err := ParsePEM(data)
	if err != nil {
		return nil, fmt.Errorf("gechko: %s: %w", d.File(s), err)
	}

	if len(keys) != 1 {
		return nil, fmt.Errorf("gechko: %s: got %d keys, want 1", d.File(s), len(keys))
	}

	return keys[0], nil
}

// writeFile replaces path atomically with data, readable by the owner only.
func writeFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return fmt.Errorf("gechko: write %s: %w", path, err)
	}

	tmp := f.Name()

	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}

	if closeErr := f.Close(); err == nil {
		err = closeErr
	}

	if err == nil {
		err = os.Rename(tmp, path)
	}

	if err != nil {
		_ = os.Remove(tmp)

		return fmt.Errorf("gechko: write %s: %w", path, err)
	}

	return syncDir(filepath.Dir(path))
}

// syncDir makes a rename in dir durable.
func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("gechko: sync %s: %w", dir, err)
	}

	err = f.Sync()
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}

	if err != nil && !errors.Is(err, os.ErrInvalid) {
		return fmt.Errorf("gechko: sync %s: %w", dir, err)
	}

	return nil
}
