package gechko

import (
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"time"
)

// Policy is the schedule of a Keyring.
type Policy struct {
	// RotateEvery is the time between two rotations.
	RotateEvery time.Duration

	// DNSTTL is the TTL of the DNS HTTPS record that publishes the current key.
	DNSTTL time.Duration

	// PublishLag is the time a new record takes to reach the DNS servers.
	PublishLag time.Duration
}

// DefaultPolicy rotates every 7 days, for a record with a TTL of one hour.
var DefaultPolicy = Policy{
	RotateEvery: 7 * 24 * time.Hour,
	DNSTTL:      time.Hour,
	PublishLag:  10 * time.Minute,
}

// Validate reports whether a key stays long enough on the server after DNS stopped publishing it:
// RotateEvery must be longer than DNSTTL plus PublishLag.
func (p Policy) Validate() error {
	if p.RotateEvery <= 0 || p.DNSTTL < 0 || p.PublishLag < 0 {
		return errors.New("gechko: policy durations must be positive")
	}

	if p.RotateEvery <= p.DNSTTL+p.PublishLag {
		return fmt.Errorf("gechko: RotateEvery (%s) must be longer than DNSTTL plus PublishLag (%s)",
			p.RotateEvery, p.DNSTTL+p.PublishLag)
	}

	return nil
}

// Slot is the place of a key in a Keyring.
type Slot int

// A key moves from Next to Current to Previous, one slot at each rotation.
const (
	// Previous was published in DNS until the last rotation: it decrypts the clients that still cache it.
	Previous Slot = iota

	// Current is published in DNS and sent to the clients that must retry.
	Current

	// Next is published at the next rotation: servers load it one period before, so they can decrypt it from the start.
	Next
)

var slotNames = [...]string{Previous: "previous", Current: "current", Next: "next"}

func (s Slot) String() string {
	if s < Previous || s > Next {
		return fmt.Sprintf("Slot(%d)", int(s))
	}

	return slotNames[s]
}

// Keyring holds the three keys of a server: previous, current, and next.
//
// Rotate moves each key one slot: previous takes current, current takes next, and next is a new key.
// No client loses ECH as long as every server loads the keys after each rotation,
// and DNS publishes ConfigList after the servers loaded it.
type Keyring struct {
	publicName string
	keys       [3]*Key
	rotatedAt  time.Time
}

// NewKeyring creates a keyring with three new keys for publicName.
func NewKeyring(publicName string, now time.Time) (*Keyring, error) {
	r := &Keyring{publicName: publicName, rotatedAt: now}

	for s := range r.keys {
		key, err := r.newKey()
		if err != nil {
			return nil, err
		}

		r.keys[s] = key
	}

	return r, nil
}

// PublicName returns the public name of the keys.
func (r *Keyring) PublicName() string {
	return r.publicName
}

// Key returns the key in slot s.
func (r *Keyring) Key(s Slot) *Key {
	return r.keys[s]
}

// RotatedAt returns the time of the last rotation, or the creation time of the keyring.
func (r *Keyring) RotatedAt() time.Time {
	return r.rotatedAt
}

// Due reports whether the policy asks for a rotation at now.
func (r *Keyring) Due(now time.Time, p Policy) bool {
	return now.Sub(r.rotatedAt) >= p.RotateEvery
}

// Rotate moves each key one slot and creates a new next key.
// After Rotate, save the keyring, let every server load it, then publish ConfigList in DNS.
func (r *Keyring) Rotate(now time.Time) error {
	r.keys[Previous], r.keys[Current], r.keys[Next] = r.keys[Current], r.keys[Next], nil

	key, err := r.newKey()
	if err != nil {
		return err
	}

	r.keys[Next] = key
	r.rotatedAt = now

	return nil
}

// TLSKeys returns the keys for tls.Config.EncryptedClientHelloKeys:
// the current key is sent as retry config, the other two only decrypt.
func (r *Keyring) TLSKeys() []tls.EncryptedClientHelloKey {
	return []tls.EncryptedClientHelloKey{
		r.keys[Current].TLSKey(true),
		r.keys[Next].TLSKey(false),
		r.keys[Previous].TLSKey(false),
	}
}

// ConfigList returns the value to publish in the "ech" parameter of the DNS HTTPS record: the current key only.
func (r *Keyring) ConfigList() ([]byte, error) {
	return MarshalConfigList(r.keys[Current].Config)
}

// newKey creates a key whose config_id differs from the other keys of the keyring,
// so a client config never matches two keys.
func (r *Keyring) newKey() (*Key, error) {
	used := make(map[uint8]bool, len(r.keys))

	for _, key := range r.keys {
		if key != nil {
			used[configID(key)] = true
		}
	}

	for {
		var b [1]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, fmt.Errorf("gechko: choose config id: %w", err)
		}

		if !used[b[0]] {
			return GenerateKey(b[0], r.publicName)
		}
	}
}

// configID reads the config_id of a key generated or parsed by gechko.
func configID(k *Key) uint8 {
	cfg, err := ParseConfig(k.Config)
	if err != nil {
		panic(fmt.Sprintf("gechko: invalid config in keyring: %v", err))
	}

	return cfg.ID
}
