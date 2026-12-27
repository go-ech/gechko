package gechko

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/tls"
	"fmt"
	"regexp"
)

// clientPublicName matches the public names that crypto/tls clients accept: two labels or more.
// A client given only configs with another name fails the handshake.
var clientPublicName = regexp.MustCompile(`^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$`)

// Key is an ECH key: an ECHConfig and its HPKE private key.
type Key struct {
	// Config is the marshaled ECHConfig given to clients.
	Config []byte

	// PrivateKey is the HPKE private key, serialized as in RFC 9180 (SerializePrivateKey).
	PrivateKey []byte
}

// GenerateKey creates an X25519 key and its ECHConfig for publicName,
// with the cipher suite that every ECH implementation supports (RFC 9849, section 9):
// HKDF-SHA256 and AES-128-GCM.
//
// publicName must have two labels or more, and at most 253 bytes, as crypto/tls clients require:
// a single label such as "localhost" is refused.
//
// The caller chooses id: it must be unique among the keys a server accepts.
func GenerateKey(id uint8, publicName string) (*Key, error) {
	if len(publicName) > 253 || !clientPublicName.MatchString(publicName) {
		return nil, fmt.Errorf("gechko: public name %q is not accepted by TLS clients", publicName)
	}

	kem := hpke.DHKEM(ecdh.X25519())

	priv, err := kem.GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("gechko: generate key: %w", err)
	}

	privBytes, err := priv.Bytes()
	if err != nil {
		return nil, fmt.Errorf("gechko: serialize private key: %w", err)
	}

	cfg := Config{
		ID:           id,
		KEM:          kem.ID(),
		PublicKey:    priv.PublicKey().Bytes(),
		CipherSuites: []CipherSuite{{KDF: hpke.HKDFSHA256().ID(), AEAD: hpke.AES128GCM().ID()}},
		PublicName:   publicName,
	}

	config, err := cfg.Marshal()
	if err != nil {
		return nil, err
	}

	return &Key{Config: config, PrivateKey: privBytes}, nil
}

// TLSKey returns the key in the form of crypto/tls.
// sendAsRetry is true for a current key, and false for a retired key that is only used to decrypt.
func (k *Key) TLSKey(sendAsRetry bool) tls.EncryptedClientHelloKey {
	return tls.EncryptedClientHelloKey{
		Config:      k.Config,
		PrivateKey:  k.PrivateKey,
		SendAsRetry: sendAsRetry,
	}
}
