package deadhop

import (
	"encoding/hex"
	"errors"
	"regexp"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// ErrInvalidConfig is returned by ParseConfig and New when the service's key
// or relays are unusable.
//
//lint:ignore ST1005 the text is shared word for word with the other deadhop clients
var ErrInvalidConfig = errors.New(`Invalid deadhop service config: it needs "server_pubkey" (hex or npub) and "relays" (ws:// or wss:// URLs).`)

// ErrInvalidServerKey is returned by New when the server key has the right
// form but is not a valid public key (no point on the curve has it as x).
//
//lint:ignore ST1005 the text is shared word for word with the other deadhop clients
var ErrInvalidServerKey = errors.New("Invalid deadhop service config: the server key is not a valid public key.")

// ErrInvalidSecretKey is returned by New when Options.SecretKey is neither an
// nsec nor a 64-character hex secret key.
//
//lint:ignore ST1005 the text is shared word for word with the other deadhop clients
var ErrInvalidSecretKey = errors.New("Enter an nsec or a 64-character hex secret key")

var (
	hex64     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	anyHex64  = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	relayURL  = regexp.MustCompile(`^wss?://[^` + pySpace + `]+$`)
	maxRelays = 8
)

// ServiceConfig is where to reach a deadhop service.
type ServiceConfig struct {
	// ServerPubkey is the service's public key, lowercase hex.
	ServerPubkey string
	// Relays are the 1 to 8 ws:// or wss:// relays shared with the service,
	// exactly as given.
	Relays []string
}

// NormalizePubkey accepts a hex key, npub or nprofile (with or without a
// "nostr:" prefix) and returns lowercase hex. ok is false if value is none of
// those.
func NormalizePubkey(value string) (hexKey string, ok bool) {
	v := strings.TrimPrefix(pyStrip(value), "nostr:")
	if lower := strings.ToLower(v); hex64.MatchString(lower) {
		return lower, true
	}
	var key []byte
	switch {
	case strings.HasPrefix(v, "npub1"):
		hrp, data, err := bech32Decode(v)
		if err != nil || hrp != "npub" || len(data) != 32 {
			return "", false
		}
		key = data
	case strings.HasPrefix(v, "nprofile1"):
		hrp, data, err := bech32Decode(v)
		if err != nil || hrp != "nprofile" {
			return "", false
		}
		key = profilePubkey(data)
	}
	if key == nil {
		return "", false
	}
	// A bech32 key must be a point on the curve.
	if !validXOnly(key) {
		return "", false
	}
	return hex.EncodeToString(key), true
}

// profilePubkey finds the public key (TLV type 0) in an nprofile.
func profilePubkey(tlv []byte) []byte {
	for len(tlv) >= 2 {
		t, l := tlv[0], int(tlv[1])
		if len(tlv) < 2+l {
			return nil
		}
		if t == 0 {
			if l != 32 {
				return nil
			}
			return tlv[2:34]
		}
		tlv = tlv[2+l:]
	}
	return nil
}

// ParseConfig checks where to reach the service. It returns ErrInvalidConfig
// if the key is not a hex key, npub or nprofile, or the relays are not 1 to 8
// ws:// or wss:// URLs.
func ParseConfig(serverPubkey string, relays []string) (ServiceConfig, error) {
	key, ok := NormalizePubkey(serverPubkey)
	if !ok || len(relays) < 1 || len(relays) > maxRelays {
		return ServiceConfig{}, ErrInvalidConfig
	}
	for _, r := range relays {
		if !relayURL.MatchString(r) {
			return ServiceConfig{}, ErrInvalidConfig
		}
	}
	return ServiceConfig{ServerPubkey: key, Relays: append([]string(nil), relays...)}, nil
}

// parseSecret parses an nsec or a 64-character hex secret key.
func parseSecret(value string) (*btcec.PrivateKey, error) {
	v := pyStrip(value)
	var raw []byte
	switch {
	case anyHex64.MatchString(v):
		raw, _ = hex.DecodeString(v)
	case strings.HasPrefix(v, "nsec1"):
		hrp, data, err := bech32Decode(v)
		if err == nil && hrp == "nsec" && len(data) == 32 {
			raw = data
		}
	}
	if raw == nil {
		return nil, ErrInvalidSecretKey
	}
	var k btcec.ModNScalar
	if overflow := k.SetByteSlice(raw); overflow || k.IsZero() {
		return nil, ErrInvalidSecretKey
	}
	return btcec.PrivKeyFromScalar(&k), nil
}

func xonly(sk *btcec.PrivateKey) string {
	return hex.EncodeToString(schnorr.SerializePubKey(sk.PubKey()))
}

func validXOnly(key []byte) bool {
	_, err := schnorr.ParsePubKey(key)
	return err == nil
}
