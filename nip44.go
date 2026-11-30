package deadhop

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/bits"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"golang.org/x/crypto/chacha20"
)

// NIP-44 version 2: encrypted direct payloads.

var errNIP44 = errors.New("nip44: invalid payload")

// conversationKey is HKDF-extract(salt "nip44-v2", the shared x coordinate).
func conversationKey(sk *btcec.PrivateKey, pub *btcec.PublicKey) ([32]byte, error) {
	shared := btcec.GenerateSharedSecret(sk, pub) // the x coordinate
	prk, err := hkdf.Extract(sha256.New, shared, []byte("nip44-v2"))
	var key [32]byte
	if err != nil || len(prk) != 32 {
		return key, errNIP44
	}
	copy(key[:], prk)
	return key, nil
}

// conversationKeyHex is conversationKey for a hex x-only public key.
func conversationKeyXOnly(sk *btcec.PrivateKey, xonlyPub []byte) ([32]byte, error) {
	pub, err := schnorr.ParsePubKey(xonlyPub)
	if err != nil {
		return [32]byte{}, errNIP44
	}
	return conversationKey(sk, pub)
}

func messageKeys(convKey [32]byte, nonce []byte) (chachaKey, chachaNonce, hmacKey []byte, err error) {
	keys, err := hkdf.Expand(sha256.New, convKey[:], string(nonce), 76)
	if err != nil {
		return nil, nil, nil, err
	}
	return keys[:32], keys[32:44], keys[44:76], nil
}

func paddedLen(n int) int {
	if n <= 32 {
		return 32
	}
	next := 1 << bits.Len(uint(n-1))
	chunk := 32
	if next > 256 {
		chunk = next / 8
	}
	return chunk * ((n-1)/chunk + 1)
}

func pad(plaintext []byte) ([]byte, error) {
	n := len(plaintext)
	if n < 1 || n > 65535 {
		return nil, errors.New("nip44: plaintext must be 1 to 65535 bytes")
	}
	out := make([]byte, 2+paddedLen(n))
	binary.BigEndian.PutUint16(out, uint16(n))
	copy(out[2:], plaintext)
	return out, nil
}

func unpad(padded []byte) ([]byte, error) {
	if len(padded) < 2 {
		return nil, errNIP44
	}
	n := int(binary.BigEndian.Uint16(padded))
	if n == 0 || len(padded) != 2+paddedLen(n) || 2+n > len(padded) {
		return nil, errNIP44
	}
	return padded[2 : 2+n], nil
}

func hmacAAD(key, nonce, ciphertext []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(nonce)
	m.Write(ciphertext)
	return m.Sum(nil)
}

// nip44Encrypt encrypts with a random nonce.
func nip44Encrypt(convKey [32]byte, plaintext []byte) (string, error) {
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return nip44EncryptNonce(convKey, plaintext, nonce)
}

func nip44EncryptNonce(convKey [32]byte, plaintext, nonce []byte) (string, error) {
	ck, cn, hk, err := messageKeys(convKey, nonce)
	if err != nil {
		return "", err
	}
	padded, err := pad(plaintext)
	if err != nil {
		return "", err
	}
	c, err := chacha20.NewUnauthenticatedCipher(ck, cn)
	if err != nil {
		return "", err
	}
	c.XORKeyStream(padded, padded)
	out := make([]byte, 0, 1+32+len(padded)+32)
	out = append(out, 2)
	out = append(out, nonce...)
	out = append(out, padded...)
	out = append(out, hmacAAD(hk, nonce, padded)...)
	return base64.StdEncoding.EncodeToString(out), nil
}

func nip44Decrypt(convKey [32]byte, payload string) ([]byte, error) {
	if len(payload) == 0 || payload[0] == '#' || len(payload) < 132 || len(payload) > 87472 {
		return nil, errNIP44
	}
	data, err := base64.StdEncoding.DecodeString(payload)
	if err != nil || len(data) < 99 || len(data) > 65603 || data[0] != 2 {
		return nil, errNIP44
	}
	nonce, ct, mac := data[1:33], data[33:len(data)-32], data[len(data)-32:]
	ck, cn, hk, err := messageKeys(convKey, nonce)
	if err != nil {
		return nil, errNIP44
	}
	if !hmac.Equal(mac, hmacAAD(hk, nonce, ct)) {
		return nil, errNIP44
	}
	c, err := chacha20.NewUnauthenticatedCipher(ck, cn)
	if err != nil {
		return nil, errNIP44
	}
	padded := make([]byte, len(ct))
	c.XORKeyStream(padded, ct)
	return unpad(padded)
}
