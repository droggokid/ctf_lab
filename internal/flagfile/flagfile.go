// Package flagfile encodes and decodes the challenge's encrypted flag artifact.
package flagfile

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
)

const textPrefix = "AEGIS-FLAG-1:"

// The key is bundled with the offline challenge and keeps the flag out of plaintext artifacts.
var key = [...]byte{
	0x29, 0x69, 0xe2, 0x05, 0xb2, 0xc6, 0xc0, 0x72, 0xd8, 0xf7, 0x6d, 0x62, 0xec, 0xde, 0x72, 0xaf,
	0xb0, 0x52, 0x8d, 0x9e, 0x1e, 0xbe, 0x31, 0xf9, 0x45, 0x59, 0x1a, 0x0b, 0x21, 0xcb, 0x8e, 0x6e,
}

func newAEAD() (cipher.AEAD, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func Encrypt(flag []byte) ([]byte, error) {
	aead, err := newAEAD()
	if err != nil {
		return nil, err
	}
	sealed := aead.Seal(nil, nil, flag, nil)
	return []byte(textPrefix + base64.StdEncoding.EncodeToString(sealed)), nil
}

func Decrypt(data []byte) ([]byte, error) {
	if encoded, ok := bytes.CutPrefix(data, []byte(textPrefix)); ok {
		sealed, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(encoded)))
		if err != nil {
			return nil, err
		}
		data = sealed
	}
	aead, err := newAEAD()
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nil, data, nil)
}
