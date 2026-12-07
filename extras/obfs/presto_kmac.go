// SPDX-License-Identifier: MIT-0

package obfs

import (
	"crypto/sha3"
	"encoding/binary"
)

// SP 800-108r1 §4.4: KMAC256(key, context, 8*size, label), with fixed
// output length (not KMACXOF). Only called at setup, for 16, 32 or 128 bytes.
func kmac256KDF(key []byte, context, label string, size int) []byte {
	const rate = 136 // cSHAKE256 rate in bytes
	h := sha3.NewCSHAKE256([]byte("KMAC"), []byte(label))

	// SP 800-185: bytepad(encode_string(key), rate). The prefix is
	// left_encode(rate) || left_encode(key length in bits).
	keyBits := kmacBitLength(len(key))
	prefix := []byte{1, rate, byte(len(keyBits))}
	prefix = append(prefix, keyBits...)
	h.Write(prefix)
	h.Write(key)
	var zeros [rate]byte
	padding := (rate - (len(prefix)+len(key))%rate) % rate
	h.Write(zeros[:padding])

	h.Write([]byte(context))
	outputBits := kmacBitLength(size)
	h.Write(outputBits)
	h.Write([]byte{byte(len(outputBits))}) // finish right_encode(L)
	out := make([]byte, size)
	h.Read(out)
	return out
}

// Minimal unsigned big-endian representation of a byte string's bit length.
func kmacBitLength(bytes int) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(bytes)*8)
	value := buf[:]
	for len(value) > 1 && value[0] == 0 {
		value = value[1:]
	}
	return value
}
