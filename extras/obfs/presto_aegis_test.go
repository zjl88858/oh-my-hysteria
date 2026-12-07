// SPDX-License-Identifier: MIT-0

//go:build cgo

package obfs

import (
	"encoding/hex"
	"testing"

	"github.com/aegis-aead/go-libaegis/aegis128x2"
	"github.com/stretchr/testify/require"
)

func TestPrestoAegisWire(t *testing.T) {
	// Independent directional keys: Python hmac for HKDF, OpenSSL KMAC-256
	// with size:16 for KMAC (not a truncation of the 32-byte output).
	for _, tc := range []struct {
		variant, genomeVariant prestoVariant
		server                 bool
		key                    string
	}{
		{prestoAegis, prestoStandard, false, "1a9387f85f87bfc2af04c4b6b3cca352"},
		{prestoAegis, prestoStandard, true, "cfc3c127ba8181c82c6557ba898fa0af"},
		{prestoLiteAegis, prestoStandard, false, "01bc0b088bb97fc98749e17244963049"},
		{prestoLiteAegis, prestoStandard, true, "8d7228a394c95f3999175fffc3c803b1"},
		{prestoAegisKMAC, prestoKMAC, false, "cce242c6d090aacad461b5a025c601e9"},
		{prestoAegisKMAC, prestoKMAC, true, "9d2454c4e88c430afb4acb3658dd2be1"},
		{prestoLiteAegisKMAC, prestoKMAC, false, "f56494b7fb4c9a523d5e358893e7d0d1"},
		{prestoLiteAegisKMAC, prestoKMAC, true, "97f23be97651a2cfaf09e415c2f6fa74"},
	} {
		key, err := hex.DecodeString(tc.key)
		require.NoError(t, err)
		ref, err := aegis128x2.New(key, 16)
		require.NoError(t, err)
		c, err := tc.variant.newPrestoConn(new(blinkTestConn), PrestoOptions{Password: prestoTestPassword, Server: tc.server})
		require.NoError(t, err)
		genome, err := tc.genomeVariant.compilePrestoGenome(prestoTestPassword, tc.server)
		require.NoError(t, err)
		require.Equal(t, genome, c.genome)
		require.Equal(t, 76, c.frameOverhead)
		h := prestoHeaderFields{session: [16]byte{1}, born: 1, count: 1, total: 1, size: 1}
		wire, err := c.seal(h, []byte{42}, 77)
		require.NoError(t, err)
		require.Len(t, wire, 77)
		plain, err := ref.Open(nil, wire[:16], wire[16:], nil)
		require.NoError(t, err)
		got, payload, err := decodePrestoHeader(plain, 16)
		require.NoError(t, err)
		require.Equal(t, h, got)
		require.Equal(t, []byte{42}, payload)
		for _, offset := range []int{0, 16, 76} {
			wire[offset] ^= 1
			_, err = ref.Open(nil, wire[:16], wire[16:], nil)
			require.Error(t, err)
			wire[offset] ^= 1
		}
		// Cover validation is expressed in wire bytes for both nonce sizes.
		h.kind, h.total, h.size = prestoCover, 0, 0
		for _, size := range []int{160, 161} {
			wire, err = c.seal(h, nil, size)
			require.NoError(t, err)
			plain, err = ref.Open(nil, wire[:16], wire[16:], nil)
			require.NoError(t, err)
			_, _, err = decodePrestoHeader(plain, 16)
			if size == 160 {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, errPrestoFrame)
			}
		}
	}
}
