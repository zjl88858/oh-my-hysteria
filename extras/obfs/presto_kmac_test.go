// SPDX-License-Identifier: MIT-0

package obfs

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
)

// OpenSSL EVP_MAC KMAC-256 vectors. For 128-byte outputs the expected value
// is the SHA-256 digest. A 131-byte password fills bytepad's block exactly.
func TestPrestoKMACKeySchedule(t *testing.T) {
	for _, tc := range []struct {
		key   []byte
		label string
		size  int
		want  string
	}{
		{prestoTestPassword, "aead/client-to-server", 32, "90c27a4b55afab00b60b6d6882d65add5aa69b5b53d3cb803d7102225d421374"},
		{prestoTestPassword, "lite/aead/server-to-client", 32, "ddac4268437f1f8f9c0782555852976bfa99cfab34cb3445eaf2ef15ccd5312e"},
		{prestoTestPassword, "genome/client-to-server", 128, "3a828bcc1b68f243aff620793e81b5a35ae444461aca35f96577c473284d17c3"},
		{bytes.Repeat([]byte("A"), 131), "genome/server-to-client", 128, "111f7ab66f235490d95ec2f8cd0e6b6db4f584d20b5d320d68b8b696f80d871d"},
		{bytes.Repeat([]byte("A"), 132), "genome/server-to-client", 128, "495ca6c1f9786f65b0bc2c84877033aa2cb3503d4e6c603b635afdc702d9e387"},
	} {
		got, err := prestoKMAC.derive(tc.key, tc.label, tc.size)
		require.NoError(t, err)
		require.Len(t, got, tc.size)
		if tc.size == 128 {
			digest := sha256.Sum256(got)
			got = digest[:]
		}
		require.Equal(t, tc.want, hex.EncodeToString(got))
	}
	for _, server := range []bool{false, true} {
		old, err := prestoStandard.compilePrestoGenome(prestoTestPassword, server)
		require.NoError(t, err)
		current, err := prestoKMAC.compilePrestoGenome(prestoTestPassword, server)
		require.NoError(t, err)
		require.NotEqual(t, old, current)
	}
}
