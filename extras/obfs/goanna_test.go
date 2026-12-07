// SPDX-License-Identifier: MIT-0

package obfs

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/aegis-aead/go-libaegis/common"
	"github.com/stretchr/testify/require"
)

var goannaTestPassword = []byte("goanna test only shared password 12345")

func newGoannaTest(t testing.TB, server bool) (*goannaPacketConn, *blinkTestConn) {
	t.Helper()
	if !common.Available {
		t.Skip("Goanna needs cgo")
	}
	raw := &blinkTestConn{}
	c, err := WrapPacketConnGoanna(raw, goannaTestPassword, server)
	require.NoError(t, err)
	return c.(*goannaPacketConn), raw
}

func TestGoannaSingleErasure(t *testing.T) {
	tx, wire := newGoannaTest(t, false)
	for _, size := range []int{2, 3, 53, 1199, 1200} {
		payload := make([]byte, size)
		rand.Read(payload)
		payload[0] |= 0x80
		wire.output = nil
		n, err := tx.WriteTo(payload, blinkServerAddr)
		require.NoError(t, err)
		require.Equal(t, size, n)
		require.Len(t, wire.output, 3)
		for id, frame := range wire.output {
			require.Len(t, frame, (size+1)/2+51)
			// Each pair in reverse order, including the repair symbol alone
			// with either source. Late duplicates must not redeliver.
			rx, raw := newGoannaTest(t, true)
			other := wire.output[(id+2)%3]
			for _, p := range [][]byte{frame, frame, other, other, wire.output[(id+1)%3]} {
				raw.input = append(raw.input, blinkTestPacket{p, blinkClientAddr})
			}
			got := make([]byte, size)
			n, addr, err := rx.ReadFrom(got)
			require.NoError(t, err)
			require.Equal(t, blinkClientAddr, addr)
			require.Equal(t, payload, got[:n])
			_, _, err = rx.ReadFrom(got)
			require.ErrorIs(t, err, io.EOF)
		}
	}
}

func TestGoannaFastPathAndAuthentication(t *testing.T) {
	tx, wire := newGoannaTest(t, true)
	rx, raw := newGoannaTest(t, false)
	packet := bytes.Repeat([]byte{0x40}, 1200)
	for range 2 {
		n, err := tx.WriteTo(packet, blinkClientAddr)
		require.NoError(t, err)
		require.Equal(t, len(packet), n)
	}
	require.Len(t, wire.output, 2)
	frame := wire.output[0]
	require.Len(t, frame, 1232)
	require.NotEqual(t, frame[:16], wire.output[1][:16])
	for _, off := range []int{0, 16, len(frame) - 1} {
		bad := bytes.Clone(frame)
		bad[off] ^= 1
		raw.input = append(raw.input, blinkTestPacket{bad, blinkServerAddr})
	}
	wire.input = []blinkTestPacket{{frame, blinkServerAddr}} // reflected direction
	_, _, err := tx.ReadFrom(packet)
	require.ErrorIs(t, err, io.EOF)
	_, _, err = rx.ReadFrom(packet)
	require.ErrorIs(t, err, io.EOF)
	raw.input = []blinkTestPacket{{frame, blinkServerAddr}}
	out := make([]byte, len(packet))
	n, _, err := rx.ReadFrom(out)
	require.NoError(t, err)
	require.Equal(t, packet, out[:n])
	require.Zero(t, rx.blocks.Len())
	_, err = tx.WriteTo(make([]byte, 1201), blinkClientAddr)
	require.Error(t, err)
	wire.short = true
	_, err = tx.WriteTo(packet, blinkClientAddr)
	require.ErrorIs(t, err, io.ErrShortWrite)
}

func TestGoannaBlockBounds(t *testing.T) {
	c, _ := newGoannaTest(t, true)
	addr := netip.MustParseAddrPort("127.0.0.1:1")
	frame := make([]byte, goannaHeader+1)
	frame[0], frame[2], frame[goannaHeader] = 0x80, 2, 0xc0
	now := time.Now()
	for id := range goannaMaxBlocks + 10 {
		binary.BigEndian.PutUint32(frame[3:7], uint32(id))
		require.Nil(t, c.acceptSymbol(addr, frame, now))
	}
	require.Equal(t, goannaMaxBlocks, c.blocks.Len())
	frame[0] = 0x81
	require.Nil(t, c.acceptSymbol(addr, frame, now.Add(goannaBlockTTL)))
	require.Equal(t, 1, c.blocks.Len())
	frame[0] = 0x80
	require.Nil(t, c.acceptSymbol(netip.MustParseAddrPort("127.0.0.1:2"), frame, now.Add(goannaBlockTTL)))
}

func TestGoannaRejectsUnauthenticatedFEC(t *testing.T) {
	tx, wire := newGoannaTest(t, false)
	rx, raw := newGoannaTest(t, true)
	payload := quicLong(1199)
	_, err := tx.WriteTo(payload, blinkServerAddr)
	require.NoError(t, err)
	wrong, err := WrapPacketConnGoanna(wire, bytes.Repeat([]byte{0xff}, 32), false)
	require.NoError(t, err)
	_, err = wrong.WriteTo(payload, blinkServerAddr)
	require.NoError(t, err)
	for _, frame := range wire.output[3:] {
		raw.input = append(raw.input, blinkTestPacket{frame, blinkClientAddr})
	}
	badRepair := bytes.Clone(wire.output[2])
	badRepair[len(badRepair)-1] ^= 1
	raw.input = append(raw.input, blinkTestPacket{badRepair, blinkClientAddr})
	out := make([]byte, 1200)
	_, _, err = rx.ReadFrom(out)
	require.ErrorIs(t, err, io.EOF)
	require.Zero(t, rx.blocks.Len()) // wrong key or tag cannot allocate a block

	raw.input = []blinkTestPacket{{wire.output[0], blinkClientAddr}, {badRepair, blinkClientAddr}}
	_, _, err = rx.ReadFrom(out)
	require.ErrorIs(t, err, io.EOF)
	raw.input = []blinkTestPacket{{wire.output[2], blinkClientAddr}}
	n, _, err := rx.ReadFrom(out)
	require.NoError(t, err)
	require.Equal(t, payload, out[:n])
}

func TestGoannaBuildRequirement(t *testing.T) {
	_, err := WrapPacketConnGoanna(fakePlainConn{}, []byte("short"), false)
	if common.Available {
		require.ErrorContains(t, err, "password")
	} else {
		require.ErrorContains(t, err, "CGO_ENABLED=1")
	}
}

// Measure only the wrapper, including nonce generation, RaptorQ and cgo.
// The sink discards emitted bytes without socket calls or allocations.
func BenchmarkGoannaWrite1200(b *testing.B) {
	if !common.Available {
		b.Skip("Goanna needs cgo")
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"short", quicShort(1200)},
		{"long", quicLong(1200)},
	} {
		b.Run(tc.name, func(b *testing.B) {
			w, err := WrapPacketConnGoanna(blinkSink{}, goannaTestPassword, false)
			require.NoError(b, err)
			b.ReportAllocs()
			b.SetBytes(int64(len(tc.data)))
			for b.Loop() {
				if _, err := w.WriteTo(tc.data, blinkServerAddr); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
