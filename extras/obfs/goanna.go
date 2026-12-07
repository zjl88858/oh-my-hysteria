// SPDX-License-Identifier: MIT-0

package obfs

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/aegis-aead/go-libaegis/aegis128x2"
	"github.com/aegis-aead/go-libaegis/common"
	"github.com/hashicorp/golang-lru/v2/simplelru"
	"github.com/xssnick/raptorq"
)

const (
	goannaInnerMax = 1200
	goannaNonce    = aegis128x2.NonceSize
	goannaTag      = 16
	goannaWireMax  = goannaInnerMax + goannaNonce + goannaTag
	// Encrypted FEC header: 0x80 | ESI, original length, random block ID.
	goannaHeader    = 1 + 2 + 16
	goannaMaxBlocks = 1024
	goannaBlockTTL  = 5 * time.Second
)

type goannaBlockKey struct {
	addr netip.AddrPort
	id   [16]byte
}

type goannaBlock struct {
	length  int
	expires time.Time
	decoder *raptorq.Decoder // nil after delivery; suppress late symbols
	seen    byte
}

type goannaPacketConn struct {
	net.PacketConn
	tx, rx              cipher.AEAD
	readMu, writeMu     sync.Mutex
	readWire, writeWire []byte
	blocks              *simplelru.LRU[goannaBlockKey, *goannaBlock]
}

// WrapPacketConnGoanna protects long-header QUIC datagrams with 2+1 RaptorQ.
// Both directions use AEGIS-128X2, including the one-frame short-header path.
func WrapPacketConnGoanna(conn net.PacketConn, password []byte, server bool) (net.PacketConn, error) {
	if !common.Available {
		return nil, errors.New("goanna: AEGIS-128X2 requires a build with CGO_ENABLED=1")
	}
	if conn == nil {
		return nil, errors.New("goanna: nil packet connection")
	}
	if len(password) < 32 || len(password) > 1024 {
		return nil, errors.New("goanna: password must be 32..1024 bytes")
	}
	keyPair, err := hkdf.Key(sha256.New, password, nil, "OMHY Goanna v1 directional keys", 2*aegis128x2.KeySize)
	if err != nil {
		return nil, err
	}
	tx, err := aegis128x2.New(keyPair[:aegis128x2.KeySize], goannaTag)
	if err != nil {
		return nil, err
	}
	rx, err := aegis128x2.New(keyPair[aegis128x2.KeySize:], goannaTag)
	if err != nil {
		return nil, err
	}
	if server {
		tx, rx = rx, tx
	}
	blocks, err := simplelru.NewLRU[goannaBlockKey, *goannaBlock](goannaMaxBlocks, nil)
	if err != nil {
		return nil, err
	}
	return &goannaPacketConn{
		PacketConn: conn, tx: tx, rx: rx, blocks: blocks,
		readWire: make([]byte, goannaWireMax+1), writeWire: make([]byte, goannaWireMax),
	}, nil
}

func (*goannaPacketConn) QUICPacketSizeLimit() int { return goannaInnerMax }

func (c *goannaPacketConn) SetReadBuffer(n int) error {
	if u, ok := c.PacketConn.(interface{ SetReadBuffer(int) error }); ok {
		return u.SetReadBuffer(n)
	}
	return errors.ErrUnsupported
}

func (c *goannaPacketConn) SetWriteBuffer(n int) error {
	if u, ok := c.PacketConn.(interface{ SetWriteBuffer(int) error }); ok {
		return u.SetWriteBuffer(n)
	}
	return errors.ErrUnsupported
}

func (c *goannaPacketConn) writeFrame(plain []byte, addr net.Addr) error {
	nonce := c.writeWire[:goannaNonce]
	rand.Read(nonce)
	wire := c.tx.Seal(nonce, nonce, plain, nil)
	n, err := c.PacketConn.WriteTo(wire, addr)
	if err == nil && n != len(wire) {
		return io.ErrShortWrite
	}
	return err
}

func (c *goannaPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) == 0 || len(p) > goannaInnerMax {
		return 0, syscall.EMSGSIZE
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if p[0]&0x80 == 0 {
		if err := c.writeFrame(p, addr); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	if len(p) < 2 {
		return 0, errors.New("goanna: truncated QUIC long header")
	}
	width := (len(p) + 1) / 2
	enc, err := raptorq.NewRaptorQ(uint32(width)).CreateEncoder(p)
	if err != nil {
		return 0, err
	}
	frame := make([]byte, goannaHeader+width)
	binary.BigEndian.PutUint16(frame[1:3], uint16(len(p)))
	rand.Read(frame[3:goannaHeader])
	for id := range 3 {
		frame[0] = 0x80 | byte(id)
		copy(frame[goannaHeader:], enc.GenSymbol(uint32(id)))
		if err := c.writeFrame(frame, addr); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (c *goannaPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for {
		n, addr, err := c.PacketConn.ReadFrom(c.readWire)
		// Winsock may report WSAEMSGSIZE alongside the truncated bytes.
		// The extra byte in readWire also detects silent Unix truncation.
		if n > goannaWireMax || errors.Is(err, syscall.EMSGSIZE) {
			continue
		}
		if err != nil {
			return 0, addr, err
		}
		if n <= goannaNonce+goannaTag {
			continue
		}
		body := c.readWire[goannaNonce:n]
		plain, err := c.rx.Open(body[:0], c.readWire[:goannaNonce], body, nil)
		if err != nil {
			continue
		}
		if plain[0]&0x80 == 0 {
			return copy(p, plain), addr, nil
		}
		ap, _, ok := blinkAddress(addr)
		if !ok {
			continue
		}
		if packet := c.acceptSymbol(ap, plain, time.Now()); packet != nil {
			return copy(p, packet), addr, nil
		}
	}
}

// Called under readMu, only after per-symbol authentication. Insertion order
// is expiry order: Peek never refreshes an entry, even on duplicate traffic.
func (c *goannaPacketConn) acceptSymbol(addr netip.AddrPort, frame []byte, now time.Time) []byte {
	if len(frame) <= goannaHeader || frame[0] < 0x80 || frame[0] > 0x82 {
		return nil
	}
	length := int(binary.BigEndian.Uint16(frame[1:3]))
	symbol := frame[goannaHeader:]
	if length < 2 || length > goannaInnerMax || len(symbol) != (length+1)/2 {
		return nil
	}
	for {
		_, b, ok := c.blocks.GetOldest()
		if !ok || now.Before(b.expires) {
			break
		}
		c.blocks.RemoveOldest()
	}
	key := goannaBlockKey{addr, [16]byte(frame[3:goannaHeader])}
	b, ok := c.blocks.Peek(key)
	if !ok {
		dec, err := raptorq.NewRaptorQ(uint32(len(symbol))).CreateDecoder(uint32(length))
		if err != nil {
			return nil
		}
		b = &goannaBlock{length: length, expires: now.Add(goannaBlockTTL), decoder: dec}
		c.blocks.Add(key, b)
	}
	id := frame[0] & 3
	if b.length != length || b.decoder == nil || b.seen&(1<<id) != 0 {
		return nil
	}
	b.seen |= 1 << id
	ready, err := b.decoder.AddSymbol(uint32(id), symbol)
	if !ready || err != nil {
		return nil
	}
	ok, packet, err := b.decoder.Decode()
	if !ok || err != nil {
		return nil
	}
	b.decoder = nil
	if packet[0]&0x80 == 0 {
		return nil
	}
	return packet
}
