// SPDX-License-Identifier: MIT-0

//go:build cgo

package cmd

import (
	"crypto/tls"
	"encoding/base64"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"github.com/zjl88858/oh-my-hysteria/core/v2/client"
	"github.com/zjl88858/oh-my-hysteria/core/v2/server"
)

type goannaLossConn struct {
	net.PacketConn
	writes atomic.Uint64
}

func (c *goannaLossConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	// Drop four of the first twelve outer datagrams, starting with
	// a source symbol from the server's first handshake datagram.
	n := c.writes.Add(1)
	if n <= 12 && n%3 == 1 {
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, addr)
}

func TestGoannaLossyPQCProxy(t *testing.T) {
	dir := t.TempDir()
	cert, err := issueMLDSACertificate(filepath.Join(dir, "CA"), dir, "Goanna", "goanna.example", "87", defaultMLDSAOptions())
	require.NoError(t, err)
	pair, err := tls.LoadX509KeyPair(filepath.Join(cert.ServerDir, "server.crt"), filepath.Join(cert.ServerDir, "server.key"))
	require.NoError(t, err)
	settings := viper.New()
	settings.Set("obfs.type", "goanna")
	settings.Set("obfs.goanna.password", "goanna integration test only shared secret")
	settings.Set("quic.pqcGroup", "SecP384r1MLKEM1024")
	var sc serverConfig
	var cc clientConfig
	require.NoError(t, settings.Unmarshal(&sc))
	require.NoError(t, settings.Unmarshal(&cc))
	raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer raw.Close()
	loss := &goannaLossConn{PacketConn: raw}
	wrapped, err := sc.wrapObfs(loss)
	require.NoError(t, err)
	sCfg := &server.Config{Conn: wrapped, TLSConfig: server.TLSConfig{Certificates: []tls.Certificate{pair}}, Authenticator: geckoTestAuth{}}
	require.NoError(t, sc.fillQUICConfig(sCfg))
	s, err := server.NewServer(sCfg)
	require.NoError(t, err)
	defer s.Close()
	go s.Serve()
	noise, err := net.Dial("udp4", raw.LocalAddr().String())
	require.NoError(t, err)
	_, err = noise.Write(make([]byte, 4096))
	require.NoError(t, err)
	require.NoError(t, noise.Close())
	cc.Server, cc.Auth = raw.LocalAddr().String(), "test-only-auth"
	cc.TLS = clientConfigTLS{SNI: "goanna.example", MLDSACA: base64.RawURLEncoding.EncodeToString(cert.CA.Raw)}
	shared := clientConfig{Server: cc.URI()}
	cCfg, err := shared.Config()
	require.NoError(t, err)
	require.Equal(t, cc.Obfs, shared.Obfs)
	require.True(t, cCfg.TLSConfig.RequireMLDSA)
	c, _, err := client.NewClient(cCfg)
	require.NoError(t, err)
	defer c.Close()
	assertProxyTraffic(t, c)
	require.GreaterOrEqual(t, loss.writes.Load(), uint64(12))
}
