// SPDX-License-Identifier: MIT-0

package cmd

import (
	"net"

	"github.com/zjl88858/oh-my-hysteria/extras/v2/obfs"
)

type configObfsPresto struct {
	Password string `mapstructure:"password"`
}

func (c configObfsPresto) wrap(conn net.PacketConn, server bool, kind string, wrap func(net.PacketConn, obfs.PrestoOptions) (net.PacketConn, error)) (net.PacketConn, error) {
	w, err := wrap(conn, obfs.PrestoOptions{Password: []byte(c.Password), Server: server})
	if err != nil {
		return nil, configError{Field: "obfs." + kind, Err: err}
	}
	return w, nil
}

// Preserve the opt-in framing limit through the realm port-map cleanup layer.
// Raw paths must not gain this interface (the core deliberately rejects 0).
type limitedCleanupPacketConn struct {
	*cleanupPacketConn
	limit int
}

func (c *limitedCleanupPacketConn) QUICPacketSizeLimit() int { return c.limit }
