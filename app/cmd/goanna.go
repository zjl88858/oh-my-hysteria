// SPDX-License-Identifier: MIT-0

package cmd

import (
	"net"

	"github.com/zjl88858/oh-my-hysteria/extras/v2/obfs"
)

type configObfsGoanna struct {
	Password string `mapstructure:"password"`
}

func (c configObfsGoanna) wrap(conn net.PacketConn, server bool) (net.PacketConn, error) {
	wrapped, err := obfs.WrapPacketConnGoanna(conn, []byte(c.Password), server)
	if err != nil {
		return nil, configError{Field: "obfs.goanna", Err: err}
	}
	return wrapped, nil
}
