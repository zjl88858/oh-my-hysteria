// SPDX-License-Identifier: MIT-0

// Package pqc configures hybrid key exchange for Hysteria QUIC connections.
package pqc

import (
	"crypto/tls"
	"fmt"
	"slices"
	"strings"
)

// Group pins one supported hybrid group. The zero value leaves the choice to RequirePQC.
type Group struct {
	curve tls.CurveID
}

var supported = [...]tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024}

// ParseGroup accepts a TLS group name, or an empty string for no pin.
func ParseGroup(name string) (Group, error) {
	if name == "" {
		return Group{}, nil
	}
	for _, curve := range supported {
		if strings.EqualFold(name, curve.String()) {
			return Group{curve: curve}, nil
		}
	}
	return Group{}, fmt.Errorf("unsupported PQC group %q (want %s or %s)", name, tls.X25519MLKEM768, tls.SecP384r1MLKEM1024)
}

// CurvePreferences returns the TLS allowlist, or nil for the normal TLS defaults.
func (g Group) CurvePreferences(requirePQC bool) []tls.CurveID {
	if g.curve != 0 {
		return []tls.CurveID{g.curve}
	}
	if requirePQC {
		return slices.Clone(supported[:])
	}
	return nil
}
