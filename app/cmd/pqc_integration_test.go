// SPDX-License-Identifier: MIT-0

package cmd

import (
	"crypto/tls"
	"net"
	"net/http"
	"testing"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/stretchr/testify/require"
	"github.com/zjl88858/oh-my-hysteria/core/v2/client"
	"github.com/zjl88858/oh-my-hysteria/core/v2/server"
)

// Pin the peer to one group at a time so that merely preferring a hybrid
// group, or only implementing one of the two, cannot pass these tests.
func TestRequirePQC(t *testing.T) {
	cert, roots := carakanDiagnosticCertificate(t)
	for _, tc := range []struct {
		name   string
		group  tls.CurveID
		pin    string
		strict bool
		accept bool
	}{
		{"x25519-mlkem768", tls.X25519MLKEM768, "", true, true},
		{"p384-mlkem1024", tls.SecP384r1MLKEM1024, "", true, true},
		{"reject-classical", tls.X25519, "", true, false},
		{"reject-other-hybrid", tls.SecP256r1MLKEM768, "", true, false},
		{"default-allows-classical", tls.X25519, "", false, true},
		{"pin-x25519", tls.X25519MLKEM768, "X25519MLKEM768", false, true},
		{"pin-p384", tls.SecP384r1MLKEM1024, "SecP384r1MLKEM1024", true, true},
		{"pin-x25519-rejects-p384", tls.SecP384r1MLKEM1024, "X25519MLKEM768", true, false},
		{"pin-p384-rejects-x25519", tls.X25519MLKEM768, "SecP384r1MLKEM1024", false, false},
		{"pin-rejects-classical", tls.X25519, "X25519MLKEM768", false, false},
	} {
		t.Run("client/"+tc.name, func(t *testing.T) {
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			require.NoError(t, err)
			defer pc.Close()
			s := &http3.Server{
				TLSConfig: &tls.Config{
					Certificates:     []tls.Certificate{cert},
					CurvePreferences: []tls.CurveID{tc.group},
				},
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.TLS.CurveID != tc.group {
						t.Errorf("negotiated %s, want %s", r.TLS.CurveID, tc.group)
					}
					w.WriteHeader(233) // Hysteria auth success
				}),
			}
			defer s.Close()
			go s.Serve(pc)

			cfg := clientConfig{
				Server: pc.LocalAddr().String(),
				TLS:    clientConfigTLS{SNI: "localhost"},
				QUIC:   clientConfigQUIC{RequirePQC: tc.strict, PQCGroup: tc.pin},
			}
			cc, err := cfg.Config()
			require.NoError(t, err)
			cc.TLSConfig.RootCAs = roots
			c, _, err := client.NewClient(cc)
			if tc.accept {
				require.NoError(t, err)
				defer c.Close()
			} else {
				require.ErrorIs(t, err, &quic.TransportError{Remote: true, ErrorCode: 0x128}) // TLS handshake_failure
				require.Nil(t, c)
			}
		})
		t.Run("server/"+tc.name, func(t *testing.T) {
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			require.NoError(t, err)
			defer pc.Close()
			sc := &server.Config{
				Conn:          pc,
				TLSConfig:     server.TLSConfig{Certificates: []tls.Certificate{cert}},
				Authenticator: geckoTestAuth{},
			}
			cfg := serverConfig{QUIC: serverConfigQUIC{RequirePQC: tc.strict, PQCGroup: tc.pin}}
			require.NoError(t, cfg.fillQUICConfig(sc))
			s, err := server.NewServer(sc)
			require.NoError(t, err)
			defer s.Close()
			go s.Serve()

			conn, err := quic.DialAddr(t.Context(), pc.LocalAddr().String(), &tls.Config{
				ServerName:       "localhost",
				RootCAs:          roots,
				NextProtos:       []string{http3.NextProtoH3},
				CurvePreferences: []tls.CurveID{tc.group},
			}, nil)
			if tc.accept {
				require.NoError(t, err)
				defer conn.CloseWithError(0, "")
				require.Equal(t, tc.group, conn.ConnectionState().TLS.CurveID)
			} else {
				require.ErrorIs(t, err, &quic.TransportError{Remote: true, ErrorCode: 0x128})
			}
		})
	}
}

func TestPQCGroupConfigAndShare(t *testing.T) {
	const name = "SecP384r1MLKEM1024"
	cfg := clientConfig{Server: "127.0.0.1", QUIC: clientConfigQUIC{PQCGroup: name}}
	uri := cfg.URI()
	require.Contains(t, uri, "pqc-group="+name)
	require.Contains(t, uri, "require-pqc=1")
	for _, local := range []string{"", "secp384r1mlkem1024"} {
		shared := clientConfig{Server: uri, QUIC: clientConfigQUIC{PQCGroup: local}}
		cc, err := shared.Config()
		require.NoError(t, err)
		require.Equal(t, []tls.CurveID{tls.SecP384r1MLKEM1024}, cc.QUICConfig.PQCGroup.CurvePreferences(cc.QUICConfig.RequirePQC))
	}
	for _, query := range []string{"", "require-pqc=0"} {
		cfg.Server = "hy2://127.0.0.1/?" + query
		cc, err := cfg.Config()
		require.NoError(t, err)
		require.Equal(t, []tls.CurveID{tls.SecP384r1MLKEM1024}, cc.QUICConfig.PQCGroup.CurvePreferences(cc.QUICConfig.RequirePQC))
	}
	for _, query := range []string{"pqc-group=X25519MLKEM768", "pqc-group=", "pqc-group=" + name + "&pqc-group=" + name} {
		cfg.Server = "hy2://127.0.0.1/?" + query
		_, err := cfg.Config()
		require.ErrorContains(t, err, "invalid Hysteria share URI")
	}
	invalid := clientConfig{Server: "hy2://127.0.0.1/?pqc-group=X25519"}
	_, err := invalid.Config()
	require.ErrorContains(t, err, "quic.pqcGroup")
	sc := serverConfig{QUIC: serverConfigQUIC{PQCGroup: "X25519"}}
	require.ErrorContains(t, sc.fillQUICConfig(&server.Config{}), "quic.pqcGroup")
}
