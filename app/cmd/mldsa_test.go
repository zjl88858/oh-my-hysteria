// SPDX-License-Identifier: MIT-0

package cmd

import (
	"bytes"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/zjl88858/oh-my-hysteria/app/v2/internal/utils"
	"github.com/zjl88858/oh-my-hysteria/core/v2/client"
	"github.com/zjl88858/oh-my-hysteria/core/v2/server"
)

func TestMLDSACommandAndRenewal(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	store := filepath.Join(dir, "CA store")
	for _, level := range []string{"44", "65", "87"} {
		cmd := newMLDSACmd()
		var output bytes.Buffer
		cmd.SetOut(&output)
		cmd.SetArgs([]string{"--ca-dir", store, "My CA", "proxy.example", level})
		require.NoError(t, cmd.Execute())
		require.Contains(t, output.String(), "mldsaCA: ")
		require.NotContains(t, output.String(), "PRIVATE KEY")
		require.NotContains(t, output.String(), "insecure:")
	}
	cas, err := os.ReadDir(store)
	require.NoError(t, err)
	require.Len(t, cas, 1)
	caDir := filepath.Join(store, cas[0].Name())
	ca := readCertFile(t, filepath.Join(caDir, "ca.crt"))
	require.Equal(t, x509.MLDSA44, ca.SignatureAlgorithm)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	paths, err := filepath.Glob(filepath.Join(dir, "omhy-mldsa-*", "server.crt"))
	require.NoError(t, err)
	require.Len(t, paths, 3)
	var levels []string
	for _, path := range paths {
		leaf := readCertFile(t, path)
		require.False(t, leaf.IsCA)
		levels = append(levels, leaf.PublicKey.(*mldsa.PublicKey).Parameters().String())
		_, err := leaf.Verify(x509.VerifyOptions{DNSName: "proxy.example", Roots: roots})
		require.NoError(t, err)
		_, err = tls.LoadX509KeyPair(path, filepath.Join(filepath.Dir(path), "server.key"))
		require.NoError(t, err)
	}
	require.ElementsMatch(t, []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}, levels)
	// A partially restored store must never turn into a new CA under the old name.
	require.NoError(t, os.Remove(filepath.Join(caDir, "ca.key")))
	_, err = issueMLDSACertificate(store, dir, "My CA", "another.example", "44")
	require.Error(t, err)
	require.NoFileExists(t, filepath.Join(caDir, "ca.key"))
}

func TestConcurrentMLDSAIssuance(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "store")
	const count = 6
	results := make([]*mldsaIssuance, count)
	errs := make([]error, count)
	var wg sync.WaitGroup
	for i := range count {
		wg.Go(func() {
			results[i], errs[i] = issueMLDSACertificate(store, dir, "shared CA", "test.example", "44")
		})
	}
	wg.Wait()
	for i, err := range errs {
		require.NoError(t, err)
		require.Equal(t, results[0].CA.Raw, results[i].CA.Raw)
	}
}

func TestMLDSAClientTrust(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "cas")
	issued, err := issueMLDSACertificate(store, dir, "CA A", "proxy.example", "65")
	require.NoError(t, err)
	other, err := issueMLDSACertificate(store, dir, "CA B", "proxy.example", "65")
	require.NoError(t, err)
	token := base64.RawURLEncoding.EncodeToString(issued.CA.Raw)
	wrongRoot := base64.RawURLEncoding.EncodeToString(other.CA.Raw)
	pair, err := tls.LoadX509KeyPair(filepath.Join(issued.ServerDir, "server.crt"), filepath.Join(issued.ServerDir, "server.key"))
	require.NoError(t, err)
	start := func(cert tls.Certificate) string {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, err)
		s, err := server.NewServer(&server.Config{Conn: pc, TLSConfig: server.TLSConfig{Certificates: []tls.Certificate{cert}}, Authenticator: geckoTestAuth{}})
		require.NoError(t, err)
		t.Cleanup(func() { _ = s.Close() })
		go s.Serve()
		return pc.LocalAddr().String()
	}
	cfg := clientConfig{Server: start(pair), Auth: "test-only-auth", TLS: clientConfigTLS{SNI: "proxy.example", MLDSACA: token}}
	link := cfg.URI()
	shared := clientConfig{Server: link}
	cc, err := shared.Config()
	require.NoError(t, err)
	require.True(t, cc.TLSConfig.RequireMLDSA)
	require.False(t, cc.TLSConfig.InsecureSkipVerify)
	require.Equal(t, token, shared.TLS.MLDSACA)
	c, _, err := client.NewClient(cc)
	require.NoError(t, err)
	assertProxyTraffic(t, c)
	require.NoError(t, c.Close())
	require.ErrorContains(t, utils.PrintQR(link), "too large")

	for _, tc := range []struct{ sni, ca, err string }{
		{"other.example", token, "certificate"},
		{"proxy.example", wrongRoot, "unknown authority"},
	} {
		bad := cfg
		bad.TLS.SNI, bad.TLS.MLDSACA = tc.sni, tc.ca
		cc, err := bad.Config()
		require.NoError(t, err)
		_, _, err = client.NewClient(cc)
		require.ErrorContains(t, err, tc.err)
	}

	// A valid, trusted classical leaf must still fail in strict mode.
	classical, roots := carakanDiagnosticCertificate(t)
	classic := clientConfig{Server: start(classical), Auth: cfg.Auth, TLS: clientConfigTLS{SNI: "localhost", RequireMLDSA: true}}
	cc, err = classic.Config()
	require.NoError(t, err)
	cc.TLSConfig.RootCAs = roots
	_, _, err = client.NewClient(cc)
	require.ErrorContains(t, err, "ML-DSA server public key")

	for _, trust := range []clientConfigTLS{
		{MLDSACA: token, Insecure: true}, {RequireMLDSA: true, Insecure: true},
		{MLDSACA: token, CA: "ca.pem"}, {MLDSACA: "invalid!"},
		{MLDSACA: base64.RawURLEncoding.EncodeToString(pair.Certificate[0])},
	} {
		bad := clientConfig{Server: cfg.Server, TLS: trust}
		_, err := bad.Config()
		require.Error(t, err)
	}
	for _, uri := range []string{
		strings.Replace(link, token, wrongRoot, 1),
		link + "&insecure=1", link + "&mldsa-ca=" + token,
	} {
		bad := cfg
		bad.Server = uri
		_, err := bad.Config()
		require.Error(t, err)
	}
	localRoots := clientConfig{Server: link, TLS: clientConfigTLS{RequireMLDSA: true}}
	_, err = localRoots.Config()
	require.Error(t, err)
}
