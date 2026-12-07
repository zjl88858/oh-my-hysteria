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
	"time"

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
	require.Equal(t, ca.NotBefore.Add(time.Minute).AddDate(10, 0, 0), ca.NotAfter)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	paths, err := filepath.Glob(filepath.Join(dir, "omhy-mldsa-*", "server.crt"))
	require.NoError(t, err)
	require.Len(t, paths, 3)
	var levels []string
	for _, path := range paths {
		leaf := readCertFile(t, path)
		require.False(t, leaf.IsCA)
		require.Equal(t, []string{"proxy.example"}, leaf.DNSNames)
		require.Equal(t, leaf.NotBefore.Add(time.Minute+defaultCertValidFor), leaf.NotAfter)
		levels = append(levels, leaf.PublicKey.(*mldsa.PublicKey).Parameters().String())
		_, err := leaf.Verify(x509.VerifyOptions{DNSName: "proxy.example", Roots: roots})
		require.NoError(t, err)
		_, err = tls.LoadX509KeyPair(path, filepath.Join(filepath.Dir(path), "server.key"))
		require.NoError(t, err)
	}
	require.ElementsMatch(t, []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}, levels)
	// A partially restored store must never turn into a new CA under the old name.
	require.NoError(t, os.Remove(filepath.Join(caDir, "ca.key")))
	_, err = issueMLDSACertificate(store, dir, "My CA", "another.example", "44", defaultMLDSAOptions())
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
			results[i], errs[i] = issueMLDSACertificate(store, dir, "shared CA", "test.example", "44", defaultMLDSAOptions())
		})
	}
	wg.Wait()
	for i, err := range errs {
		require.NoError(t, err)
		require.Equal(t, results[0].CA.Raw, results[i].CA.Raw)
	}
}

func TestMLDSAFlexCertificateAndRenewal(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	cmd := newMLDSACmd()
	var output bytes.Buffer
	cmd.SetOut(&output)
	store := filepath.Join(dir, "cas")
	cmd.SetArgs([]string{
		"--ca-dir", store, "Flex CA", "proxy.example", "65",
		"--valid-for", "36h", "--ca-valid-for", "90d",
		"--san", "alt.example,*.edge.example", "--san", "192.0.2.1,2001:db8::1", "--san", "alt.example",
	})
	require.NoError(t, cmd.Execute())
	cas, err := filepath.Glob(filepath.Join(store, "*", "ca.crt"))
	require.NoError(t, err)
	require.Len(t, cas, 1)
	ca := readCertFile(t, cas[0])
	certs, err := filepath.Glob(filepath.Join(dir, "omhy-mldsa-*", "server.crt"))
	require.NoError(t, err)
	require.Len(t, certs, 1)
	leaf := readCertFile(t, certs[0])
	require.Equal(t, ca.NotBefore.Add(time.Minute).AddDate(0, 0, 90), ca.NotAfter)
	require.Equal(t, leaf.NotBefore.Add(time.Minute+36*time.Hour), leaf.NotAfter)
	require.Contains(t, output.String(), `sni: "proxy.example"`)
	require.Contains(t, output.String(), ca.NotAfter.Format(time.RFC3339))
	require.Contains(t, output.String(), leaf.NotAfter.Format(time.RFC3339))
	require.Equal(t, []string{"proxy.example", "alt.example", "*.edge.example"}, leaf.DNSNames)
	require.Len(t, leaf.IPAddresses, 2)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	for _, host := range []string{"proxy.example", "alt.example", "one.edge.example", "192.0.2.1", "2001:db8::1"} {
		_, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots})
		require.NoError(t, err, host)
	}
	for _, host := range []string{"edge.example", "a.b.edge.example", "elsewhere.example", "192.0.2.2"} {
		require.Error(t, leaf.VerifyHostname(host), host)
	}

	// A new request gets its own SAN set but can't extend the published CA.
	again, err := issueMLDSACertificate(store, dir, "Flex CA", "other.example", "87", mldsaOptions{
		validFor: "2y", caValidFor: "20y", sans: []string{"extra.example"},
	})
	require.NoError(t, err)
	require.Equal(t, ca.Raw, again.CA.Raw)
	renewed := readCertFile(t, filepath.Join(again.ServerDir, "server.crt"))
	require.Equal(t, ca.NotAfter, renewed.NotAfter)
	require.NoError(t, renewed.CheckSignatureFrom(ca))
	require.NoError(t, renewed.VerifyHostname("extra.example"))
	require.Error(t, renewed.VerifyHostname("alt.example"))
}

func TestMLDSARejectsInvalidOptionsBeforeCreatingFiles(t *testing.T) {
	dir := t.TempDir()
	opts := defaultMLDSAOptions()
	for _, tc := range []struct {
		flag  string
		value string
	}{
		{"--valid-for", "0d"},
		{"--valid-for", "-1h"},
		{"--valid-for", "1ms"},
		{"--valid-for", "1.2d"},
		{"--ca-valid-for", ""},
		{"--ca-valid-for", "10000y"},
		{"--ca-valid-for", "999999999999999999999d"},
		{"--san", ""},
		{"--san", "ok.example,"},
		{"--san", "a.*.example"},
		{"--san", "a*.example"},
		{"--san", "*.*.example"},
		{"--san", "*.192.0.2.1"},
		{"--san", "https://host.example"},
		{"--san", "host.example:443"},
		{"--san", "2001:db8::bad::2"},
	} {
		t.Run(tc.flag+"="+tc.value, func(t *testing.T) {
			bad := opts
			switch tc.flag {
			case "--valid-for":
				bad.validFor = tc.value
			case "--ca-valid-for":
				bad.caValidFor = tc.value
			case "--san":
				bad.sans = []string{tc.value}
			}
			_, err := issueMLDSACertificate(filepath.Join(dir, "ca"), dir, "CA", "proxy.example", "44", bad)
			require.ErrorContains(t, err, tc.flag)
		})
	}
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, entries)
}

func TestMLDSAClientTrust(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "cas")
	opts := defaultMLDSAOptions()
	opts.sans = []string{"*.edge.example"}
	issued, err := issueMLDSACertificate(store, dir, "CA A", "proxy.example", "65", opts)
	require.NoError(t, err)
	other, err := issueMLDSACertificate(store, dir, "CA B", "proxy.example", "65", defaultMLDSAOptions())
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
	cfg := clientConfig{Server: start(pair), Auth: "test-only-auth", TLS: clientConfigTLS{SNI: "one.edge.example", MLDSACA: token}}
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
		{MLDSACA: token, Insecure: true},
		{RequireMLDSA: true, Insecure: true},
		{MLDSACA: token, CA: "ca.pem"},
		{MLDSACA: "invalid!"},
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
