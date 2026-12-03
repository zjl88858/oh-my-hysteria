// SPDX-License-Identifier: MIT-0

package cmd

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/spf13/cobra"
	"github.com/zjl88858/oh-my-hysteria/app/v2/internal/utils"
)

func init() {
	certCmd.AddCommand(newMLDSACmd())
}

func newMLDSACmd() *cobra.Command {
	var store string
	cmd := &cobra.Command{
		Use:   "mldsa <ca-name> <domain> <44|65|87>",
		Short: "Issue an ML-DSA server certificate from a reusable local CA",
		Long: "Issue a server certificate with the selected ML-DSA parameter set. " +
			"A new CA uses that same set; an existing CA keeps its original key and parameter set.",
		Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			if store == "" {
				dir, err := os.UserConfigDir()
				if err != nil {
					return err
				}
				store = filepath.Join(dir, "oh-my-hysteria", "mldsa-ca")
			}
			result, err := issueMLDSACertificate(store, ".", args[0], args[1], args[2])
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(),
				"CA: %s (%s); back up this private directory: %s\n\n"+
					"# server.yaml\ntls:\n  cert: %q\n  key: %q\n\n"+
					"# client.yaml (public CA only)\ntls:\n  sni: %q\n  mldsaCA: %s\n",
				args[0], result.CA.SignatureAlgorithm, result.CADir,
				filepath.Join(result.ServerDir, "server.crt"), filepath.Join(result.ServerDir, "server.key"),
				args[1], base64.RawURLEncoding.EncodeToString(result.CA.Raw))
			return err
		},
	}
	cmd.Flags().StringVar(&store, "ca-dir", "", "CA store directory (default: the user's oh-my-hysteria/mldsa-ca config directory)")
	return cmd
}

type mldsaIssuance struct {
	CADir     string
	ServerDir string
	CA        *x509.Certificate
}

func issueMLDSACertificate(store, output, name, domain, level string) (*mldsaIssuance, error) {
	if name == "" || len(name) > 128 || name != strings.TrimSpace(name) || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return nil, errors.New("CA name must be 1..128 bytes without control characters or surrounding whitespace")
	}
	if err := utils.ValidateDNSName(domain); err != nil {
		return nil, err
	}
	var params mldsa.Parameters
	switch level {
	case "44":
		params = mldsa.MLDSA44()
	case "65":
		params = mldsa.MLDSA65()
	case "87":
		params = mldsa.MLDSA87()
	default:
		return nil, errors.New("ML-DSA parameter set must be 44, 65, or 87")
	}
	// Names are identities, not paths (including on case-insensitive filesystems).
	caDir := filepath.Join(store, fmt.Sprintf("%x", sha256.Sum256([]byte(name))))
	ca, err := loadOrCreateMLDSACA(caDir, name, params)
	if err != nil {
		return nil, fmt.Errorf("CA %q: %w", name, err)
	}
	now := time.Now()
	if now.Before(ca.Leaf.NotBefore) || !now.Before(ca.Leaf.NotAfter) {
		return nil, errors.New("CA is not currently valid; its keys have not been replaced")
	}
	expires := now.Add(defaultCertValidFor)
	if ca.Leaf.NotAfter.Before(expires) {
		expires = ca.Leaf.NotAfter
	}
	template := &x509.Certificate{
		Subject: pkix.Name{CommonName: domain}, DNSNames: []string{domain},
		NotBefore: now.Add(-time.Minute), NotAfter: expires, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDir, err := os.MkdirTemp(output, "omhy-mldsa-")
	if err != nil {
		return nil, err
	}
	if err := writeMLDSAPair(leafDir, "server", params, template, ca); err != nil {
		_ = os.RemoveAll(leafDir) // Only the fresh issuance directory.
		return nil, err
	}
	return &mldsaIssuance{CADir: caDir, ServerDir: leafDir, CA: ca.Leaf}, nil
}

func loadOrCreateMLDSACA(dir, name string, params mldsa.Parameters) (*tls.Certificate, error) {
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		parent := filepath.Dir(dir)
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return nil, err
		}
		stage, err := os.MkdirTemp(parent, ".new-ca-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(stage)
		now := time.Now()
		template := &x509.Certificate{
			Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(10, 0, 0),
			BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
		if err := writeMLDSAPair(stage, "ca", params, template, nil); err != nil {
			return nil, err
		}
		// Publish the whole pair together. If another issuer won the race, use
		// its published CA. Never regenerate a missing file in an existing CA.
		if err := os.Rename(stage, dir); err != nil {
			if _, statErr := os.Lstat(dir); statErr != nil {
				return nil, err
			}
		}
	} else if err != nil {
		return nil, err
	}
	ca, err := tls.LoadX509KeyPair(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key"))
	if err != nil {
		return nil, err
	}
	ca.Leaf, err = parseMLDSACA(ca.Certificate[0])
	if err != nil {
		return nil, err
	}
	if ca.Leaf.Subject.CommonName != name {
		return nil, errors.New("stored CA name does not match the requested name")
	}
	return &ca, nil
}

func parseMLDSACA(der []byte) (*x509.Certificate, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if c.PublicKeyAlgorithm != x509.MLDSA || !c.IsCA || !bytes.Equal(c.RawIssuer, c.RawSubject) {
		return nil, errors.New("expected a self-signed ML-DSA CA certificate")
	}
	if err := c.CheckSignatureFrom(c); err != nil {
		return nil, fmt.Errorf("invalid CA self-signature: %w", err)
	}
	return c, nil
}

func writeMLDSAPair(dir, basename string, params mldsa.Parameters, template *x509.Certificate, issuer *tls.Certificate) error {
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		return err
	}
	parent := template
	var signer any = key
	if issuer != nil {
		parent, signer = issuer.Leaf, issuer.PrivateKey
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	if err != nil {
		return err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := writeCertFile(filepath.Join(dir, basename+".key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600, false); err != nil {
		return err
	}
	return writeCertFile(filepath.Join(dir, basename+".crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644, false)
}
