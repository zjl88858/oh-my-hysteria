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
	"strconv"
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
	opts := defaultMLDSAOptions()
	cmd := &cobra.Command{
		Use:   "mldsa <ca-name> <domain> <44|65|87>",
		Short: "Issue an ML-DSA server certificate from a reusable local CA",
		Long: "Issue a server certificate with the selected ML-DSA parameter set. " +
			"The primary domain is always a DNS SAN and the suggested client SNI. " +
			"A new CA uses the selected parameter set; an existing CA keeps its original key and expiration.",
		Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			if store == "" {
				dir, err := os.UserConfigDir()
				if err != nil {
					return err
				}
				store = filepath.Join(dir, "oh-my-hysteria", "mldsa-ca")
			}
			result, err := issueMLDSACertificate(store, ".", args[0], args[1], args[2], opts)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(),
				"CA: %s (%s); back up this private directory: %s\n"+
					"CA expires: %s\nServer certificate expires: %s\n\n"+
					"# server.yaml\ntls:\n  cert: %q\n  key: %q\n\n"+
					"# client.yaml (public CA only)\ntls:\n  sni: %q\n  mldsaCA: %s\n",
				args[0], result.CA.SignatureAlgorithm, result.CADir,
				result.CA.NotAfter.UTC().Format(time.RFC3339), result.NotAfter.UTC().Format(time.RFC3339),
				filepath.Join(result.ServerDir, "server.crt"), filepath.Join(result.ServerDir, "server.key"),
				args[1], base64.RawURLEncoding.EncodeToString(result.CA.Raw))
			return err
		},
	}
	cmd.Flags().StringVar(&store, "ca-dir", "", "CA store directory (default: the user's oh-my-hysteria/mldsa-ca config directory)")
	cmd.Flags().StringVar(&opts.validFor, "valid-for", opts.validFor, "server certificate lifetime, capped at CA expiry (e.g. 90d, 1y, 24h)")
	cmd.Flags().StringVar(&opts.caValidFor, "ca-valid-for", opts.caValidFor, "new CA lifetime (e.g. 5y); does not change an existing CA")
	cmd.Flags().StringArrayVar(&opts.sans, "san", nil, "additional DNS names, *.example.com wildcards or IP addresses; repeat or separate with commas")
	return cmd
}

type mldsaOptions struct {
	validFor, caValidFor string
	sans                 []string
}

func defaultMLDSAOptions() mldsaOptions {
	return mldsaOptions{validFor: "365d", caValidFor: "10y"}
}

// X.509 timestamps have second precision and a four-digit year.
func mldsaExpiry(now time.Time, value string) (time.Time, error) {
	if strings.HasSuffix(value, "d") || strings.HasSuffix(value, "y") {
		n, err := strconv.Atoi(value[:len(value)-1])
		if err != nil || n <= 0 {
			return time.Time{}, errors.New("expected a positive whole number of days (d) or years (y)")
		}
		years, days := 0, n
		if strings.HasSuffix(value, "y") {
			years, days = n, 0
		}
		remainingYears := 10000 - now.Year()
		if years >= remainingYears || days > 366*remainingYears {
			return time.Time{}, errors.New("expiry exceeds X.509 year 9999")
		}
		end := now.AddDate(years, 0, days)
		if end.Year() > 9999 {
			return time.Time{}, errors.New("expiry exceeds X.509 year 9999")
		}
		return end, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration < time.Second {
		return time.Time{}, errors.New("expected at least one second, e.g. 24h, 90d or 5y")
	}
	return now.Add(duration).Truncate(time.Second), nil
}

func mldsaCertHosts(domain string, sans []string) (certHosts, error) {
	// Keep the positional argument usable verbatim as the client's SNI.
	if err := utils.ValidateDNSName(domain); err != nil {
		return certHosts{}, fmt.Errorf("primary domain: %w", err)
	}
	hosts, err := parseCertHosts(strings.Join(append([]string{domain}, sans...), ","))
	if err != nil {
		return certHosts{}, fmt.Errorf("--san: %w", err)
	}
	for _, dns := range hosts.DNSNames {
		if len(dns) > 253 {
			return certHosts{}, errors.New("--san: DNS name exceeds 253 bytes")
		}
		if err := utils.ValidateDNSName(strings.TrimPrefix(dns, "*.")); err != nil {
			return certHosts{}, fmt.Errorf("--san %q: %w", dns, err)
		}
	}
	return hosts, nil
}

type mldsaIssuance struct {
	CADir     string
	ServerDir string
	CA        *x509.Certificate
	NotAfter  time.Time
}

func issueMLDSACertificate(store, output, name, domain, level string, opts mldsaOptions) (*mldsaIssuance, error) {
	if name == "" || len(name) > 128 || name != strings.TrimSpace(name) || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return nil, errors.New("CA name must be 1..128 bytes without control characters or surrounding whitespace")
	}
	hosts, err := mldsaCertHosts(domain, opts.sans)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	expires, err := mldsaExpiry(now, opts.validFor)
	if err != nil {
		return nil, fmt.Errorf("--valid-for: %w", err)
	}
	caExpires, err := mldsaExpiry(now, opts.caValidFor)
	if err != nil {
		return nil, fmt.Errorf("--ca-valid-for: %w", err)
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
	ca, err := loadOrCreateMLDSACA(caDir, name, params, now, caExpires)
	if err != nil {
		return nil, fmt.Errorf("CA %q: %w", name, err)
	}
	check := time.Now()
	if check.Before(ca.Leaf.NotBefore) || !check.Before(ca.Leaf.NotAfter) {
		return nil, errors.New("CA is not currently valid; its keys have not been replaced")
	}
	if ca.Leaf.NotAfter.Before(expires) {
		expires = ca.Leaf.NotAfter
	}
	if !check.Before(expires) {
		return nil, errors.New("--valid-for: requested lifetime elapsed during CA setup")
	}
	notBefore := now.Add(-time.Minute)
	if notBefore.Before(ca.Leaf.NotBefore) {
		notBefore = ca.Leaf.NotBefore
	}
	template := &x509.Certificate{
		Subject: pkix.Name{CommonName: domain}, DNSNames: hosts.DNSNames, IPAddresses: hosts.IPAddresses,
		NotBefore: notBefore, NotAfter: expires, BasicConstraintsValid: true,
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
	return &mldsaIssuance{CADir: caDir, ServerDir: leafDir, CA: ca.Leaf, NotAfter: expires}, nil
}

func loadOrCreateMLDSACA(dir, name string, params mldsa.Parameters, now, expires time.Time) (*tls.Certificate, error) {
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
		template := &x509.Certificate{
			Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Minute), NotAfter: expires,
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
