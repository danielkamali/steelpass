// Package config loads and validates the single JSON configuration file.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
)

type Network struct {
	CIDR  string `json:"cidr"`
	Label string `json:"label"`
}

type Access struct {
	JWKSFile string `json:"jwks_file"` // refreshed outside the app (decision B3)
	Audience string `json:"audience"`
	Issuer   string `json:"issuer"` // https://<team>.cloudflareaccess.com
}

type Config struct {
	OrgName            string    `json:"org_name"`
	EmailDomain        string    `json:"email_domain"`
	PublicHost         string    `json:"public_host"`
	MgmtHost           string    `json:"mgmt_host"`
	RPID               string    `json:"rp_id"`
	Timezone           string    `json:"timezone"`
	DataDir            string    `json:"data_dir"`
	PublicListen       string    `json:"public_listen"`
	MgmtListen         string    `json:"mgmt_listen"`
	MgmtTLSCert        string    `json:"mgmt_tls_cert"`
	MgmtTLSKey         string    `json:"mgmt_tls_key"`
	MgmtAllow          []string  `json:"mgmt_allow"`
	Access             Access    `json:"access"`
	DeviceCertHeader   string    `json:"device_cert_header"`
	Networks           []Network `json:"networks"`
	BackupRecipient    string    `json:"backup_recipient"`
	BackupDir          string    `json:"backup_dir"`
	CloudflaredMetrics string    `json:"cloudflared_metrics"`

	// Set only by tests and the local dev server (never from the config file).
	PublicOriginOverride string `json:"-"`
	MgmtOriginOverride   string `json:"-"`
}

func Load(path string) (*Config, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-supplied config path
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return &c, c.Validate()
}

func (c *Config) Validate() error {
	var errs []error
	req := func(name, v string) {
		if strings.TrimSpace(v) == "" {
			errs = append(errs, fmt.Errorf("%s is required", name))
		}
	}
	req("org_name", c.OrgName)
	req("email_domain", c.EmailDomain)
	req("public_host", c.PublicHost)
	req("mgmt_host", c.MgmtHost)
	req("rp_id", c.RPID)
	req("data_dir", c.DataDir)
	req("public_listen", c.PublicListen)
	req("mgmt_listen", c.MgmtListen)
	req("access.jwks_file", c.Access.JWKSFile)
	req("access.audience", c.Access.Audience)
	req("access.issuer", c.Access.Issuer)

	if c.PublicListen != "" && !loopback(c.PublicListen) {
		errs = append(errs, errors.New("public_listen must be a loopback address (traffic arrives through cloudflared)"))
	}
	if c.MgmtListen != "" && loopback(c.MgmtListen) {
		errs = append(errs, errors.New("mgmt_listen must be the WireGuard interface address, not loopback"))
	}
	if len(c.MgmtAllow) == 0 {
		errs = append(errs, errors.New("mgmt_allow needs at least one CIDR"))
	}
	for _, a := range c.MgmtAllow {
		if _, err := netip.ParsePrefix(a); err != nil {
			errs = append(errs, fmt.Errorf("mgmt_allow %q: %w", a, err))
		}
	}
	for _, n := range c.Networks {
		if _, err := netip.ParsePrefix(n.CIDR); err != nil {
			errs = append(errs, fmt.Errorf("networks %q: %w", n.CIDR, err))
		}
	}
	for _, h := range []string{c.PublicHost, c.MgmtHost} {
		if h != "" && c.RPID != "" && h != c.RPID && !strings.HasSuffix(h, "."+c.RPID) {
			errs = append(errs, fmt.Errorf("rp_id %q must equal or be a parent domain of %q", c.RPID, h))
		}
	}
	if c.Access.Issuer != "" && !strings.HasPrefix(c.Access.Issuer, "https://") {
		errs = append(errs, errors.New("access.issuer must start with https://"))
	}
	if c.MgmtTLSCert == "" || c.MgmtTLSKey == "" {
		errs = append(errs, errors.New("mgmt_tls_cert and mgmt_tls_key are required (WebAuthn needs a secure origin)"))
	}
	return errors.Join(errs...)
}

func (c *Config) PublicOrigin() string {
	if c.PublicOriginOverride != "" {
		return c.PublicOriginOverride
	}
	return "https://" + c.PublicHost
}

func (c *Config) MgmtOrigin() string {
	if c.MgmtOriginOverride != "" {
		return c.MgmtOriginOverride
	}
	return "https://" + c.MgmtHost
}

// NetworkLabel maps an IP to the configured network name, for audit and UI.
func (c *Config) NetworkLabel(ip netip.Addr) string {
	for _, n := range c.Networks {
		if p, err := netip.ParsePrefix(n.CIDR); err == nil && p.Contains(ip) {
			return n.Label
		}
	}
	if ip.IsLoopback() {
		return "Loopback"
	}
	return "Outside allowlist"
}

func loopback(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}
