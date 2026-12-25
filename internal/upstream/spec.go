package upstream

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
)

const (
	SchemeUDP = "udp"
	SchemeTCP = "tcp"
	SchemeTLS = "tls"
)

var defaultPorts = map[string]uint16{SchemeUDP: 53, SchemeTCP: 53, SchemeTLS: 853}

type Spec struct {
	Scheme     string
	Address    netip.AddrPort
	ServerName string
	Roots      *x509.CertPool
}

func ParseSpec(text, serverName, authorityFile string) (Spec, error) {
	scheme, rest, found := strings.Cut(text, "://")
	port, known := defaultPorts[scheme]
	if !found || !known {
		return Spec{}, fmt.Errorf("%q must start with udp://, tcp:// or tls://", text)
	}
	address, err := netip.ParseAddrPort(rest)
	if err != nil {
		bare, bareErr := netip.ParseAddr(strings.Trim(rest, "[]"))
		if bareErr != nil {
			return Spec{}, fmt.Errorf("%q must use an IP address, not a host name", text)
		}
		address = netip.AddrPortFrom(bare, port)
	}
	if address.Port() == 0 || address.Addr().IsUnspecified() || address.Addr().IsMulticast() {
		return Spec{}, fmt.Errorf("%q is not a usable server address", text)
	}
	spec := Spec{Scheme: scheme, Address: address, ServerName: serverName}
	if scheme != SchemeTLS {
		if serverName != "" || authorityFile != "" {
			return Spec{}, fmt.Errorf("%q does not use TLS, so server_name and ca_file have no effect", text)
		}
		return spec, nil
	}
	if serverName == "" {
		return Spec{}, fmt.Errorf("%q needs server_name to check the certificate", text)
	}
	if authorityFile != "" {
		if spec.Roots, err = readAuthorities(authorityFile); err != nil {
			return Spec{}, err
		}
	}
	return spec, nil
}

func (s Spec) String() string {
	return s.Scheme + "://" + s.Address.String()
}

func (s Spec) Encrypted() bool {
	return s.Scheme == SchemeTLS
}

func readAuthorities(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, errors.New("ca_file holds no PEM certificate")
	}
	return pool, nil
}
