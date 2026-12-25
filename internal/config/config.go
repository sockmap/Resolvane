package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/sockmap/Resolvane/internal/filter"
	"github.com/sockmap/Resolvane/internal/guard"
	"github.com/sockmap/Resolvane/internal/resolver"
	"github.com/sockmap/Resolvane/internal/upstream"
)

const (
	DashboardOff   = "off"
	maxConfigBytes = 1 << 20
	maxListCount   = 200
	maxUpstreams   = 16
)

type Upstream struct {
	Address    string `json:"address"`
	ServerName string `json:"server_name,omitempty"`
	CAFile     string `json:"ca_file,omitempty"`
}

type List struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	Exact bool   `json:"exact,omitempty"`
}

type Cache struct {
	Entries               int `json:"entries"`
	Megabytes             int `json:"megabytes"`
	MaxTTLSeconds         int `json:"max_ttl_seconds"`
	MaxNegativeTTLSeconds int `json:"max_negative_ttl_seconds"`
}

type Blocking struct {
	Mode       string   `json:"mode"`
	TTLSeconds int      `json:"ttl_seconds"`
	Lists      []List   `json:"lists"`
	AllowLists []List   `json:"allow_lists"`
	Allow      []string `json:"allow"`
	Block      []string `json:"block"`
	RulesFile  string   `json:"rules_file"`
}

type Rebinding struct {
	Enabled bool     `json:"enabled"`
	Allow   []string `json:"allow"`
}

type RateLimit struct {
	PerSecond int `json:"per_second"`
	Burst     int `json:"burst"`
}

type History struct {
	Enabled bool `json:"enabled"`
	Entries int  `json:"entries"`
}

type File struct {
	Listen                 []string   `json:"listen"`
	Dashboard              string     `json:"dashboard"`
	AllowedClients         []string   `json:"allowed_clients"`
	Upstreams              []Upstream `json:"upstreams"`
	AllowPlaintextFallback bool       `json:"allow_plaintext_fallback"`
	UpstreamTimeoutMS      int        `json:"upstream_timeout_ms"`
	Cache                  Cache      `json:"cache"`
	Blocking               Blocking   `json:"blocking"`
	Rebinding              Rebinding  `json:"rebinding"`
	RateLimit              RateLimit  `json:"rate_limit"`
	History                History    `json:"history"`
}

type Config struct {
	File
	ListenOn []netip.AddrPort
	PanelOn  netip.AddrPort
	Clients  []netip.Prefix
	Servers  []upstream.Spec
	Timeout  time.Duration
	Filter   filter.Options
}

func Default() File {
	return File{
		Listen:            []string{"127.0.0.1:5300"},
		Dashboard:         "127.0.0.1:5380",
		AllowedClients:    []string{},
		UpstreamTimeoutMS: 2000,
		Upstreams: []Upstream{
			{Address: "tls://9.9.9.9:853", ServerName: "dns.quad9.net"},
			{Address: "tls://1.1.1.1:853", ServerName: "cloudflare-dns.com"},
		},
		Cache: Cache{Entries: 10000, Megabytes: 16, MaxTTLSeconds: 86400, MaxNegativeTTLSeconds: 3600},
		Blocking: Blocking{
			Mode: resolver.ModeZero, TTLSeconds: 60,
			Lists: []List{}, AllowLists: []List{}, Allow: []string{}, Block: []string{},
		},
		Rebinding: Rebinding{Enabled: true, Allow: []string{}},
		RateLimit: RateLimit{PerSecond: 200, Burst: 400},
		History:   History{Enabled: false, Entries: 1000},
	}
}

func Load(path string) (*Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxConfigBytes {
		return nil, errors.New("config file is larger than 1 MiB")
	}
	return Parse(data, filepath.Dir(path))
}

func Parse(data []byte, folder string) (*Config, error) {
	settings := Default()
	settings.Listen, settings.Upstreams = nil, nil
	decoder := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(data, []byte("\ufeff"))))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&settings); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("config: unexpected content after the settings")
	}
	if settings.Listen == nil {
		settings.Listen = Default().Listen
	}
	if settings.Upstreams == nil {
		settings.Upstreams = Default().Upstreams
	}
	return build(settings, folder)
}

type problems []error

func (p *problems) add(field string, err error) {
	if err != nil {
		*p = append(*p, fmt.Errorf("%s: %w", field, err))
	}
}

func (p *problems) between(field string, value, low, high int) {
	if value < low || value > high {
		p.add(field, fmt.Errorf("%d is outside %d to %d", value, low, high))
	}
}

func (p *problems) rules(field string, texts []string) {
	for _, text := range texts {
		if _, err := filter.Normalize(text); err != nil {
			p.add(field, fmt.Errorf("%q: %w", text, err))
		}
	}
}

func build(settings File, folder string) (*Config, error) {
	config := &Config{File: settings, Timeout: time.Duration(settings.UpstreamTimeoutMS) * time.Millisecond}
	var found problems
	config.readClients(&found)
	config.readListeners(&found)
	config.readUpstreams(&found, folder)
	config.readBlocking(&found, folder)
	found.between("upstream_timeout_ms", settings.UpstreamTimeoutMS, 100, 30000)
	found.between("cache.entries", settings.Cache.Entries, 0, 1_000_000)
	found.between("cache.megabytes", settings.Cache.Megabytes, 1, 1024)
	found.between("cache.max_ttl_seconds", settings.Cache.MaxTTLSeconds, 0, 7*86400)
	found.between("cache.max_negative_ttl_seconds", settings.Cache.MaxNegativeTTLSeconds, 0, 86400)
	found.between("rate_limit.per_second", settings.RateLimit.PerSecond, 1, 100_000)
	found.between("rate_limit.burst", settings.RateLimit.Burst, 1, 100_000)
	found.between("history.entries", settings.History.Entries, 1, 100_000)
	found.rules("rebinding.allow", settings.Rebinding.Allow)
	if len(found) > 0 {
		return nil, errors.Join(found...)
	}
	for index, text := range settings.Rebinding.Allow {
		config.Rebinding.Allow[index], _ = filter.Normalize(text)
	}
	return config, nil
}

func (c *Config) readClients(found *problems) {
	for _, text := range c.AllowedClients {
		network, err := netip.ParsePrefix(text)
		switch {
		case err != nil:
			found.add("allowed_clients", err)
		case !guard.IsLocalNetwork(network):
			found.add("allowed_clients", fmt.Errorf("%s is not a private network, this would make an open resolver", text))
		default:
			c.Clients = append(c.Clients, network.Masked())
		}
	}
}

func (c *Config) readListeners(found *problems) {
	if len(c.Listen) == 0 {
		found.add("listen", errors.New("needs at least one address"))
	}
	for _, text := range c.Listen {
		address, err := parseAddress(text)
		if err == nil && !address.Addr().IsLoopback() {
			err = c.checkSharedListener(address.Addr())
		}
		found.add("listen", err)
		c.ListenOn = append(c.ListenOn, address)
	}
	if c.Dashboard == DashboardOff {
		return
	}
	address, err := parseAddress(c.Dashboard)
	if err == nil && !address.Addr().IsLoopback() {
		err = fmt.Errorf("%s is not a loopback address", c.Dashboard)
	}
	for _, listener := range c.ListenOn {
		if err == nil && listener == address {
			err = fmt.Errorf("%s is already used by listen", c.Dashboard)
		}
	}
	found.add("dashboard", err)
	c.PanelOn = address
}

func (c *Config) checkSharedListener(address netip.Addr) error {
	plain := address.Unmap().WithZone("")
	if plain.IsUnspecified() || !guard.IsLocalNetwork(netip.PrefixFrom(plain, plain.BitLen())) {
		return fmt.Errorf("%s would accept queries from anywhere, use a loopback or private address", address)
	}
	if len(c.AllowedClients) == 0 {
		return fmt.Errorf("%s is not a loopback address, so allowed_clients must name who may ask", address)
	}
	return nil
}

func parseAddress(text string) (netip.AddrPort, error) {
	address, err := netip.ParseAddrPort(text)
	if err != nil || address.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("%q must be an IP address and port such as 127.0.0.1:5300", text)
	}
	return address, nil
}

func (c *Config) readUpstreams(found *problems, folder string) {
	if len(c.Upstreams) == 0 || len(c.Upstreams) > maxUpstreams {
		found.add("upstreams", fmt.Errorf("needs 1 to %d servers", maxUpstreams))
	}
	encrypted, plain := false, false
	for _, entry := range c.Upstreams {
		spec, err := upstream.ParseSpec(entry.Address, entry.ServerName, resolvePath(folder, entry.CAFile))
		if err != nil {
			found.add("upstreams", err)
			continue
		}
		for _, listener := range c.ListenOn {
			if spec.Address == listener {
				found.add("upstreams", fmt.Errorf("%s is this program itself", entry.Address))
			}
		}
		encrypted = encrypted || spec.Encrypted()
		plain = plain || !spec.Encrypted()
		c.Servers = append(c.Servers, spec)
	}
	if encrypted && plain && !c.AllowPlaintextFallback {
		found.add("upstreams", errors.New("mixing TLS with plain servers lets an attacker force unencrypted lookups, set allow_plaintext_fallback to accept that"))
	}
}

func (c *Config) readBlocking(found *problems, folder string) {
	blocking := c.Blocking
	if blocking.Mode != resolver.ModeZero && blocking.Mode != resolver.ModeNameError {
		found.add("blocking.mode", fmt.Errorf("%q must be %q or %q", blocking.Mode, resolver.ModeZero, resolver.ModeNameError))
	}
	found.between("blocking.ttl_seconds", blocking.TTLSeconds, 0, 86400)
	if len(blocking.Lists)+len(blocking.AllowLists) > maxListCount {
		found.add("blocking.lists", fmt.Errorf("more than %d lists", maxListCount))
	}
	c.Filter = filter.Options{Allow: blocking.Allow, Block: blocking.Block, RulesFile: resolvePath(folder, blocking.RulesFile)}
	names := map[string]bool{}
	for index, list := range append(append([]List{}, blocking.Lists...), blocking.AllowLists...) {
		if list.Name == "" || list.Path == "" || names[list.Name] {
			found.add("blocking.lists", errors.New("every list needs its own name and a path"))
			continue
		}
		names[list.Name] = true
		c.Filter.Sources = append(c.Filter.Sources, filter.Source{
			Name: list.Name, Path: resolvePath(folder, list.Path), Exact: list.Exact, Allow: index >= len(blocking.Lists),
		})
	}
	found.rules("blocking.allow", blocking.Allow)
	found.rules("blocking.block", blocking.Block)
}

func resolvePath(folder, path string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(folder, path)
}
