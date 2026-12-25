package config

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultsAreSafe(t *testing.T) {
	data, err := json.Marshal(Default())
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"{}", string(data)} {
		config, err := Parse([]byte(text), ".")
		if err != nil {
			t.Fatal(err)
		}
		if len(config.ListenOn) != 1 || !config.ListenOn[0].Addr().IsLoopback() || !config.PanelOn.Addr().IsLoopback() {
			t.Errorf("listens on %v and %v", config.ListenOn, config.PanelOn)
		}
		if config.History.Enabled || !config.Rebinding.Enabled || !config.Servers[0].Encrypted() || !config.Servers[1].Encrypted() {
			t.Errorf("unsafe defaults: %+v", config)
		}
	}
}

func TestPartialSectionKeepsDefaults(t *testing.T) {
	config, err := Parse([]byte("\ufeff"+`{"cache":{"entries":5},"upstreams":[{"address":"udp://127.0.0.1:42001"}],"dashboard":"off"}`), ".")
	if err != nil {
		t.Fatal(err)
	}
	if config.Cache.Entries != 5 || config.Cache.Megabytes != 16 || config.Servers[0].ServerName != "" || config.PanelOn.IsValid() {
		t.Errorf("config = %+v", config)
	}
}

func TestSharedListenerNeedsPrivateClients(t *testing.T) {
	config, err := Parse([]byte(`{"listen":["192.168.1.5:5300"],"allowed_clients":["192.168.1.7/24"]}`), ".")
	if err != nil {
		t.Fatal(err)
	}
	if config.Clients[0].String() != "192.168.1.0/24" {
		t.Errorf("clients = %v", config.Clients)
	}
}

func TestRejectedSettings(t *testing.T) {
	cases := [][2]string{
		{`{"listen":["0.0.0.0:5300"],"allowed_clients":["10.0.0.0/8"]}`, "accept queries from anywhere"},
		{`{"listen":["[::]:5300"],"allowed_clients":["10.0.0.0/8"]}`, "accept queries from anywhere"},
		{`{"listen":["8.8.4.4:5300"],"allowed_clients":["10.0.0.0/8"]}`, "accept queries from anywhere"},
		{`{"listen":["192.168.1.5:5300"]}`, "allowed_clients must name"},
		{`{"listen":["192.168.1.5:5300"],"allowed_clients":["0.0.0.0/0"]}`, "open resolver"},
		{`{"listen":["localhost:5300"]}`, "must be an IP address"},
		{`{"listen":["127.0.0.1:0"]}`, "must be an IP address"},
		{`{"listen":[]}`, "at least one"},
		{`{"dashboard":"192.168.1.5:80"}`, "not a loopback"},
		{`{"dashboard":"127.0.0.1:5300"}`, "already used"},
		{`{"upstreams":[]}`, "needs 1 to"},
		{`{"upstreams":[{"address":"udp://127.0.0.1:5300"}]}`, "program itself"},
		{`{"upstreams":[{"address":"tls://9.9.9.9"}]}`, "server_name"},
		{`{"upstreams":[{"address":"tls://9.9.9.9","server_name":"dns.quad9.net"},{"address":"udp://9.9.9.9"}]}`, "allow_plaintext_fallback"},
		{`{"upstream_timeout_ms":1}`, "outside 100"},
		{`{"cache":{"megabytes":0}}`, "cache.megabytes"},
		{`{"rate_limit":{"per_second":0}}`, "rate_limit.per_second"},
		{`{"blocking":{"mode":"drop"}}`, "blocking.mode"},
		{`{"blocking":{"lists":[{"name":"a"}]}}`, "own name and a path"},
		{`{"blocking":{"lists":[{"name":"a","path":"x"}],"allow_lists":[{"name":"a","path":"y"}]}}`, "own name and a path"},
		{`{"blocking":{"block":["bad domain"]}}`, "not a valid domain"},
		{`{"rebinding":{"allow":["||x"]}}`, "not a valid domain"},
		{`{"histroy":{}}`, "unknown field"},
		{`{} {}`, "unexpected content"},
		{`[]`, "config:"},
		{``, "EOF"},
	}
	for _, test := range cases {
		if _, err := Parse([]byte(test[0]), "."); err == nil || !strings.Contains(err.Error(), test[1]) {
			t.Errorf("%s\n got %v\nwant %q", test[0], err, test[1])
		}
	}
}

func TestPathsFollowTheConfigFile(t *testing.T) {
	config, err := Parse([]byte(`{"blocking":{"lists":[{"name":"a","path":"a.txt","exact":true}],"allow_lists":[{"name":"b","path":"b.txt"}]}}`), "base")
	if err != nil {
		t.Fatal(err)
	}
	sources := config.Filter.Sources
	if sources[0].Path != filepath.Join("base", "a.txt") || !sources[0].Exact || sources[0].Allow || !sources[1].Allow {
		t.Errorf("sources = %+v", sources)
	}
}
