package app

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sockmap/Resolvane/internal/config"
	"github.com/sockmap/Resolvane/internal/testkit"
	"github.com/sockmap/Resolvane/internal/wire"
)

func startApp(t *testing.T) (dns, panel netip.AddrPort) {
	t.Helper()
	server := testkit.Start(t, testkit.Answer("192.0.2.1", 60))
	folder := t.TempDir()
	for range 20 {
		dns, panel = testkit.FreeAddress(t), testkit.FreeAddress(t)
		data, err := json.Marshal(map[string]any{
			"listen": []string{dns.String()}, "dashboard": panel.String(),
			"upstreams": []map[string]string{{"address": "udp://" + server.Address.String()}},
			"blocking":  map[string]any{"block": []string{"ads.example"}, "rules_file": "rules.json"},
		})
		if err != nil {
			t.Fatal(err)
		}
		settings, err := config.Parse(data, folder)
		if err != nil {
			continue
		}
		if running, err := Start(settings); err == nil {
			t.Cleanup(running.Close)
			return dns, panel
		}
	}
	t.Fatal("could not start on " + filepath.Base(folder))
	return
}

func lookup(t *testing.T, network string, server netip.AddrPort, name string) string {
	t.Helper()
	query := wire.Message{Header: wire.Header{ID: 5, RecursionDesired: true},
		Questions: []wire.Question{{Name: testkit.Name(name), Type: wire.TypeA, Class: wire.ClassIN}}}
	packed, err := query.Pack(512)
	if err != nil {
		t.Fatal(err)
	}
	connection, err := net.Dial(network, server.String())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(3 * time.Second))
	var frame []byte
	if network == "tcp" {
		if err := wire.WriteFrame(connection, packed); err != nil {
			t.Fatal(err)
		}
		frame, err = wire.ReadFrame(connection)
	} else {
		if _, err := connection.Write(packed); err != nil {
			t.Fatal(err)
		}
		frame = make([]byte, 1500)
		var length int
		length, err = connection.Read(frame)
		frame = frame[:length]
	}
	if err != nil {
		t.Fatal(err)
	}
	reply, err := wire.Parse(frame)
	if err != nil || len(reply.Answers) != 1 {
		t.Fatalf("reply = %+v, %v", reply, err)
	}
	return reply.Answers[0].DataString()
}

func call(t *testing.T, panel netip.AddrPort, method, path, body string, headers map[string]string) (int, string) {
	t.Helper()
	request, err := http.NewRequest(method, "http://"+panel.String()+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Resolvane", "1")
	for name, value := range headers {
		if name == "Host" {
			request.Host = value
		} else if value == "" {
			request.Header.Del(name)
		} else {
			request.Header.Set(name, value)
		}
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.Header.Get("Access-Control-Allow-Origin") != "" || response.Header.Get("Content-Security-Policy") == "" {
		t.Error("response headers are unsafe")
	}
	text, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, string(text)
}

func TestWholeProgram(t *testing.T) {
	dns, panel := startApp(t)
	for _, network := range []string{"udp", "tcp"} {
		if got := lookup(t, network, dns, "www.example"); got != "192.0.2.1" {
			t.Errorf("%s answer = %s", network, got)
		}
		if got := lookup(t, network, dns, "x.ads.example"); got != "0.0.0.0" {
			t.Errorf("%s blocked answer = %s", network, got)
		}
	}
	steps := []struct {
		method, path, body string
		code               int
		want               string
	}{
		{"GET", "/api/status", "", 200, `"blocked":2`},
		{"GET", "/api/history", "", 200, `"enabled":false`},
		{"POST", "/api/history", `{"enabled":true}`, 200, `true`},
		{"POST", "/api/check", `{"domain":"x.ads.example"}`, 200, `"blocked":true`},
		{"POST", "/api/check", `{"domain":"not a domain"}`, 400, "valid domain"},
		{"POST", "/api/rules", `{"domain":"x.ads.example","action":"allow"}`, 200, "x.ads.example"},
		{"POST", "/api/rules", `{"domain":"x.ads.example","action":"burn"}`, 400, "allow or block"},
		{"POST", "/api/reload", "", 200, `"rules":1`},
		{"POST", "/api/flush", "", 200, `"entries":0`},
		{"POST", "/api/pause", `{"seconds":90000}`, 400, "between"},
		{"POST", "/api/pause", `{"seconds":60}`, 200, "60"},
		{"POST", "/api/pause", `{"secs":60}`, 400, "not valid"},
		{"POST", "/api/pause", `{"seconds":` + strings.Repeat(" ", 5000) + `1}`, 400, "not valid"},
		{"GET", "/api/nothing", "", 404, "no such"},
	}
	for _, step := range steps {
		if code, text := call(t, panel, step.method, step.path, step.body, nil); code != step.code || !strings.Contains(text, step.want) {
			t.Errorf("%s %s %s = %d %s", step.method, step.path, step.body, code, text)
		}
	}
	if got := lookup(t, "udp", dns, "y.ads.example"); got != "192.0.2.1" {
		t.Errorf("answer during a pause = %s", got)
	}
	call(t, panel, "POST", "/api/pause", `{"seconds":0}`, nil)
	if got := lookup(t, "udp", dns, "x.ads.example"); got != "192.0.2.1" {
		t.Errorf("allowed answer = %s", got)
	}
	if _, text := call(t, panel, "GET", "/api/history", "", nil); !strings.Contains(text, "y.ads.example") {
		t.Errorf("history = %s", text)
	}
}

func TestDashboardRefusesOtherSites(t *testing.T) {
	_, panel := startApp(t)
	for label, headers := range map[string]map[string]string{
		"rebound host":   {"Host": "attacker.example"},
		"other origin":   {"Origin": "http://attacker.example"},
		"opaque origin":  {"Origin": "null"},
		"cross site":     {"Sec-Fetch-Site": "cross-site"},
		"same site port": {"Sec-Fetch-Site": "same-site"},
		"missing header": {"X-Resolvane": ""},
	} {
		if code, text := call(t, panel, "POST", "/api/pause", `{"seconds":60}`, headers); code != 403 {
			t.Errorf("%s = %d %s", label, code, text)
		}
		if code, _ := call(t, panel, "GET", "/api/status", "", headers); code != 403 {
			t.Errorf("%s could read the status: %d", label, code)
		}
	}
	if code, _ := call(t, panel, "POST", "/api/pause", `{"seconds":60}`, map[string]string{"Content-Type": "text/plain"}); code != 415 {
		t.Errorf("plain text body = %d", code)
	}
	if code, _ := call(t, panel, "GET", "/api/status", "", map[string]string{"Origin": "http://" + panel.String(), "Sec-Fetch-Site": "same-origin"}); code != 200 {
		t.Errorf("own page = %d", code)
	}
}
