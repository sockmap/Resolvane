package dashboard

import (
	"encoding/json"
	"errors"
	"io/fs"
	"mime"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/sockmap/Resolvane/internal/filter"
	"github.com/sockmap/Resolvane/internal/resolver"
)

const (
	RequestHeader   = "X-Resolvane"
	maxBody         = 4096
	maxPauseSeconds = 86400
	historyPageSize = 100
	contentPolicy   = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

type Options struct {
	Address    netip.AddrPort
	Resolver   *resolver.Resolver
	Files      fs.FS
	Version    string
	Listen     []string
	RulesSaved bool
}

type dashboard struct {
	Options
	hosts map[string]bool
}

func New(options Options) http.Handler {
	port := strconv.Itoa(int(options.Address.Port()))
	panel := &dashboard{Options: options, hosts: map[string]bool{
		options.Address.String(): true, "localhost:" + port: true,
	}}
	routes := http.NewServeMux()
	routes.HandleFunc("GET /api/status", panel.status)
	routes.HandleFunc("GET /api/history", panel.history)
	routes.HandleFunc("POST /api/history", panel.setHistory)
	routes.HandleFunc("POST /api/pause", panel.pause)
	routes.HandleFunc("POST /api/reload", panel.reload)
	routes.HandleFunc("POST /api/flush", panel.flush)
	routes.HandleFunc("POST /api/check", panel.check)
	routes.HandleFunc("POST /api/rules", panel.setRule)
	routes.HandleFunc("/api/", func(writer http.ResponseWriter, _ *http.Request) {
		fail(writer, http.StatusNotFound, "no such endpoint")
	})
	routes.HandleFunc("/", panel.page)
	return panel.protect(routes)
}

func (d *dashboard) protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		headers := writer.Header()
		headers.Set("Content-Security-Policy", contentPolicy)
		headers.Set("X-Content-Type-Options", "nosniff")
		headers.Set("Referrer-Policy", "no-referrer")
		headers.Set("Cross-Origin-Resource-Policy", "same-origin")
		headers.Set("Cross-Origin-Opener-Policy", "same-origin")
		if reason := d.objection(request); reason != "" {
			fail(writer, http.StatusForbidden, reason)
			return
		}
		next.ServeHTTP(writer, request)
	})
}

func (d *dashboard) objection(request *http.Request) string {
	host := strings.ToLower(request.Host)
	if !d.hosts[host] {
		return "unknown host name"
	}
	if origin := request.Header.Get("Origin"); origin != "" && origin != "http://"+host {
		return "request came from another site"
	}
	if !strings.HasPrefix(request.URL.Path, "/api/") {
		return ""
	}
	if site := request.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return "request came from another site"
	}
	if request.Header.Get(RequestHeader) == "" {
		return "the " + RequestHeader + " header is missing"
	}
	return ""
}

func respond(writer http.ResponseWriter, code int, value any) {
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(code)
	_ = json.NewEncoder(writer).Encode(value)
}

func fail(writer http.ResponseWriter, code int, message string) {
	respond(writer, code, map[string]string{"error": message})
}

func readBody(writer http.ResponseWriter, request *http.Request, target any) bool {
	kind, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || kind != "application/json" {
		fail(writer, http.StatusUnsupportedMediaType, "send application/json")
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(writer, request.Body, maxBody))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil {
		fail(writer, http.StatusBadRequest, "the request body is not valid")
		return false
	}
	return true
}

func (d *dashboard) status(writer http.ResponseWriter, _ *http.Request) {
	respond(writer, http.StatusOK, map[string]any{
		"version":     d.Version,
		"listen":      d.Listen,
		"paused_for":  int(d.Resolver.PauseLeft().Seconds() + 0.999),
		"stats":       d.Resolver.Stats.Snapshot(),
		"upstreams":   d.Resolver.Upstreams.Status(),
		"cache":       d.Resolver.Cache.Stats(),
		"filter":      d.Resolver.Filter.Status(),
		"rules":       d.Resolver.Filter.UserRules(),
		"rules_saved": d.RulesSaved,
	})
}

func (d *dashboard) history(writer http.ResponseWriter, _ *http.Request) {
	respond(writer, http.StatusOK, map[string]any{
		"enabled": d.Resolver.History.Enabled(),
		"entries": d.Resolver.History.Newest(historyPageSize),
	})
}

func (d *dashboard) setHistory(writer http.ResponseWriter, request *http.Request) {
	var body struct{ Enabled *bool }
	if !readBody(writer, request, &body) {
		return
	}
	if body.Enabled == nil {
		fail(writer, http.StatusBadRequest, "enabled is missing")
		return
	}
	d.Resolver.History.SetEnabled(*body.Enabled)
	respond(writer, http.StatusOK, map[string]bool{"enabled": *body.Enabled})
}

func (d *dashboard) pause(writer http.ResponseWriter, request *http.Request) {
	var body struct{ Seconds *int }
	if !readBody(writer, request, &body) {
		return
	}
	if body.Seconds == nil || *body.Seconds < 0 || *body.Seconds > maxPauseSeconds {
		fail(writer, http.StatusBadRequest, "seconds must be between 0 and 86400")
		return
	}
	d.Resolver.Pause(time.Duration(*body.Seconds) * time.Second)
	respond(writer, http.StatusOK, map[string]int{"paused_for": *body.Seconds})
}

func (d *dashboard) reload(writer http.ResponseWriter, _ *http.Request) {
	if d.Resolver.Filter.Reload() != nil {
		fail(writer, http.StatusInternalServerError, "the lists could not be read, the old rules stay active")
		return
	}
	respond(writer, http.StatusOK, d.Resolver.Filter.Status())
}

func (d *dashboard) flush(writer http.ResponseWriter, _ *http.Request) {
	d.Resolver.Cache.Flush()
	respond(writer, http.StatusOK, d.Resolver.Cache.Stats())
}

func (d *dashboard) check(writer http.ResponseWriter, request *http.Request) {
	var body struct{ Domain string }
	if !readBody(writer, request, &body) {
		return
	}
	domain, err := filter.Normalize(strings.TrimSpace(body.Domain))
	if err != nil {
		fail(writer, http.StatusBadRequest, "that is not a valid domain name")
		return
	}
	respond(writer, http.StatusOK, d.Resolver.Filter.Check(domain))
}

func (d *dashboard) setRule(writer http.ResponseWriter, request *http.Request) {
	var body struct{ Domain, Action string }
	if !readBody(writer, request, &body) {
		return
	}
	err := d.Resolver.Filter.SetUserRule(strings.TrimSpace(body.Domain), body.Action)
	switch {
	case errors.Is(err, filter.ErrDomain), errors.Is(err, filter.ErrRuleAction), errors.Is(err, filter.ErrTooManyRules):
		fail(writer, http.StatusBadRequest, err.Error())
	case err != nil:
		fail(writer, http.StatusInternalServerError, "the rule could not be saved")
	default:
		respond(writer, http.StatusOK, d.Resolver.Filter.UserRules())
	}
}

func (d *dashboard) page(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet && request.Method != http.MethodHead {
		fail(writer, http.StatusMethodNotAllowed, "only GET works here")
		return
	}
	if _, err := fs.Stat(d.Files, "index.html"); err != nil {
		http.Error(writer, "This build has no dashboard. Run npm run build in the web folder, then build the program again.", http.StatusNotFound)
		return
	}
	writer.Header().Set("Cache-Control", "no-cache")
	http.FileServerFS(d.Files).ServeHTTP(writer, request)
}
