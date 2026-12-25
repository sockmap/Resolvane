package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/sockmap/Resolvane/internal/cache"
	"github.com/sockmap/Resolvane/internal/config"
	"github.com/sockmap/Resolvane/internal/dashboard"
	"github.com/sockmap/Resolvane/internal/filter"
	"github.com/sockmap/Resolvane/internal/guard"
	"github.com/sockmap/Resolvane/internal/history"
	"github.com/sockmap/Resolvane/internal/limit"
	"github.com/sockmap/Resolvane/internal/resolver"
	"github.com/sockmap/Resolvane/internal/server"
	"github.com/sockmap/Resolvane/internal/stats"
	"github.com/sockmap/Resolvane/internal/upstream"
	"github.com/sockmap/Resolvane/internal/webui"
)

const Version = "0.1.0"

type App struct {
	resolver *resolver.Resolver
	server   *server.Server
	panel    *http.Server
	failed   chan error
}

func Start(settings *config.Config) (*App, error) {
	rules, err := filter.New(settings.Filter)
	if err != nil {
		return nil, err
	}
	engine := resolver.New(resolver.Options{
		Filter: rules,
		Cache: cache.New(cache.Options{
			MaxEntries:     settings.Cache.Entries,
			MaxBytes:       settings.Cache.Megabytes << 20,
			MaxTTL:         time.Duration(settings.Cache.MaxTTLSeconds) * time.Second,
			MaxNegativeTTL: time.Duration(settings.Cache.MaxNegativeTTLSeconds) * time.Second,
		}),
		Upstreams: upstream.NewPool(settings.Servers, settings.Timeout),
		Limiter:   limit.New(settings.RateLimit.PerSecond, settings.RateLimit.Burst, nil),
		Rebinding: guard.NewRebinding(settings.Rebinding.Enabled, settings.Rebinding.Allow),
		History:   history.New(settings.History.Enabled, settings.History.Entries),
		Stats:     stats.New(nil),
		BlockMode: settings.Blocking.Mode,
		BlockTTL:  uint32(settings.Blocking.TTLSeconds),
	})
	app := &App{resolver: engine, server: server.New(engine.Handle, settings.Clients), failed: make(chan error, 1)}
	for _, address := range settings.ListenOn {
		if err := app.server.Listen(address); err != nil {
			app.Close()
			return nil, fmt.Errorf("dns listener: %w", err)
		}
	}
	if settings.PanelOn.IsValid() {
		if err := app.startDashboard(settings); err != nil {
			app.Close()
			return nil, fmt.Errorf("dashboard: %w", err)
		}
	}
	return app, nil
}

func (a *App) startDashboard(settings *config.Config) error {
	files, err := webui.Files()
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", settings.PanelOn.String())
	if err != nil {
		return err
	}
	a.panel = &http.Server{
		Handler: dashboard.New(dashboard.Options{
			Address:    settings.PanelOn,
			Resolver:   a.resolver,
			Files:      files,
			Version:    Version,
			Listen:     settings.Listen,
			RulesSaved: settings.Blocking.RulesFile != "",
		}),
		ReadTimeout:    10 * time.Second,
		WriteTimeout:   30 * time.Second,
		IdleTimeout:    time.Minute,
		MaxHeaderBytes: 16 << 10,
	}
	go func() {
		if err := a.panel.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
			a.failed <- err
		}
	}()
	return nil
}

func (a *App) Wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return nil
	case err := <-a.failed:
		return err
	}
}

func (a *App) Close() {
	if a.panel != nil {
		a.panel.Close()
	}
	a.server.Close()
	a.resolver.Upstreams.Close()
}
