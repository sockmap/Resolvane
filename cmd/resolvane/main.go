package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"time"

	"github.com/sockmap/Resolvane/internal/app"
	"github.com/sockmap/Resolvane/internal/config"
	"github.com/sockmap/Resolvane/internal/filter"
	"github.com/sockmap/Resolvane/internal/upstream"
	"github.com/sockmap/Resolvane/internal/wire"
)

const usage = `Resolvane, a DNS filtering forwarder for one computer

  resolvane init   [-config resolvane.json]            write a starter config
  resolvane check  [-config resolvane.json]            validate config and lists
  resolvane run    [-config resolvane.json]            start answering
  resolvane lookup [-server 127.0.0.1:5300] NAME [TYPE]  ask a DNS server
  resolvane version
`

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "resolvane:", err)
		os.Exit(1)
	}
}

func run(arguments []string, output io.Writer) error {
	if len(arguments) == 0 {
		return errors.New("no command given\n\n" + usage)
	}
	flags := flag.NewFlagSet(arguments[0], flag.ContinueOnError)
	path := flags.String("config", "resolvane.json", "config file")
	server := flags.String("server", "127.0.0.1:5300", "DNS server for lookup")
	if err := flags.Parse(arguments[1:]); err != nil {
		return err
	}
	switch arguments[0] {
	case "init":
		return writeStarter(*path, output)
	case "check":
		return check(*path, output)
	case "run":
		return serve(*path, output)
	case "lookup":
		return lookup(*server, flags.Args(), output)
	case "version":
		fmt.Fprintln(output, "resolvane", app.Version)
		return nil
	case "help":
		fmt.Fprint(output, usage)
		return nil
	}
	return fmt.Errorf("unknown command %q\n\n%s", arguments[0], usage)
}

func writeStarter(path string, output io.Writer) error {
	data, err := json.MarshalIndent(config.Default(), "", "  ")
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(append(data, '\n'))
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return err
	}
	fmt.Fprintln(output, "wrote", path)
	return nil
}

func check(path string, output io.Writer) error {
	settings, err := config.Load(path)
	if err != nil {
		return err
	}
	rules, err := filter.New(settings.Filter)
	if err != nil {
		return err
	}
	status := rules.Status()
	for _, list := range status.Lists {
		fmt.Fprintf(output, "%s: %d domains, %d entries skipped\n", list.Name, list.Domains, list.Skipped)
		for _, note := range list.Notes {
			fmt.Fprintln(output, "  "+note)
		}
	}
	fmt.Fprintf(output, "config is valid, %d block rules\n", status.Rules)
	return nil
}

func serve(path string, output io.Writer) error {
	settings, err := config.Load(path)
	if err != nil {
		return err
	}
	running, err := app.Start(settings)
	if err != nil {
		return err
	}
	defer running.Close()
	for _, address := range settings.ListenOn {
		fmt.Fprintln(output, "answering DNS on", address)
	}
	if settings.PanelOn.IsValid() {
		fmt.Fprintf(output, "dashboard on http://%s\n", settings.PanelOn)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return running.Wait(ctx)
}

func lookup(server string, arguments []string, output io.Writer) error {
	if len(arguments) == 0 || len(arguments) > 2 {
		return errors.New("lookup needs a name and at most one type")
	}
	address, err := netip.ParseAddrPort(server)
	if err != nil {
		return err
	}
	name, err := wire.ParseName(arguments[0])
	if err != nil {
		return err
	}
	kind := wire.TypeA
	if len(arguments) == 2 {
		parsed, known := wire.ParseType(arguments[1])
		if !known {
			return fmt.Errorf("unknown record type %q", arguments[1])
		}
		kind = parsed
	}
	pool := upstream.NewPool([]upstream.Spec{{Scheme: upstream.SchemeUDP, Address: address}}, 10*time.Second)
	defer pool.Close()
	started := time.Now()
	reply, err := pool.Exchange(context.Background(), upstream.Query{
		Question: wire.Question{Name: name, Type: kind, Class: wire.ClassIN},
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(output, "%s in %d ms\n", reply.RCode, time.Since(started).Milliseconds())
	for _, record := range reply.Answers {
		fmt.Fprintf(output, "%s\t%d\t%s\t%s\n", record.Name, record.TTL, record.Type, record.DataString())
	}
	return nil
}
