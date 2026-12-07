package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/betulaydurmuss/sealfs/internal/chain"
	"github.com/betulaydurmuss/sealfs/internal/demo"
	"github.com/betulaydurmuss/sealfs/internal/logging"
	"github.com/betulaydurmuss/sealfs/internal/monitor"
	"github.com/betulaydurmuss/sealfs/internal/server"
)

func init() {
	register(command{"serve", "host the panel on a loopback address", serve})
}

func serve(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("serve", stderr, "[dir]")
	addr := fs.String("addr", "127.0.0.1:8742", "listen address")
	allowRemote := fs.Bool("allow-remote", false, "permit a listen address other than loopback")
	token := fs.String("token", os.Getenv("SEALFS_TOKEN"), "API token (default $SEALFS_TOKEN)")
	interval := fs.Duration("interval", 30*time.Second, "time between scans")
	demoMode := fs.Bool("demo", false, "serve an in-memory demo host with a scripted intrusion")
	logFormat := fs.String("log-format", "text", "log format: text or json")
	logLevel := fs.String("log-level", "info", "log level")
	set := setupFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := guardAddr(*addr, *allowRemote); err != nil {
		return err
	}
	log, err := logging.New(stderr, *logFormat, *logLevel)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var (
		m       *monitor.Monitor
		mode    = "watch"
		journal = *set.journal
		tick    func()
	)
	if *demoMode {
		mode, journal = "demo", "in memory"
		if *interval == 30*time.Second {
			*interval = 4 * time.Second
		}
		sc := demo.New(uint64(time.Now().UnixNano())) //nolint:gosec // seed for synthetic data, sign is irrelevant
		now := time.Now().UTC()
		start := time.Date(now.Year(), now.Month(), now.Day(), 9, 0, 0, 0, time.UTC).AddDate(0, 0, -3)
		key := set.key()
		if key == nil {
			key = []byte("demo-key")
		}
		m, err = monitor.New(sc.FS, chain.Memory(key), sc.Baseline(start), sc.Clock.Now)
		if err != nil {
			return err
		}
		if err := sc.History(ctx, m, start, now); err != nil {
			return err
		}
		tick = sc.Tick
	} else {
		if journal == "" {
			return errors.New("serve needs -journal, or -demo")
		}
		var closeFn func()
		if m, _, _, closeFn, err = set.open(fs.Arg(0)); err != nil {
			return err
		}
		defer closeFn()
		if _, err := m.Scan(ctx); err != nil {
			return err
		}
	}
	go func() {
		t := time.NewTicker(*interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if tick != nil {
					tick()
				}
				if _, err := m.Scan(ctx); err != nil && !errors.Is(err, context.Canceled) {
					log.Error("scan failed", "err", err)
				}
			}
		}
	}()

	h := server.New(server.Options{
		Monitor: m,
		Log:     log,
		Token:   *token,
		Meta:    server.Meta{Version: version, Started: time.Now().UTC(), Mode: mode, Journal: journal, Interval: *interval},
	})
	srv := &http.Server{Addr: *addr, Handler: h, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 2 * time.Minute}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	link := panelURL(ln.Addr().String(), *token)
	v := m.View()
	log.Info("serving", "url", link, "mode", mode, "records", len(v.Records), "changes", len(v.Events))
	fmt.Fprintf(stdout, "panel: %s\n", link)

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}

// guardAddr refuses a listen address outside loopback unless the operator
// opted in. An empty host means every interface.
func guardAddr(addr string, allowRemote bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen address %q: %w", addr, err)
	}
	if allowRemote || strings.EqualFold(host, "localhost") {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("refusing to listen on %q: the panel exposes file paths and hashes; use a loopback address or pass -allow-remote with -token", addr)
}

func panelURL(addr, token string) string {
	u := url.URL{Scheme: "http", Host: addr, Path: "/"}
	if token != "" {
		u.RawQuery = url.Values{"token": {token}}.Encode()
	}
	return u.String()
}
