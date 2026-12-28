// Passgate: autenticación sin contraseñas con passkeys.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/miguelacaceresrios/passgate/internal/server"
	"github.com/miguelacaceresrios/passgate/internal/store"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	addr := flag.String("addr", env("PASSGATE_ADDR", ":8080"), "dirección donde escucha")
	origin := flag.String("origin", env("PASSGATE_ORIGIN", "http://localhost:8080"), "origen público, sin barra final")
	db := flag.String("db", env("PASSGATE_DB", "passgate.db"), "archivo SQLite")
	proxy := flag.Bool("trust-proxy", os.Getenv("PASSGATE_TRUST_PROXY") == "1", "tomar la IP de X-Forwarded-For; solo detrás de un proxy propio")
	flag.Parse()

	if err := run(log, *addr, *origin, *db, *proxy); err != nil {
		log.Error("passgate se detuvo", "error", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger, addr, origin, dbPath string, proxy bool) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := store.Open(dbPath, time.Now)
	if err != nil {
		return err
	}
	defer st.Close()
	app, err := server.New(server.Config{Origin: origin, TrustProxy: proxy, Now: time.Now, Log: log}, st)
	if err != nil {
		return err
	}

	srv := &http.Server{Addr: addr, Handler: app, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: time.Minute}
	failed := make(chan error, 1)
	go func() { failed <- srv.ListenAndServe() }()
	log.Info("passgate escuchando", "addr", addr, "origin", origin)

	tick := time.NewTicker(10 * time.Minute)
	defer tick.Stop()
	for {
		select {
		case err := <-failed:
			return err
		case <-tick.C:
			if err := app.Purge(ctx); err != nil && !errors.Is(err, context.Canceled) {
				log.Error("limpieza", "error", err)
			}
		case <-ctx.Done():
			end, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return srv.Shutdown(end)
		}
	}
}
