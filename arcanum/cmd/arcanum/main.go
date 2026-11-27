// Command arcanum is the connections service (design section 4).
//
//	arcanum -config arcanum.yaml               run the service
//	arcanum -config arcanum.yaml -check-config validate and exit (section 4.5)
//	arcanum -version                           print the release and exit
//	arcanum admin [-socket PATH] <command>     operator client of the admin socket (section 4.8)
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/stefanofoti/arcanum/arcanum/internal/admin"
	"github.com/stefanofoti/arcanum/arcanum/internal/api"
	"github.com/stefanofoti/arcanum/arcanum/internal/auth"
	"github.com/stefanofoti/arcanum/arcanum/internal/config"
	"github.com/stefanofoti/arcanum/arcanum/internal/crypto"
	"github.com/stefanofoti/arcanum/arcanum/internal/keycloak"
	"github.com/stefanofoti/arcanum/arcanum/internal/provider"
	"github.com/stefanofoti/arcanum/arcanum/internal/service"
	"github.com/stefanofoti/arcanum/arcanum/internal/store"
)

// version is the release, set at build time with
// -ldflags "-X main.version=<tag>"; the image tag of the release (R27, section 9.10).
var version = "dev"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "admin" {
		if err := adminCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "arcanum admin:", err)
			os.Exit(1)
		}
		return
	}
	cfgPath := flag.String("config", "/etc/arcanum/arcanum.yaml", "configuration file")
	check := flag.Bool("check-config", false, "validate the configuration and the files it names, then exit")
	showVersion := flag.Bool("version", false, "print the release and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	if err := run(*cfgPath, *check, log); err != nil {
		fmt.Fprintln(os.Stderr, "arcanum:", err)
		os.Exit(1)
	}
}

// adminCommand is the client of the admin socket (section 4.8).
func adminCommand(args []string) error {
	return admin.RunCLI(context.Background(), args, os.Stdout)
}

func run(cfgPath string, check bool, log *slog.Logger) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	keys, adapters, err := loadSecrets(cfg)
	if err != nil {
		return err
	}
	if check {
		fmt.Println("configuration OK")
		return nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pw := ""
	if cfg.Database.PasswordFile != "" {
		b, err := os.ReadFile(cfg.Database.PasswordFile)
		if err != nil {
			return fmt.Errorf("database.password_file: %w", err)
		}
		pw = strings.TrimSpace(string(b))
	}
	st, err := store.Open(ctx, cfg.Database.URL, pw, cfg.Database.MaxConns)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		return err
	}

	svc := service.New(cfg, st, keys, adapters, log)
	b, err := os.ReadFile(cfg.KeycloakSyncClientSecretFile)
	if err != nil {
		return fmt.Errorf("keycloak_sync_client_secret_file: %w", err)
	}
	svc.SetKeycloak(&keycloak.Client{TokenURL: cfg.KeycloakTokenURL, AdminURL: cfg.KeycloakAdminURL,
		ClientID: cfg.KeycloakSyncClientID, ClientSecret: strings.TrimSpace(string(b)),
		HTTP: &http.Client{Timeout: 10 * time.Second}})
	go svc.Run(ctx) // user-state sync (section 4.3a) and retention purge
	ver := auth.NewVerifier(cfg, nil)
	a := api.New(svc, ver, log, func(ctx context.Context) error {
		if err := checkKeyFiles(cfg); err != nil {
			return err
		}
		return st.Pool().Ping(ctx)
	})

	adminL, err := admin.Listen(cfg.Server.AdminSocket)
	if err != nil {
		return err
	}
	versions := make([]int, 0, len(cfg.Keys.MasterKeys))
	for _, k := range cfg.Keys.MasterKeys {
		versions = append(versions, k.Version)
	}
	adminSrv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: admin.Handler(func() admin.Status {
		return admin.Status{Version: version, Issuer: cfg.Issuer, ActiveMasterKey: keys.ActiveVersion(), MasterKeys: versions}
	}, svc)}

	public := &http.Server{Addr: cfg.Server.PublicListen, Handler: a.Public(),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second}
	callers := &http.Server{Addr: cfg.Server.CallersListen, Handler: a.Callers(),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 90 * time.Second}

	errc := make(chan error, 4)
	go func() { errc <- adminSrv.Serve(adminL) }()
	var metricsSrv *http.Server
	if cfg.Server.MetricsListen != "" {
		// Counts and states, no token, no user: on the internal network, apart
		// from the caller API, so that no caller credential is involved (section 9.10).
		mux := http.NewServeMux()
		mux.Handle("GET /metrics", svc.Metrics().Handler())
		metricsSrv = &http.Server{Addr: cfg.Server.MetricsListen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		go func() { errc <- metricsSrv.ListenAndServe() }()
	}
	go func() { errc <- public.ListenAndServe() }()
	// Plain HTTP: this listener is on the instance's internal network only (R24).
	go func() { errc <- callers.ListenAndServe() }()
	log.Info("arcanum started", "version", version, "public", cfg.Server.PublicListen, "callers", cfg.Server.CallersListen,
		"issuer", cfg.Issuer, "active_master_key", keys.ActiveVersion())

	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = public.Shutdown(sctx)
	_ = callers.Shutdown(sctx)
	_ = adminSrv.Shutdown(sctx)
	if metricsSrv != nil {
		_ = metricsSrv.Shutdown(sctx)
	}
	return nil
}

// checkKeyFiles is the key part of readyz (R6): the active master key and
// every version still listed must be readable now, not only at start-up.
func checkKeyFiles(cfg *config.Config) error {
	files := map[int]string{}
	for _, k := range cfg.Keys.MasterKeys {
		files[k.Version] = k.File
	}
	_, err := crypto.LoadKeyring(cfg.Keys.ActiveMasterKey, files)
	return err
}

// loadSecrets reads the master keys and the OAuth client secrets, so a
// missing or malformed file stops start-up and -check-config (section 4.5).
func loadSecrets(cfg *config.Config) (*crypto.Keyring, map[string]provider.Adapter, error) {
	files := map[int]string{}
	for _, k := range cfg.Keys.MasterKeys {
		files[k.Version] = k.File
	}
	keys, err := crypto.LoadKeyring(cfg.Keys.ActiveMasterKey, files)
	if err != nil {
		return nil, nil, err
	}
	redirect := strings.TrimRight(cfg.Server.PublicURL, "/") + "/v1/oauth/callback"
	adapters := map[string]provider.Adapter{}
	for _, oc := range cfg.OAuthClients {
		b, err := os.ReadFile(oc.ClientSecretFile)
		if err != nil {
			return nil, nil, fmt.Errorf("oauth_clients.%s: %w", oc.ID, err)
		}
		var ep config.Endpoints
		if oc.Endpoints != nil {
			ep = *oc.Endpoints
		}
		adapters[oc.ID] = provider.NewGoogle(oc.ClientID, strings.TrimSpace(string(b)), redirect, ep.Authorize, ep.Token, ep.Revoke)
	}
	return keys, adapters, nil
}
