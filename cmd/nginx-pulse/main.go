package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"nginx-pulse/internal/api"
	"nginx-pulse/internal/auth"
	"nginx-pulse/internal/config"
	"nginx-pulse/internal/db"
	"nginx-pulse/internal/fail2ban"
	"nginx-pulse/internal/geoip"
	"nginx-pulse/internal/ingest"
	"nginx-pulse/internal/mockgen"
	"nginx-pulse/internal/npm"
	"nginx-pulse/internal/proxy"
	"nginx-pulse/web"
)

func main() {
	// Default soft memory limit 80MiB if GOMEMLIMIT is not set externally
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(80 * 1024 * 1024)
	}

	cfg := config.Load()

	store, err := db.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("[fatal] open db: %v", err)
	}
	defer store.Close()

	authMgr, err := auth.NewManager(store, cfg.JWTSecret, cfg.CookieSecure)
	if err != nil {
		log.Fatalf("[fatal] init auth: %v", err)
	}
	if err := authMgr.EnsureEnvAdmin(cfg.AdminUser, cfg.AdminPass); err != nil {
		log.Fatalf("[fatal] ensure env admin: %v", err)
	}

	// Persist CLI-supplied defaults into settings if not yet stored
	if cfg.NPMDBPath != "" && store.GetSetting("npm_db_path", "") == "" {
		_ = store.SetSetting("npm_db_path", cfg.NPMDBPath)
	}
	if len(cfg.LogPaths) > 0 && store.GetSetting("log_paths", "") == "" {
		_ = store.SetSetting("log_paths", strings.Join(cfg.LogPaths, ","))
	}

	geo := geoip.New(cfg.GeoIPPath)
	defer geo.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	var bgWG sync.WaitGroup
	pipeline := ingest.NewPipeline(store)
	writerCtx, stopWriter := context.WithCancel(context.Background())
	defer stopWriter()
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		pipeline.Run(writerCtx)
	}()

	tailer := ingest.NewMultiTailer(pipeline, geo)
	var mockDone <-chan struct{}

	if cfg.MockMode {
		log.Printf("[main] starting in MOCK mode")
		mockDone = mockgen.Start(ctx, store, pipeline)
	} else {
		paths := cfg.LogPaths
		if len(paths) == 0 {
			if saved := store.GetSetting("log_paths", ""); saved != "" {
				for _, p := range strings.Split(saved, ",") {
					if p = strings.TrimSpace(p); p != "" {
						paths = append(paths, p)
					}
				}
			}
		}
		if len(paths) > 0 {
			tailer.Reload(ctx, paths)
		}
	}

	// Background retention cleanup every 10 minutes
	go func() {
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				dDays, _ := strconv.Atoi(store.GetSetting("detail_retention_days", "3"))
				dMax, _ := strconv.Atoi(store.GetSetting("detail_max_rows", "200000"))
				aDays, _ := strconv.Atoi(store.GetSetting("agg_retention_days", "90"))
				if err := store.Cleanup(ctx, dDays, dMax, aDays); err != nil {
					log.Printf("[cleanup] error: %v", err)
				}
			}
		}
	}()

	// Auto-migrate from NPM once on startup if proxy_hosts is empty and npm-db exists
	logPath := "/var/log/nginx/pulse_access.log"
	if len(cfg.LogPaths) > 0 {
		logPath = cfg.LogPaths[0]
	}
	proxyMgr := proxy.NewManager(store, cfg.NginxDir, cfg.DataDir, logPath, cfg.MockMode)

	if !cfg.MockMode && cfg.NPMDBPath != "" {
		var pCnt int
		_ = store.DB.QueryRow(`SELECT COUNT(*) FROM proxy_hosts`).Scan(&pCnt)
		if pCnt == 0 {
			if _, mErr := npm.FullMigrate(ctx, store, proxyMgr, cfg.NPMDBPath, "", false); mErr != nil {
				log.Printf("[npm-migrate] initial auto-import skipped: %v", mErr)
			}
		}
	}
	if !cfg.MockMode {
		var pCnt int
		_ = store.DB.QueryRow(`SELECT COUNT(*) FROM proxy_hosts`).Scan(&pCnt)
		if pCnt > 0 {
			if out, sErr := proxyMgr.SyncAndReload(ctx); sErr != nil {
				log.Printf("[proxy] startup sync warning: %v (%s)", sErr, out)
			} else {
				log.Printf("[proxy] synced %d proxy hosts to %s", pCnt, cfg.NginxDir)
			}
		}
		go proxyMgr.StartAutoRenew(ctx)
	}

	f2bMgr := fail2ban.NewManager(cfg.MockMode)
	srv := api.NewServer(ctx, store, authMgr, tailer, proxyMgr, f2bMgr, geo, cfg.MockMode)
	go srv.RunBanMaintenance(ctx)
	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Router(web.Assets()),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		log.Printf("[main] NginxPulse listening on %s", cfg.ListenAddr)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[fatal] http server: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("[main] shutting down gracefully...")
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	_ = httpSrv.Shutdown(shutCtx)

	// Wait for pipeline to flush final buffered batch before store.Close()
	done := make(chan struct{})
	go func() {
		// Stop producers before the writer checks for an empty queue.
		tailer.Reload(ctx, nil)
		if mockDone != nil {
			<-mockDone
		}
		stopWriter()
		bgWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		log.Printf("[main] timed out waiting for pipeline flush")
	}
}
