package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

type Store struct {
	DB     *sql.DB
	DBPath string

	settingsMu    sync.RWMutex
	settingsCache map[string]string
}

func Open(dbPath string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return nil, fmt.Errorf("mkdir data dir: %w", err)
	}

	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=cache_size(-8000)&_pragma=temp_store(FILE)&_pragma=foreign_keys(ON)", dbPath)
	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}

	// Single writer + limited reader pool keeps memory tightly bounded
	sqlDB.SetMaxOpenConns(4)
	sqlDB.SetMaxIdleConns(2)
	sqlDB.SetConnMaxLifetime(30 * time.Minute)

	pragmas := []string{
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = NORMAL;",
		"PRAGMA cache_size = -8000;",
		"PRAGMA temp_store = FILE;",
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA auto_vacuum = INCREMENTAL;",
	}
	for _, p := range pragmas {
		if _, err := sqlDB.Exec(p); err != nil {
			sqlDB.Close()
			return nil, fmt.Errorf("exec pragma %q: %w", p, err)
		}
	}

	s := &Store{
		DB:            sqlDB,
		DBPath:        dbPath,
		settingsCache: make(map[string]string, 32),
	}
	if err := s.migrate(); err != nil {
		sqlDB.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.DB.Close()
}

func (s *Store) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS users (
			id            INTEGER PRIMARY KEY AUTOINCREMENT,
			username      TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			token_version INTEGER NOT NULL DEFAULT 1,
			created_at    INTEGER NOT NULL,
			updated_at    INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS login_audit (
			id         INTEGER PRIMARY KEY AUTOINCREMENT,
			ip         TEXT NOT NULL,
			username   TEXT NOT NULL,
			success    INTEGER NOT NULL,
			user_agent TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_login_audit_time ON login_audit(created_at);`,
		`CREATE TABLE IF NOT EXISTS settings (
			key        TEXT PRIMARY KEY,
			value      TEXT NOT NULL,
			updated_at INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS domains (
			id              INTEGER PRIMARY KEY AUTOINCREMENT,
			host            TEXT NOT NULL UNIQUE,
			alias           TEXT NOT NULL DEFAULT '',
			group_tag       TEXT NOT NULL DEFAULT '',
			enabled         INTEGER NOT NULL DEFAULT 1,
			auto_discovered INTEGER NOT NULL DEFAULT 0,
			source          TEXT NOT NULL DEFAULT 'manual',
			npm_id          INTEGER NOT NULL DEFAULT 0,
			forward_target  TEXT NOT NULL DEFAULT '',
			ssl_forced      INTEGER NOT NULL DEFAULT 0,
			http2_support   INTEGER NOT NULL DEFAULT 0,
			websocket       INTEGER NOT NULL DEFAULT 0,
			first_seen_at   INTEGER NOT NULL,
			last_seen_at    INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS access_logs (
			id             INTEGER PRIMARY KEY AUTOINCREMENT,
			ts             INTEGER NOT NULL,
			host           TEXT NOT NULL,
			real_ip        TEXT NOT NULL,
			proxy_chain    TEXT NOT NULL DEFAULT '',
			country        TEXT NOT NULL DEFAULT '',
			province       TEXT NOT NULL DEFAULT '',
			city           TEXT NOT NULL DEFAULT '',
			isp            TEXT NOT NULL DEFAULT '',
			method         TEXT NOT NULL,
			uri            TEXT NOT NULL,
			status         INTEGER NOT NULL,
			bytes_sent     INTEGER NOT NULL,
			request_length INTEGER NOT NULL,
			request_time   REAL NOT NULL,
			upstream_time  REAL NOT NULL,
			upstream_addr  TEXT NOT NULL DEFAULT '',
			protocol       TEXT NOT NULL DEFAULT '',
			referer_host   TEXT NOT NULL DEFAULT '',
			referer        TEXT NOT NULL DEFAULT '',
			os             TEXT NOT NULL DEFAULT '',
			browser        TEXT NOT NULL DEFAULT '',
			device_type    TEXT NOT NULL DEFAULT '',
			is_bot         INTEGER NOT NULL DEFAULT 0,
			bot_name       TEXT NOT NULL DEFAULT '',
			user_agent     TEXT NOT NULL DEFAULT ''
		);`,
		`CREATE INDEX IF NOT EXISTS idx_logs_ts ON access_logs(ts);`,
		`CREATE INDEX IF NOT EXISTS idx_logs_host_ts ON access_logs(host, ts);`,
		`CREATE INDEX IF NOT EXISTS idx_logs_ip_ts ON access_logs(real_ip, ts);`,
		`CREATE INDEX IF NOT EXISTS idx_logs_status_ts ON access_logs(status, ts);`,
		`CREATE INDEX IF NOT EXISTS idx_logs_slow_ts ON access_logs(request_time, ts);`,
		`CREATE TABLE IF NOT EXISTS agg_minute (
			bucket         INTEGER NOT NULL,
			host           TEXT NOT NULL,
			pv             INTEGER NOT NULL DEFAULT 0,
			uv             INTEGER NOT NULL DEFAULT 0,
			bytes_sent     INTEGER NOT NULL DEFAULT 0,
			request_length INTEGER NOT NULL DEFAULT 0,
			s_2xx          INTEGER NOT NULL DEFAULT 0,
			s_3xx          INTEGER NOT NULL DEFAULT 0,
			s_4xx          INTEGER NOT NULL DEFAULT 0,
			s_5xx          INTEGER NOT NULL DEFAULT 0,
			req_time_sum   REAL NOT NULL DEFAULT 0,
			req_time_max   REAL NOT NULL DEFAULT 0,
			up_time_sum    REAL NOT NULL DEFAULT 0,
			up_count       INTEGER NOT NULL DEFAULT 0,
			lat_lt100      INTEGER NOT NULL DEFAULT 0,
			lat_100_500    INTEGER NOT NULL DEFAULT 0,
			lat_500_1000   INTEGER NOT NULL DEFAULT 0,
			lat_gt1000     INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (bucket, host)
		);`,
		`CREATE TABLE IF NOT EXISTS agg_hour (
			bucket         INTEGER NOT NULL,
			host           TEXT NOT NULL,
			pv             INTEGER NOT NULL DEFAULT 0,
			uv             INTEGER NOT NULL DEFAULT 0,
			bytes_sent     INTEGER NOT NULL DEFAULT 0,
			request_length INTEGER NOT NULL DEFAULT 0,
			s_2xx          INTEGER NOT NULL DEFAULT 0,
			s_3xx          INTEGER NOT NULL DEFAULT 0,
			s_4xx          INTEGER NOT NULL DEFAULT 0,
			s_5xx          INTEGER NOT NULL DEFAULT 0,
			req_time_sum   REAL NOT NULL DEFAULT 0,
			req_time_max   REAL NOT NULL DEFAULT 0,
			up_time_sum    REAL NOT NULL DEFAULT 0,
			up_count       INTEGER NOT NULL DEFAULT 0,
			lat_lt100      INTEGER NOT NULL DEFAULT 0,
			lat_100_500    INTEGER NOT NULL DEFAULT 0,
			lat_500_1000   INTEGER NOT NULL DEFAULT 0,
			lat_gt1000     INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (bucket, host)
		);`,
		`CREATE TABLE IF NOT EXISTS agg_geo_hour (
			bucket     INTEGER NOT NULL,
			host       TEXT NOT NULL,
			country    TEXT NOT NULL,
			province   TEXT NOT NULL,
			city       TEXT NOT NULL,
			isp        TEXT NOT NULL,
			pv         INTEGER NOT NULL DEFAULT 0,
			bytes_sent INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (bucket, host, country, province, city, isp)
		);`,
		`CREATE TABLE IF NOT EXISTS agg_ip_hour (
			bucket      INTEGER NOT NULL,
			host        TEXT NOT NULL,
			real_ip     TEXT NOT NULL,
			country     TEXT NOT NULL DEFAULT '',
			province    TEXT NOT NULL DEFAULT '',
			city        TEXT NOT NULL DEFAULT '',
			isp         TEXT NOT NULL DEFAULT '',
			pv          INTEGER NOT NULL DEFAULT 0,
			bytes_sent  INTEGER NOT NULL DEFAULT 0,
			err_4xx     INTEGER NOT NULL DEFAULT 0,
			err_5xx     INTEGER NOT NULL DEFAULT 0,
			suspicious  INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (bucket, host, real_ip)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_agg_ip_hour_ip ON agg_ip_hour(real_ip, bucket);`,
		`CREATE TABLE IF NOT EXISTS agg_uri_hour (
			bucket       INTEGER NOT NULL,
			host         TEXT NOT NULL,
			uri          TEXT NOT NULL,
			pv           INTEGER NOT NULL DEFAULT 0,
			bytes_sent   INTEGER NOT NULL DEFAULT 0,
			err_count    INTEGER NOT NULL DEFAULT 0,
			req_time_sum REAL NOT NULL DEFAULT 0,
			req_time_max REAL NOT NULL DEFAULT 0,
			PRIMARY KEY (bucket, host, uri)
		);`,
		`CREATE TABLE IF NOT EXISTS agg_status_hour (
			bucket INTEGER NOT NULL,
			host   TEXT NOT NULL,
			status INTEGER NOT NULL,
			pv     INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (bucket, host, status)
		);`,
		`CREATE TABLE IF NOT EXISTS agg_client_hour (
			bucket      INTEGER NOT NULL,
			host        TEXT NOT NULL,
			os          TEXT NOT NULL,
			browser     TEXT NOT NULL,
			device_type TEXT NOT NULL,
			is_bot      INTEGER NOT NULL,
			bot_name    TEXT NOT NULL,
			pv          INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (bucket, host, os, browser, device_type, is_bot, bot_name)
		);`,
		`CREATE TABLE IF NOT EXISTS agg_referer_hour (
			bucket       INTEGER NOT NULL,
			host         TEXT NOT NULL,
			referer_host TEXT NOT NULL,
			pv           INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (bucket, host, referer_host)
		);`,
		`CREATE TABLE IF NOT EXISTS certificates (
			id          INTEGER PRIMARY KEY AUTOINCREMENT,
			name        TEXT NOT NULL,
			provider    TEXT NOT NULL DEFAULT 'custom',
			domains     TEXT NOT NULL DEFAULT '[]',
			cert_path   TEXT NOT NULL,
			key_path    TEXT NOT NULL,
			expires_at  INTEGER NOT NULL DEFAULT 0,
			auto_renew  INTEGER NOT NULL DEFAULT 0,
			created_at  INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS access_lists (
			id               INTEGER PRIMARY KEY AUTOINCREMENT,
			name             TEXT NOT NULL UNIQUE,
			allow_ips        TEXT NOT NULL DEFAULT '',
			deny_ips         TEXT NOT NULL DEFAULT '',
			basic_auth_users TEXT NOT NULL DEFAULT '[]',
			created_at       INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS proxy_hosts (
			id              INTEGER PRIMARY KEY AUTOINCREMENT,
			domain_names    TEXT NOT NULL,
			alias           TEXT NOT NULL DEFAULT '',
			group_tag       TEXT NOT NULL DEFAULT '',
			forward_scheme  TEXT NOT NULL DEFAULT 'http',
			forward_host    TEXT NOT NULL DEFAULT '127.0.0.1',
			forward_port    INTEGER NOT NULL DEFAULT 80,
			certificate_id  INTEGER NOT NULL DEFAULT 0,
			ssl_forced      INTEGER NOT NULL DEFAULT 0,
			http2_support   INTEGER NOT NULL DEFAULT 1,
			websocket       INTEGER NOT NULL DEFAULT 1,
			hsts_enabled    INTEGER NOT NULL DEFAULT 0,
			block_exploits  INTEGER NOT NULL DEFAULT 0,
			caching_enabled INTEGER NOT NULL DEFAULT 0,
			client_max_body TEXT NOT NULL DEFAULT '100m',
			advanced_config TEXT NOT NULL DEFAULT '',
			access_list_id  INTEGER NOT NULL DEFAULT 0,
			enabled         INTEGER NOT NULL DEFAULT 1,
			created_at      INTEGER NOT NULL,
			updated_at      INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS redirection_hosts (
			id             INTEGER PRIMARY KEY AUTOINCREMENT,
			domain_names   TEXT NOT NULL,
			forward_scheme TEXT NOT NULL DEFAULT 'https',
			forward_domain TEXT NOT NULL,
			http_code      INTEGER NOT NULL DEFAULT 301,
			preserve_path  INTEGER NOT NULL DEFAULT 1,
			certificate_id INTEGER NOT NULL DEFAULT 0,
			ssl_forced     INTEGER NOT NULL DEFAULT 0,
			enabled        INTEGER NOT NULL DEFAULT 1,
			created_at     INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS dead_hosts (
			id             INTEGER PRIMARY KEY AUTOINCREMENT,
			domain_names   TEXT NOT NULL,
			certificate_id INTEGER NOT NULL DEFAULT 0,
			ssl_forced     INTEGER NOT NULL DEFAULT 0,
			hsts_enabled   INTEGER NOT NULL DEFAULT 0,
			enabled        INTEGER NOT NULL DEFAULT 1,
			created_at     INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS stream_hosts (
			id              INTEGER PRIMARY KEY AUTOINCREMENT,
			incoming_port   INTEGER NOT NULL UNIQUE,
			forwarding_host TEXT NOT NULL,
			forwarding_port INTEGER NOT NULL,
			tcp_forwarding  INTEGER NOT NULL DEFAULT 1,
			udp_forwarding  INTEGER NOT NULL DEFAULT 0,
			remark          TEXT NOT NULL DEFAULT '',
			enabled         INTEGER NOT NULL DEFAULT 1,
			created_at      INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS ip_bans (
			ip         TEXT PRIMARY KEY,
			ban_type   TEXT NOT NULL DEFAULT 'temp',
			source     TEXT NOT NULL DEFAULT 'manual',
			reason     TEXT NOT NULL DEFAULT '',
			jail       TEXT NOT NULL DEFAULT '',
			err_4xx    INTEGER NOT NULL DEFAULT 0,
			err_5xx    INTEGER NOT NULL DEFAULT 0,
			expires_at INTEGER NOT NULL DEFAULT 0,
			active     INTEGER NOT NULL DEFAULT 1,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_ip_bans_active ON ip_bans(active, ban_type, expires_at);`,
		`CREATE TABLE IF NOT EXISTS ban_events (
			id         INTEGER PRIMARY KEY AUTOINCREMENT,
			ip         TEXT NOT NULL,
			action     TEXT NOT NULL,
			ban_type   TEXT NOT NULL DEFAULT '',
			source     TEXT NOT NULL DEFAULT '',
			reason     TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_ban_events_time ON ban_events(created_at DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_ban_events_ip_action_time ON ban_events(ip, action, created_at);`,
	}

	for _, stmt := range stmts {
		if _, err := s.DB.Exec(stmt); err != nil {
			return fmt.Errorf("exec %s: %w", stmt[:min(40, len(stmt))], err)
		}
	}

	// Additive column migrations (safe on existing databases)
	alterStmts := []string{
		`ALTER TABLE proxy_hosts ADD COLUMN custom_locations TEXT NOT NULL DEFAULT '[]';`,
		`ALTER TABLE proxy_hosts ADD COLUMN proxy_timeout INTEGER NOT NULL DEFAULT 60;`,
		`ALTER TABLE proxy_hosts ADD COLUMN link_type TEXT NOT NULL DEFAULT 'local';`,
		`ALTER TABLE access_logs ADD COLUMN is_stream INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE agg_minute ADD COLUMN stream_pv INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE agg_minute ADD COLUMN short_pv INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE agg_minute ADD COLUMN short_req_sum REAL NOT NULL DEFAULT 0;`,
		`ALTER TABLE agg_hour ADD COLUMN stream_pv INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE agg_hour ADD COLUMN short_pv INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE agg_hour ADD COLUMN short_req_sum REAL NOT NULL DEFAULT 0;`,
	}
	for _, stmt := range alterStmts {
		_, _ = s.DB.Exec(stmt) // ignore "duplicate column name"
	}
	return nil
}

func (s *Store) GetSetting(key, fallback string) string {
	s.settingsMu.RLock()
	if val, ok := s.settingsCache[key]; ok {
		s.settingsMu.RUnlock()
		return val
	}
	s.settingsMu.RUnlock()

	var val string
	err := s.DB.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&val)
	if err != nil {
		return fallback
	}
	s.settingsMu.Lock()
	s.settingsCache[key] = val
	s.settingsMu.Unlock()
	return val
}

func (s *Store) SetSetting(key, value string) error {
	now := time.Now().Unix()
	_, err := s.DB.Exec(
		`INSERT INTO settings(key, value, updated_at) VALUES(?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		key, value, now,
	)
	if err == nil {
		s.settingsMu.Lock()
		s.settingsCache[key] = value
		s.settingsMu.Unlock()
	}
	return err
}

func (s *Store) InvalidateSettingsCache() {
	s.settingsMu.Lock()
	clear(s.settingsCache)
	s.settingsMu.Unlock()
}

func (s *Store) Cleanup(ctx context.Context, detailDays int, maxDetailRows int, aggDays int) error {
	if detailDays <= 0 {
		detailDays = 3
	}
	if maxDetailRows <= 0 {
		maxDetailRows = 200000
	}
	if aggDays <= 0 {
		aggDays = 90
	}

	now := time.Now().Unix()
	detailCutoff := now - int64(detailDays)*86400
	minuteCutoff := now - 7*86400
	aggCutoff := now - int64(aggDays)*86400

	var errs []error
	// 1. Delete expired detail logs
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM access_logs WHERE ts < ?`, detailCutoff); err != nil {
		errs = append(errs, err)
	}

	// 2. Cap total rows in access_logs
	var count int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM access_logs`).Scan(&count); err == nil && count > maxDetailRows {
		excess := count - maxDetailRows
		if _, err := s.DB.ExecContext(ctx, `DELETE FROM access_logs WHERE id IN (SELECT id FROM access_logs ORDER BY id ASC LIMIT ?)`, excess); err != nil {
			errs = append(errs, err)
		}
	}

	// 3. Delete expired minute & hour aggregations
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM agg_minute WHERE bucket < ?`, minuteCutoff); err != nil {
		errs = append(errs, err)
	}
	hourTables := []string{
		"agg_hour", "agg_geo_hour", "agg_ip_hour",
		"agg_uri_hour", "agg_status_hour", "agg_client_hour", "agg_referer_hour",
	}
	for _, tbl := range hourTables {
		if _, err := s.DB.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE bucket < ?`, tbl), aggCutoff); err != nil {
			errs = append(errs, err)
		}
	}

	// 4. Trim old login audit & ban event logs (> aggDays)
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM login_audit WHERE created_at < ?`, aggCutoff); err != nil {
		errs = append(errs, err)
	}
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM ban_events WHERE created_at < ?`, aggCutoff); err != nil {
		errs = append(errs, err)
	}

	// 5. Incremental vacuum to reclaim pages without blocking
	if _, err := s.DB.ExecContext(ctx, `PRAGMA incremental_vacuum(200);`); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
