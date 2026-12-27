package npm

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"nginx-pulse/internal/db"
)

type ProxyHost struct {
	ID                    int64
	DomainNames           []string
	ForwardScheme         string
	ForwardHost           string
	ForwardPort           int
	Enabled               bool
	SSLForced             bool
	HTTP2Support          bool
	AllowWebsocketUpgrade bool
}

type SyncResult struct {
	Synced  int      `json:"synced"`
	Domains []string `json:"domains"`
	NPMDB   string   `json:"npm_db"`
}

// SyncFromDB opens Nginx Proxy Manager's database.sqlite in strict read-only mode
// and upserts all active proxy_host domains into NginxPulse's domains table.
func SyncFromDB(ctx context.Context, store *db.Store, npmDBPath string) (*SyncResult, error) {
	npmDBPath = strings.TrimSpace(npmDBPath)
	if npmDBPath == "" {
		return nil, fmt.Errorf("未配置 NPM 数据库路径")
	}
	if _, err := os.Stat(npmDBPath); err != nil {
		return nil, fmt.Errorf("无法访问 NPM 数据库 %s: %w", npmDBPath, err)
	}

	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(3000)", npmDBPath)
	npmDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("打开 NPM 数据库失败: %w", err)
	}
	defer npmDB.Close()

	rows, err := npmDB.QueryContext(ctx, `
		SELECT id, domain_names, forward_scheme, forward_host, forward_port,
		       enabled, ssl_forced, http2_support, allow_websocket_upgrade
		FROM proxy_host
		WHERE is_deleted = 0
		ORDER BY id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("查询 NPM proxy_host 失败: %w", err)
	}
	defer rows.Close()

	var hosts []ProxyHost
	for rows.Next() {
		var (
			h        ProxyHost
			rawNames string
			en, ssl, h2, ws int
		)
		if err := rows.Scan(&h.ID, &rawNames, &h.ForwardScheme, &h.ForwardHost, &h.ForwardPort, &en, &ssl, &h2, &ws); err != nil {
			continue
		}
		var names []string
		if err := json.Unmarshal([]byte(rawNames), &names); err != nil {
			continue
		}
		h.DomainNames = names
		h.Enabled = en != 0
		h.SSLForced = ssl != 0
		h.HTTP2Support = h2 != 0
		h.AllowWebsocketUpgrade = ws != 0
		hosts = append(hosts, h)
	}

	now := time.Now().Unix()
	res := &SyncResult{NPMDB: npmDBPath}

	tx, err := store.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO domains(
			host, alias, group_tag, enabled, auto_discovered, source,
			npm_id, forward_target, ssl_forced, http2_support, websocket,
			first_seen_at, last_seen_at
		) VALUES(?, '', 'NPM', ?, 0, 'npm', ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(host) DO UPDATE SET
			enabled = excluded.enabled,
			auto_discovered = 0,
			source = 'npm',
			npm_id = excluded.npm_id,
			forward_target = excluded.forward_target,
			ssl_forced = excluded.ssl_forced,
			http2_support = excluded.http2_support,
			websocket = excluded.websocket,
			group_tag = CASE WHEN domains.group_tag = '' THEN 'NPM' ELSE domains.group_tag END
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()

	for _, h := range hosts {
		target := fmt.Sprintf("%s://%s:%d", h.ForwardScheme, h.ForwardHost, h.ForwardPort)
		en, ssl, h2, ws := b2i(h.Enabled), b2i(h.SSLForced), b2i(h.HTTP2Support), b2i(h.AllowWebsocketUpgrade)
		for _, domain := range h.DomainNames {
			domain = strings.ToLower(strings.TrimSpace(domain))
			if domain == "" {
				continue
			}
			if _, err = stmt.ExecContext(ctx, domain, en, h.ID, target, ssl, h2, ws, now, now); err != nil {
				return nil, err
			}
			res.Synced++
			res.Domains = append(res.Domains, domain)
		}
	}

	if err = tx.Commit(); err != nil {
		return nil, err
	}
	log.Printf("[npm] synced %d domains from %s", res.Synced, npmDBPath)
	return res, nil
}

func StartAutoSync(ctx context.Context, store *db.Store, getPath func() string) {
	syncOnce := func() {
		p := getPath()
		if p == "" {
			return
		}
		if _, err := SyncFromDB(ctx, store, p); err != nil {
			log.Printf("[npm] auto-sync warning: %v", err)
		}
	}
	syncOnce()
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			syncOnce()
		}
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
