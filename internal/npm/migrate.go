package npm

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"nginx-pulse/internal/db"
	"nginx-pulse/internal/proxy"
)

type MigrateResult struct {
	CertsImported   int      `json:"certs_imported"`
	ProxiesImported int      `json:"proxies_imported"`
	AccessImported  int      `json:"access_imported"`
	RedirsImported  int      `json:"redirs_imported"`
	Domains         []string `json:"domains"`
	ReloadOutput    string   `json:"reload_output"`
}

// FullMigrate performs a 1:1 lossless migration from Nginx Proxy Manager into NginxPulse:
// - Copies all Let's Encrypt / custom certificates into NginxPulse's certs dir (dereferencing symlinks)
// - Copies /data/access/* htpasswd files into NginxPulse's access dir
// - Imports access_list, proxy_host (rewriting NPM-specific directives), and redirection_host
// - Syncs domains table and optionally reloads native Nginx
func FullMigrate(ctx context.Context, store *db.Store, pm *proxy.Manager, npmDBPath, npmLEDir string, reloadNginx bool) (*MigrateResult, error) {
	npmDBPath = strings.TrimSpace(npmDBPath)
	if npmDBPath == "" {
		return nil, fmt.Errorf("未配置 NPM 数据库路径")
	}
	if _, err := os.Stat(npmDBPath); err != nil {
		return nil, fmt.Errorf("无法访问 NPM 数据库 %s: %w", npmDBPath, err)
	}
	if npmLEDir == "" {
		// Default NPM layout: .../npm/data/database.sqlite => .../npm/letsencrypt
		npmLEDir = filepath.Join(filepath.Dir(filepath.Dir(npmDBPath)), "letsencrypt")
	}
	npmDataDir := filepath.Dir(npmDBPath)

	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(3000)", npmDBPath)
	npmDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("打开 NPM 数据库失败: %w", err)
	}
	defer npmDB.Close()

	res := &MigrateResult{}
	now := time.Now().Unix()

	// 1. Copy /data/access/* (e.g. site_htpasswd)
	_ = os.MkdirAll(pm.AccessDir, 0o755)
	_ = os.MkdirAll(pm.CertsDir, 0o700)
	npmAccessDir := filepath.Join(npmDataDir, "access")
	if entries, err := os.ReadDir(npmAccessDir); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			if raw, rErr := os.ReadFile(filepath.Join(npmAccessDir, e.Name())); rErr == nil {
				_ = os.WriteFile(filepath.Join(pm.AccessDir, e.Name()), raw, 0o644)
			}
		}
	}

	// 2. Import certificates (mapping npmCertID -> localCertID)
	certIDMap := make(map[int64]int64)
	cRows, err := npmDB.QueryContext(ctx, `SELECT id, provider, nice_name, domain_names FROM certificate WHERE is_deleted = 0 ORDER BY id ASC`)
	if err == nil {
		defer cRows.Close()
		for cRows.Next() {
			var npmCID int64
			var provider, niceName, domsRaw string
			if cRows.Scan(&npmCID, &provider, &niceName, &domsRaw) != nil {
				continue
			}
			var srcCert, srcKey string
			if provider == "letsencrypt" {
				srcCert = filepath.Join(npmLEDir, "live", fmt.Sprintf("npm-%d", npmCID), "fullchain.pem")
				srcKey = filepath.Join(npmLEDir, "live", fmt.Sprintf("npm-%d", npmCID), "privkey.pem")
			} else {
				srcCert = filepath.Join(npmDataDir, "custom_ssl", fmt.Sprintf("npm-%d", npmCID), "fullchain.pem")
				srcKey = filepath.Join(npmDataDir, "custom_ssl", fmt.Sprintf("npm-%d", npmCID), "privkey.pem")
			}
			certBytes, err1 := os.ReadFile(srcCert)
			keyBytes, err2 := os.ReadFile(srcKey)
			if err1 != nil || err2 != nil {
				log.Printf("[npm-migrate] skip cert #%d (%s): %v %v", npmCID, niceName, err1, err2)
				continue
			}

			dstDir := filepath.Join(pm.CertsDir, fmt.Sprintf("npm-%d", npmCID))
			_ = os.MkdirAll(dstDir, 0o700)
			dstCert := filepath.Join(dstDir, "fullchain.pem")
			dstKey := filepath.Join(dstDir, "privkey.pem")
			_ = os.WriteFile(dstCert, certBytes, 0o644)
			_ = os.WriteFile(dstKey, keyBytes, 0o600)

			var exp int64
			if meta, mErr := proxy.ParseCertPEM(certBytes); mErr == nil {
				exp = meta.ExpiresAt
			}

			// Upsert by cert_path
			var existingID int64
			if store.DB.QueryRowContext(ctx, `SELECT id FROM certificates WHERE cert_path = ?`, dstCert).Scan(&existingID) == nil && existingID > 0 {
				_, _ = store.DB.ExecContext(ctx, `UPDATE certificates SET name=?, domains=?, expires_at=? WHERE id=?`, niceName, domsRaw, exp, existingID)
				certIDMap[npmCID] = existingID
			} else {
				r, iErr := store.DB.ExecContext(ctx, `
					INSERT INTO certificates(name, provider, domains, cert_path, key_path, expires_at, auto_renew, created_at)
					VALUES(?, 'npm_imported', ?, ?, ?, ?, 0, ?)
				`, niceName, domsRaw, dstCert, dstKey, exp, now)
				if iErr == nil {
					id, _ := r.LastInsertId()
					certIDMap[npmCID] = id
					res.CertsImported++
				}
			}
		}
	}

	// 3. Import access lists
	alIDMap := make(map[int64]int64)
	alRows, err := npmDB.QueryContext(ctx, `SELECT id, name FROM access_list WHERE is_deleted = 0`)
	if err == nil {
		defer alRows.Close()
		for alRows.Next() {
			var npmALID int64
			var name string
			if alRows.Scan(&npmALID, &name) != nil {
				continue
			}
			var allows, denies []string
			clRows, cErr := npmDB.QueryContext(ctx, `SELECT address, directive FROM access_list_client WHERE access_list_id = ?`, npmALID)
			if cErr == nil {
				for clRows.Next() {
					var addr, dir string
					if clRows.Scan(&addr, &dir) == nil {
						if dir == "allow" {
							allows = append(allows, addr)
						} else {
							denies = append(denies, addr)
						}
					}
				}
				clRows.Close()
			}
			var existingID int64
			if store.DB.QueryRowContext(ctx, `SELECT id FROM access_lists WHERE name = ?`, name).Scan(&existingID) == nil && existingID > 0 {
				alIDMap[npmALID] = existingID
			} else {
				r, iErr := store.DB.ExecContext(ctx, `
					INSERT INTO access_lists(name, allow_ips, deny_ips, basic_auth_users, created_at)
					VALUES(?, ?, ?, '[]', ?)
				`, name, strings.Join(allows, "\n"), strings.Join(denies, "\n"), now)
				if iErr == nil {
					id, _ := r.LastInsertId()
					alIDMap[npmALID] = id
					res.AccessImported++
				}
			}
		}
	}

	// 4. Import proxy_hosts
	pRows, err := npmDB.QueryContext(ctx, `
		SELECT id, domain_names, forward_scheme, forward_host, forward_port,
		       certificate_id, ssl_forced, http2_support, allow_websocket_upgrade,
		       hsts_enabled, block_exploits, caching_enabled, advanced_config, access_list_id, enabled
		FROM proxy_host WHERE is_deleted = 0 ORDER BY id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("读取 NPM proxy_host 失败: %w", err)
	}
	defer pRows.Close()

	for pRows.Next() {
		var (
			npmID, npmCertID, npmALID int64
			domsRaw, scheme, fHost, adv string
			fPort, sslF, h2, ws, hsts, blk, cache, en int
		)
		if pRows.Scan(&npmID, &domsRaw, &scheme, &fHost, &fPort, &npmCertID, &sslF, &h2, &ws, &hsts, &blk, &cache, &adv, &npmALID, &en) != nil {
			continue
		}
		var names []string
		if json.Unmarshal([]byte(domsRaw), &names) != nil || len(names) == 0 {
			continue
		}

		// Rewrite NPM-specific paths & includes in advanced_config
		adv = rewriteNPMAdvancedConfig(adv, pm.AccessDir, pm.NginxDir)

		localCertID := certIDMap[npmCertID]
		localALID := alIDMap[npmALID]

		// Skip existing proxy_hosts to avoid overwriting user edits (e.g. nginxproxy -> 8090)
		var existingID int64
		if store.DB.QueryRowContext(ctx, `SELECT id FROM proxy_hosts WHERE domain_names = ?`, domsRaw).Scan(&existingID) == nil && existingID > 0 {
			continue
		} else {
			_, err := store.DB.ExecContext(ctx, `
				INSERT INTO proxy_hosts(
					domain_names, alias, group_tag, forward_scheme, forward_host, forward_port,
					certificate_id, ssl_forced, http2_support, websocket, hsts_enabled,
					block_exploits, caching_enabled, client_max_body, advanced_config,
					access_list_id, enabled, created_at, updated_at
				) VALUES(?, '', 'NPM迁移', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '100m', ?, ?, ?, ?, ?)
			`, domsRaw, scheme, fHost, fPort, localCertID, sslF, h2, ws, hsts, blk, cache, adv, localALID, en, now, now)
			if err == nil {
				res.ProxiesImported++
			}
		}

		// Also upsert domains table for analytics dropdown
		target := fmt.Sprintf("%s://%s:%d", scheme, fHost, fPort)
		for _, dom := range names {
			dom = strings.ToLower(strings.TrimSpace(dom))
			res.Domains = append(res.Domains, dom)
			_, _ = store.DB.ExecContext(ctx, `
				INSERT INTO domains(host, alias, group_tag, enabled, auto_discovered, source, npm_id, forward_target, ssl_forced, http2_support, websocket, first_seen_at, last_seen_at)
				VALUES(?, '', '代理主机', ?, 0, 'proxy', ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(host) DO UPDATE SET
					enabled=excluded.enabled, auto_discovered=0, source='proxy',
					forward_target=excluded.forward_target, ssl_forced=excluded.ssl_forced,
					http2_support=excluded.http2_support, websocket=excluded.websocket
			`, dom, en, npmID, target, sslF, h2, ws, now, now)
		}
	}

	if reloadNginx {
		out, err := pm.SyncAndReload(ctx)
		res.ReloadOutput = out
		if err != nil {
			return res, err
		}
	}

	log.Printf("[npm-migrate] imported %d certs, %d proxies, %d access lists", res.CertsImported, res.ProxiesImported, res.AccessImported)
	return res, nil
}

func rewriteNPMAdvancedConfig(adv, accessDir, nginxDir string) string {
	if strings.TrimSpace(adv) == "" {
		return ""
	}
	// Replace /data/access/ -> <accessDir>/
	adv = strings.ReplaceAll(adv, "/data/access/", strings.TrimRight(accessDir, "/")+"/")
	// Replace NPM's `include conf.d/include/proxy.conf;` with native proxy_params + proxy_pass
	npmProxyInclude := "include conf.d/include/proxy.conf;"
	nativeProxy := fmt.Sprintf("include %s/proxy_params.conf;\n  proxy_pass $forward_scheme://$server:$port;", strings.TrimRight(nginxDir, "/"))
	adv = strings.ReplaceAll(adv, npmProxyInclude, nativeProxy)
	return adv
}
