package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"golang.org/x/crypto/bcrypt"

	"nginx-pulse/internal/npm"
	"nginx-pulse/internal/proxy"
)

// --- Proxy Hosts CRUD ---

func (s *Server) handleListProxyHosts(w http.ResponseWriter, r *http.Request) {
	win := parseWindow(r)
	table := "agg_hour"
	if win.UseMin {
		table = "agg_minute"
	}

	// Preload traffic stats per host
	type stat struct {
		PV, Bytes, S2, S3, S4, S5 int64
		AvgMs                     float64
	}
	stats := make(map[string]stat)
	sRows, err := s.store.DB.Query(fmt.Sprintf(`
		SELECT host, SUM(pv), SUM(bytes_sent), SUM(s_2xx), SUM(s_3xx), SUM(s_4xx), SUM(s_5xx),
		       CASE WHEN SUM(short_pv)>0 THEN ROUND((SUM(short_req_sum)/SUM(short_pv))*1000,1)
		            WHEN SUM(pv)>0 THEN ROUND((SUM(req_time_sum)/SUM(pv))*1000,1) ELSE 0 END
		FROM %s WHERE bucket >= ? AND bucket <= ? GROUP BY host
	`, table), win.From, win.To)
	if err == nil {
		defer sRows.Close()
		for sRows.Next() {
			var h string
			var st stat
			if sRows.Scan(&h, &st.PV, &st.Bytes, &st.S2, &st.S3, &st.S4, &st.S5, &st.AvgMs) == nil {
				stats[h] = st
			}
		}
	}

	rows, err := s.store.DB.Query(`
		SELECT id, domain_names, alias, group_tag, forward_scheme, forward_host, forward_port,
		       certificate_id, ssl_forced, http2_support, websocket, hsts_enabled, block_exploits,
		       caching_enabled, client_max_body, proxy_timeout, link_type, custom_locations,
		       advanced_config, access_list_id, enabled, created_at, updated_at
		FROM proxy_hosts ORDER BY id ASC
	`)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer rows.Close()

	type proxyItem struct {
		proxy.ProxyHost
		PV        int64   `json:"pv"`
		BytesSent int64   `json:"bytes_sent"`
		S2xx      int64   `json:"s2xx"`
		S3xx      int64   `json:"s3xx"`
		S4xx      int64   `json:"s4xx"`
		S5xx      int64   `json:"s5xx"`
		AvgMs     float64 `json:"avg_ms"`
	}

	items := make([]proxyItem, 0, 16)
	for rows.Next() {
		var p proxyItem
		var doms, locsRaw string
		var sslF, h2, ws, hsts, blk, cache, en int
		if rows.Scan(
			&p.ID, &doms, &p.Alias, &p.GroupTag, &p.ForwardScheme, &p.ForwardHost, &p.ForwardPort,
			&p.CertificateID, &sslF, &h2, &ws, &hsts, &blk, &cache, &p.ClientMaxBody,
			&p.ProxyTimeout, &p.LinkType, &locsRaw,
			&p.AdvancedConfig, &p.AccessListID, &en, &p.CreatedAt, &p.UpdatedAt,
		) == nil {
			_ = json.Unmarshal([]byte(doms), &p.DomainNames)
			_ = json.Unmarshal([]byte(locsRaw), &p.CustomLocations)
			if p.CustomLocations == nil {
				p.CustomLocations = []proxy.CustomLocation{}
			}
			p.SSLForced = sslF != 0
			p.HTTP2Support = h2 != 0
			p.Websocket = ws != 0
			p.HSTSEnabled = hsts != 0
			p.BlockExploits = blk != 0
			p.CachingEnabled = cache != 0
			p.Enabled = en != 0
			for _, d := range p.DomainNames {
				if st, ok := stats[d]; ok {
					p.PV += st.PV
					p.BytesSent += st.Bytes
					p.S2xx += st.S2
					p.S3xx += st.S3
					p.S4xx += st.S4
					p.S5xx += st.S5
					if st.AvgMs > p.AvgMs {
						p.AvgMs = st.AvgMs
					}
				}
			}
			items = append(items, p)
		}
	}

	lastRenew, _ := strconv.ParseInt(s.store.GetSetting("cert_last_renew", "0"), 10, 64)
	writeJSON(w, http.StatusOK, map[string]any{
		"items":           items,
		"auto_renew":      true,
		"cert_last_renew": lastRenew,
	})
}

func (s *Server) handlePreviewProxyHost(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "无效 ID")
		return
	}
	var p proxy.ProxyHost
	var doms, locsRaw string
	var sslF, h2, ws, hsts, blk, cache, en int
	err = s.store.DB.QueryRow(`
		SELECT id, domain_names, alias, group_tag, forward_scheme, forward_host, forward_port,
		       certificate_id, ssl_forced, http2_support, websocket, hsts_enabled, block_exploits,
		       caching_enabled, client_max_body, proxy_timeout, link_type, custom_locations,
		       advanced_config, access_list_id, enabled, created_at, updated_at
		FROM proxy_hosts WHERE id = ?
	`, id).Scan(
		&p.ID, &doms, &p.Alias, &p.GroupTag, &p.ForwardScheme, &p.ForwardHost, &p.ForwardPort,
		&p.CertificateID, &sslF, &h2, &ws, &hsts, &blk, &cache, &p.ClientMaxBody,
		&p.ProxyTimeout, &p.LinkType, &locsRaw,
		&p.AdvancedConfig, &p.AccessListID, &en, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		writeErr(w, http.StatusNotFound, "代理主机不存在")
		return
	}
	_ = json.Unmarshal([]byte(doms), &p.DomainNames)
	_ = json.Unmarshal([]byte(locsRaw), &p.CustomLocations)
	p.SSLForced, p.HTTP2Support, p.Websocket, p.HSTSEnabled = sslF != 0, h2 != 0, ws != 0, hsts != 0
	p.BlockExploits, p.CachingEnabled, p.Enabled = blk != 0, cache != 0, en != 0
	writeJSON(w, http.StatusOK, map[string]string{"config": s.proxyMgr.PreviewProxyHost(r.Context(), p)})
}

func (s *Server) handleSaveProxyHost(w http.ResponseWriter, r *http.Request) {
	var body proxy.ProxyHost
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "参数无效")
		return
	}
	var cleaned []string
	for _, d := range body.DomainNames {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" {
			cleaned = append(cleaned, d)
		}
	}
	if len(cleaned) == 0 {
		writeErr(w, http.StatusBadRequest, "请至少填写一个域名")
		return
	}
	if body.ForwardScheme == "" {
		body.ForwardScheme = "http"
	}
	if body.ForwardHost == "" {
		body.ForwardHost = "127.0.0.1"
	}
	if body.ClientMaxBody == "" {
		body.ClientMaxBody = "100m"
	}
	if body.ProxyTimeout <= 0 {
		body.ProxyTimeout = 60
	}
	if body.LinkType == "" {
		body.LinkType = "local"
	}
	if body.CustomLocations == nil {
		body.CustomLocations = []proxy.CustomLocation{}
	}
	body.DomainNames = cleaned
	if err := proxy.ValidateProxyHost(body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	domJSON, _ := json.Marshal(cleaned)
	locsJSON, _ := json.Marshal(body.CustomLocations)
	now := time.Now().Unix()

	var insertedID int64
	var rollbackDB func()

	idStr := chi.URLParam(r, "id")
	if idStr != "" {
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "无效 ID")
			return
		}
		// Snapshot existing row so we can restore DB if nginx -t fails
		var oldDoms, oldAlias, oldTag, oldScheme, oldHost, oldBody, oldLink, oldLocs, oldAdv string
		var oldPort, oldTimeout, oldSSL, oldH2, oldWS, oldHSTS, oldBlk, oldCache, oldEn int
		var oldCertID, oldALID, oldUpdated int64
		hasSnap := s.store.DB.QueryRow(`
			SELECT domain_names, alias, group_tag, forward_scheme, forward_host, forward_port,
			       certificate_id, ssl_forced, http2_support, websocket, hsts_enabled,
			       block_exploits, caching_enabled, client_max_body, proxy_timeout, link_type,
			       custom_locations, advanced_config, access_list_id, enabled, updated_at
			FROM proxy_hosts WHERE id=?
		`, id).Scan(
			&oldDoms, &oldAlias, &oldTag, &oldScheme, &oldHost, &oldPort,
			&oldCertID, &oldSSL, &oldH2, &oldWS, &oldHSTS,
			&oldBlk, &oldCache, &oldBody, &oldTimeout, &oldLink,
			&oldLocs, &oldAdv, &oldALID, &oldEn, &oldUpdated,
		) == nil

		_, err = s.store.DB.Exec(`
			UPDATE proxy_hosts SET
				domain_names=?, alias=?, group_tag=?, forward_scheme=?, forward_host=?, forward_port=?,
				certificate_id=?, ssl_forced=?, http2_support=?, websocket=?, hsts_enabled=?,
				block_exploits=?, caching_enabled=?, client_max_body=?, proxy_timeout=?, link_type=?,
				custom_locations=?, advanced_config=?, access_list_id=?, enabled=?, updated_at=?
			WHERE id=?
		`, string(domJSON), body.Alias, body.GroupTag, body.ForwardScheme, body.ForwardHost, body.ForwardPort,
			body.CertificateID, b2i(body.SSLForced), b2i(body.HTTP2Support), b2i(body.Websocket), b2i(body.HSTSEnabled),
			b2i(body.BlockExploits), b2i(body.CachingEnabled), body.ClientMaxBody, body.ProxyTimeout, body.LinkType,
			string(locsJSON), body.AdvancedConfig, body.AccessListID, b2i(body.Enabled), now, id)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if hasSnap {
			rollbackDB = func() {
				_, _ = s.store.DB.Exec(`
					UPDATE proxy_hosts SET
						domain_names=?, alias=?, group_tag=?, forward_scheme=?, forward_host=?, forward_port=?,
						certificate_id=?, ssl_forced=?, http2_support=?, websocket=?, hsts_enabled=?,
						block_exploits=?, caching_enabled=?, client_max_body=?, proxy_timeout=?, link_type=?,
						custom_locations=?, advanced_config=?, access_list_id=?, enabled=?, updated_at=?
					WHERE id=?
				`, oldDoms, oldAlias, oldTag, oldScheme, oldHost, oldPort,
					oldCertID, oldSSL, oldH2, oldWS, oldHSTS,
					oldBlk, oldCache, oldBody, oldTimeout, oldLink,
					oldLocs, oldAdv, oldALID, oldEn, oldUpdated, id)
			}
		}
	} else {
		res, err := s.store.DB.Exec(`
			INSERT INTO proxy_hosts(
				domain_names, alias, group_tag, forward_scheme, forward_host, forward_port,
				certificate_id, ssl_forced, http2_support, websocket, hsts_enabled,
				block_exploits, caching_enabled, client_max_body, proxy_timeout, link_type,
				custom_locations, advanced_config, access_list_id, enabled, created_at, updated_at
			) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		`, string(domJSON), body.Alias, body.GroupTag, body.ForwardScheme, body.ForwardHost, body.ForwardPort,
			body.CertificateID, b2i(body.SSLForced), b2i(body.HTTP2Support), b2i(body.Websocket), b2i(body.HSTSEnabled),
			b2i(body.BlockExploits), b2i(body.CachingEnabled), body.ClientMaxBody, body.ProxyTimeout, body.LinkType,
			string(locsJSON), body.AdvancedConfig, body.AccessListID, b2i(body.Enabled), now, now)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		insertedID, _ = res.LastInsertId()
		rollbackDB = func() {
			if insertedID > 0 {
				_, _ = s.store.DB.Exec(`DELETE FROM proxy_hosts WHERE id = ?`, insertedID)
			}
		}
	}

	out, err := s.proxyMgr.SyncAndReload(r.Context())
	if err != nil {
		if rollbackDB != nil {
			rollbackDB()
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	// Sync into domains table only after nginx -t succeeds
	target := fmt.Sprintf("%s://%s:%d", body.ForwardScheme, body.ForwardHost, body.ForwardPort)
	for _, dom := range cleaned {
		_, _ = s.store.DB.Exec(`
			INSERT INTO domains(host, alias, group_tag, enabled, auto_discovered, source, forward_target, ssl_forced, http2_support, websocket, first_seen_at, last_seen_at)
			VALUES(?, ?, ?, ?, 0, 'proxy', ?, ?, ?, ?, ?, ?)
			ON CONFLICT(host) DO UPDATE SET
				alias=excluded.alias, group_tag=excluded.group_tag, enabled=excluded.enabled,
				auto_discovered=0, source='proxy', forward_target=excluded.forward_target,
				ssl_forced=excluded.ssl_forced, http2_support=excluded.http2_support, websocket=excluded.websocket
		`, dom, body.Alias, body.GroupTag, b2i(body.Enabled), target, b2i(body.SSLForced), b2i(body.HTTP2Support), b2i(body.Websocket), now, now)
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "nginx_output": out})
}

func (s *Server) handleDeleteProxyHost(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "无效 ID")
		return
	}
	_, _ = s.store.DB.Exec(`DELETE FROM proxy_hosts WHERE id = ?`, id)
	out, err := s.proxyMgr.SyncAndReload(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "nginx_output": out})
}

func (s *Server) handleNginxReload(w http.ResponseWriter, r *http.Request) {
	out, err := s.proxyMgr.SyncAndReload(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
}

// --- SSL Certificates ---

func (s *Server) handleListCerts(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.DB.Query(`SELECT id, name, provider, domains, cert_path, key_path, expires_at, auto_renew, created_at FROM certificates ORDER BY id ASC`)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer rows.Close()
	items := make([]proxy.Certificate, 0, 10)
	for rows.Next() {
		var c proxy.Certificate
		var doms string
		var ar int
		if rows.Scan(&c.ID, &c.Name, &c.Provider, &doms, &c.CertPath, &c.KeyPath, &c.ExpiresAt, &ar, &c.CreatedAt) == nil {
			_ = json.Unmarshal([]byte(doms), &c.Domains)
			c.AutoRenew = ar != 0
			items = append(items, c)
		}
	}
	lastRenew, _ := strconv.ParseInt(s.store.GetSetting("cert_last_renew", "0"), 10, 64)
	writeJSON(w, http.StatusOK, map[string]any{
		"items":           items,
		"auto_renew":      true,
		"cert_last_renew": lastRenew,
	})
}

func (s *Server) handleCreateCustomCert(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name    string `json:"name"`
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	c, err := s.proxyMgr.CreateCustomCert(r.Context(), body.Name, body.CertPEM, body.KeyPEM)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) handleRequestLetsEncrypt(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domains   []string `json:"domains"`
		Email     string   `json:"email"`
		Challenge string   `json:"challenge"` // http-01 | dns-cloudflare
		CFToken   string   `json:"cf_token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	c, err := s.proxyMgr.RequestLetsEncrypt(r.Context(), body.Domains, body.Email, body.Challenge, body.CFToken)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) handleRenewCerts(w http.ResponseWriter, r *http.Request) {
	msg, err := s.proxyMgr.RenewAllCerts(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg})
}

func (s *Server) handleDeleteCert(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "无效 ID")
		return
	}
	_, _ = s.store.DB.Exec(`UPDATE proxy_hosts SET certificate_id = 0 WHERE certificate_id = ?`, id)
	_, _ = s.store.DB.Exec(`DELETE FROM certificates WHERE id = ?`, id)
	_, _ = s.proxyMgr.SyncAndReload(r.Context())
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// --- Redirections ---

func (s *Server) handleListRedirs(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.DB.Query(`SELECT id, domain_names, forward_scheme, forward_domain, http_code, preserve_path, certificate_id, ssl_forced, enabled, created_at FROM redirection_hosts ORDER BY id ASC`)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer rows.Close()
	items := make([]proxy.RedirectionHost, 0, 8)
	for rows.Next() {
		var rh proxy.RedirectionHost
		var doms string
		var pp, sslF, en int
		if rows.Scan(&rh.ID, &doms, &rh.ForwardScheme, &rh.ForwardDomain, &rh.HTTPCode, &pp, &rh.CertificateID, &sslF, &en, &rh.CreatedAt) == nil {
			_ = json.Unmarshal([]byte(doms), &rh.DomainNames)
			rh.PreservePath = pp != 0
			rh.SSLForced = sslF != 0
			rh.Enabled = en != 0
			items = append(items, rh)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleCreateRedir(w http.ResponseWriter, r *http.Request) {
	var body proxy.RedirectionHost
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	if body.ForwardScheme == "" {
		body.ForwardScheme = "https"
	}
	if body.HTTPCode == 0 {
		body.HTTPCode = 301
	}
	var cleanedDoms []string
	for _, d := range body.DomainNames {
		if d = strings.ToLower(strings.TrimSpace(d)); d != "" {
			cleanedDoms = append(cleanedDoms, d)
		}
	}
	body.DomainNames = cleanedDoms
	body.ForwardDomain = strings.TrimSpace(body.ForwardDomain)
	if err := proxy.ValidateRedirectionHost(body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	domJSON, _ := json.Marshal(body.DomainNames)
	res, err := s.store.DB.Exec(`
		INSERT INTO redirection_hosts(domain_names, forward_scheme, forward_domain, http_code, preserve_path, certificate_id, ssl_forced, enabled, created_at)
		VALUES(?,?,?,?,?,?,?,?,?)
	`, string(domJSON), body.ForwardScheme, body.ForwardDomain, body.HTTPCode, b2i(body.PreservePath), body.CertificateID, b2i(body.SSLForced), 1, time.Now().Unix())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out, err := s.proxyMgr.SyncAndReload(r.Context())
	if err != nil {
		if id, idErr := res.LastInsertId(); idErr == nil && id > 0 {
			_, _ = s.store.DB.Exec(`DELETE FROM redirection_hosts WHERE id = ?`, id)
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "nginx_output": out})
}

func (s *Server) handleDeleteRedir(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "无效 ID")
		return
	}
	_, _ = s.store.DB.Exec(`DELETE FROM redirection_hosts WHERE id = ?`, id)
	_, _ = s.proxyMgr.SyncAndReload(r.Context())
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// --- Access Lists ---

func (s *Server) handleListAccessLists(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.DB.Query(`SELECT id, name, allow_ips, deny_ips, basic_auth_users, created_at FROM access_lists ORDER BY id ASC`)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer rows.Close()
	items := make([]proxy.AccessList, 0, 8)
	for rows.Next() {
		var a proxy.AccessList
		var raw string
		if rows.Scan(&a.ID, &a.Name, &a.AllowIPs, &a.DenyIPs, &raw, &a.CreatedAt) == nil {
			_ = json.Unmarshal([]byte(raw), &a.BasicAuthUsers)
			for i := range a.BasicAuthUsers {
				a.BasicAuthUsers[i].Hash = ""
			}
			items = append(items, a)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleCreateAccessList(w http.ResponseWriter, r *http.Request) {
	var body proxy.AccessList
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	if err := proxy.ValidateAccessList(body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	hashedUsers := make([]proxy.BasicAuthUser, 0, len(body.BasicAuthUsers))
	for _, u := range body.BasicAuthUsers {
		if strings.TrimSpace(u.Username) != "" && u.Password != "" {
			h, err := bcrypt.GenerateFromPassword([]byte(u.Password), bcrypt.DefaultCost)
			if err == nil {
				hashedUsers = append(hashedUsers, proxy.BasicAuthUser{Username: strings.TrimSpace(u.Username), Hash: string(h)})
			}
		}
	}
	uJSON, _ := json.Marshal(hashedUsers)
	_, err := s.store.DB.Exec(`
		INSERT INTO access_lists(name, allow_ips, deny_ips, basic_auth_users, created_at)
		VALUES(?,?,?,?,?)
	`, strings.TrimSpace(body.Name), body.AllowIPs, body.DenyIPs, string(uJSON), time.Now().Unix())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleDeleteAccessList(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "无效 ID")
		return
	}
	_, _ = s.store.DB.Exec(`UPDATE proxy_hosts SET access_list_id = 0 WHERE access_list_id = ?`, id)
	_, _ = s.store.DB.Exec(`DELETE FROM access_lists WHERE id = ?`, id)
	_, _ = s.proxyMgr.SyncAndReload(r.Context())
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// --- Full NPM Migration ---

func (s *Server) handleFullMigrateNPM(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NPMDBPath   string `json:"npm_db_path"`
		NPMLEDir    string `json:"npm_le_dir"`
		ReloadNginx bool   `json:"reload_nginx"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	dbPath := strings.TrimSpace(body.NPMDBPath)
	if dbPath == "" {
		dbPath = s.store.GetSetting("npm_db_path", "")
	} else {
		_ = s.store.SetSetting("npm_db_path", dbPath)
	}
	if dbPath == "" {
		writeErr(w, http.StatusBadRequest, "请先设置 NPM 数据库路径")
		return
	}
	res, err := npm.FullMigrate(r.Context(), s.store, s.proxyMgr, dbPath, body.NPMLEDir, body.ReloadNginx)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// --- Dead Hosts (404) ---

func (s *Server) handleListDeadHosts(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.DB.Query(`SELECT id, domain_names, certificate_id, ssl_forced, hsts_enabled, enabled, created_at FROM dead_hosts ORDER BY id ASC`)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer rows.Close()
	items := make([]proxy.DeadHost, 0, 8)
	for rows.Next() {
		var dh proxy.DeadHost
		var doms string
		var sslF, hsts, en int
		if rows.Scan(&dh.ID, &doms, &dh.CertificateID, &sslF, &hsts, &en, &dh.CreatedAt) == nil {
			_ = json.Unmarshal([]byte(doms), &dh.DomainNames)
			dh.SSLForced, dh.HSTSEnabled, dh.Enabled = sslF != 0, hsts != 0, en != 0
			items = append(items, dh)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleCreateDeadHost(w http.ResponseWriter, r *http.Request) {
	var body proxy.DeadHost
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.DomainNames) == 0 {
		writeErr(w, http.StatusBadRequest, "请填写至少一个域名")
		return
	}
	var cleanedDoms []string
	for _, d := range body.DomainNames {
		if d = strings.ToLower(strings.TrimSpace(d)); d != "" {
			cleanedDoms = append(cleanedDoms, d)
		}
	}
	body.DomainNames = cleanedDoms
	if err := proxy.ValidateDeadHost(body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	domJSON, _ := json.Marshal(body.DomainNames)
	res, err := s.store.DB.Exec(`
		INSERT INTO dead_hosts(domain_names, certificate_id, ssl_forced, hsts_enabled, enabled, created_at)
		VALUES(?,?,?,?,1,?)
	`, string(domJSON), body.CertificateID, b2i(body.SSLForced), b2i(body.HSTSEnabled), time.Now().Unix())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out, err := s.proxyMgr.SyncAndReload(r.Context())
	if err != nil {
		if id, idErr := res.LastInsertId(); idErr == nil && id > 0 {
			_, _ = s.store.DB.Exec(`DELETE FROM dead_hosts WHERE id = ?`, id)
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "nginx_output": out})
}

func (s *Server) handleDeleteDeadHost(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "无效 ID")
		return
	}
	_, _ = s.store.DB.Exec(`DELETE FROM dead_hosts WHERE id = ?`, id)
	_, _ = s.proxyMgr.SyncAndReload(r.Context())
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// --- Stream Hosts (TCP/UDP) ---

func (s *Server) handleListStreams(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.DB.Query(`SELECT id, incoming_port, forwarding_host, forwarding_port, tcp_forwarding, udp_forwarding, remark, enabled, created_at FROM stream_hosts ORDER BY incoming_port ASC`)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer rows.Close()
	items := make([]proxy.StreamHost, 0, 8)
	for rows.Next() {
		var sh proxy.StreamHost
		var tcp, udp, en int
		if rows.Scan(&sh.ID, &sh.IncomingPort, &sh.ForwardingHost, &sh.ForwardingPort, &tcp, &udp, &sh.Remark, &en, &sh.CreatedAt) == nil {
			sh.TCPForwarding, sh.UDPForwarding, sh.Enabled = tcp != 0, udp != 0, en != 0
			items = append(items, sh)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleCreateStream(w http.ResponseWriter, r *http.Request) {
	var body proxy.StreamHost
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	body.ForwardingHost = strings.TrimSpace(body.ForwardingHost)
	if err := proxy.ValidateStreamHost(body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !body.TCPForwarding && !body.UDPForwarding {
		body.TCPForwarding = true
	}
	res, err := s.store.DB.Exec(`
		INSERT INTO stream_hosts(incoming_port, forwarding_host, forwarding_port, tcp_forwarding, udp_forwarding, remark, enabled, created_at)
		VALUES(?,?,?,?,?,?,1,?)
	`, body.IncomingPort, body.ForwardingHost, body.ForwardingPort, b2i(body.TCPForwarding), b2i(body.UDPForwarding), body.Remark, time.Now().Unix())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	out, err := s.proxyMgr.SyncAndReload(r.Context())
	if err != nil {
		if id, idErr := res.LastInsertId(); idErr == nil && id > 0 {
			_, _ = s.store.DB.Exec(`DELETE FROM stream_hosts WHERE id = ?`, id)
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "nginx_output": out})
}

func (s *Server) handleDeleteStream(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "无效 ID")
		return
	}
	_, _ = s.store.DB.Exec(`DELETE FROM stream_hosts WHERE id = ?`, id)
	_, _ = s.proxyMgr.SyncAndReload(r.Context())
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
