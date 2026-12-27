package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"net/http"
	"nginx-pulse/internal/proxy"
	"os"
	"strings"
	"time"

	"nginx-pulse/internal/auth"
)

const banRuleSettingKey = "ban_rule_config"

type BanRuleConfig struct {
	Enabled            bool `json:"enabled"`
	WindowMinutes      int  `json:"window_minutes"`
	ErrThreshold       int  `json:"err_threshold"`
	MinErrorRatePct    int  `json:"min_error_rate_pct"`
	Ignore499          bool `json:"ignore_499"`
	ProtectAdminIPs    bool `json:"protect_admin_ips"`
	MaxActiveBans      int  `json:"max_active_bans"`
	MaxAutoBansPerHour int  `json:"max_auto_bans_per_hour"`
}

func defaultBanRuleConfig() BanRuleConfig {
	return BanRuleConfig{
		Enabled:            true,
		WindowMinutes:      60,
		ErrThreshold:       100,
		MinErrorRatePct:    50,
		Ignore499:          true,
		ProtectAdminIPs:    true,
		MaxActiveBans:      500,
		MaxAutoBansPerHour: 20,
	}
}

func normalizeBanRule(cfg BanRuleConfig) BanRuleConfig {
	cfg.Ignore499 = true
	if cfg.WindowMinutes < 5 {
		cfg.WindowMinutes = 5
	} else if cfg.WindowMinutes > 1440 {
		cfg.WindowMinutes = 1440
	}
	if cfg.ErrThreshold < 10 {
		cfg.ErrThreshold = 10
	} else if cfg.ErrThreshold > 50000 {
		cfg.ErrThreshold = 50000
	}
	if cfg.MinErrorRatePct < 0 {
		cfg.MinErrorRatePct = 0
	} else if cfg.MinErrorRatePct > 100 {
		cfg.MinErrorRatePct = 100
	}
	if cfg.MaxActiveBans < 20 {
		cfg.MaxActiveBans = 20
	} else if cfg.MaxActiveBans > 5000 {
		cfg.MaxActiveBans = 5000
	}
	if cfg.MaxAutoBansPerHour < 1 {
		cfg.MaxAutoBansPerHour = 1
	} else if cfg.MaxAutoBansPerHour > 500 {
		cfg.MaxAutoBansPerHour = 500
	}
	return cfg
}

func (s *Server) loadBanRule() BanRuleConfig {
	raw := s.store.GetSetting(banRuleSettingKey, "")
	if strings.TrimSpace(raw) == "" {
		return defaultBanRuleConfig()
	}
	cfg := defaultBanRuleConfig()
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return defaultBanRuleConfig()
	}
	return normalizeBanRule(cfg)
}

func (s *Server) saveBanRule(cfg BanRuleConfig) (BanRuleConfig, error) {
	cfg = normalizeBanRule(cfg)
	b, err := json.Marshal(cfg)
	if err != nil {
		return cfg, err
	}
	return cfg, s.store.SetSetting(banRuleSettingKey, string(b))
}

func isProtectedSystemIP(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return true
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

func (s *Server) loadRecentAdminIPs() map[string]struct{} {
	out := make(map[string]struct{}, 8)
	since := time.Now().Unix() - 7*86400
	rows, err := s.store.DB.Query(`SELECT DISTINCT ip FROM login_audit WHERE success = 1 AND created_at >= ?`, since)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var ip string
		if rows.Scan(&ip) == nil {
			if parsed := net.ParseIP(strings.TrimSpace(ip)); parsed != nil {
				out[parsed.String()] = struct{}{}
			}
		}
	}
	return out
}

func (s *Server) syncNginxBlockedIPs(ctx context.Context) error {
	if s.proxyMgr == nil || s.proxyMgr.DryRun {
		return nil
	}
	s.blockMu.Lock()
	defer s.blockMu.Unlock()
	wl := s.loadWhitelist()
	now := time.Now().Unix()
	var list proxy.BlockList
	rows, err := s.store.DB.QueryContext(ctx, "SELECT ip,source FROM ip_bans WHERE active=1 AND (expires_at=0 OR expires_at>?)", now)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var ip, source string
		if err := rows.Scan(&ip, &source); err != nil {
			return err
		}
		if source == "auto_rule" {
			if !wl.Match(ip) {
				list.Web = append(list.Web, ip)
			}
		} else {
			list.Global = append(list.Global, ip)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	// The optional npm-auth action publishes only active IPs in a root-owned runtime directory.
	entries, err := os.ReadDir(webJailDir)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if len(entries) > 0 {
		admins := s.loadRecentAdminIPs()
		for _, entry := range entries {
			ip := entry.Name()
			if _, admin := admins[ip]; admin || isProtectedSystemIP(ip) || wl.Match(ip) {
				continue
			}
			var cooling bool
			if err := s.store.DB.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM ip_bans WHERE ip=? AND active=0 AND updated_at>? AND (expires_at=0 OR expires_at>updated_at))", ip, now-3600).Scan(&cooling); err != nil {
				return err
			}
			if !cooling {
				list.Web = append(list.Web, ip)
			}
		}
	}
	return s.proxyMgr.SyncBlockedIPs(ctx, list)
}

const webJailDir = "/run/fail2ban/nginx-pulse-web"

func (s *Server) recordBanEvent(ip, action, banType, source, reason string) {
	_, _ = s.store.DB.Exec(
		`INSERT INTO ban_events(ip, action, ban_type, source, reason, created_at) VALUES(?, ?, ?, ?, ?, ?)`,
		ip, action, banType, source, reason, time.Now().Unix(),
	)
}

func (s *Server) banCounts(now int64) (activeTotal, tempCount, permCount, auto1h int) {
	_ = s.store.DB.QueryRow(`
		SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN ban_type = 'temp' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN ban_type = 'perm' THEN 1 ELSE 0 END), 0)
		FROM ip_bans
		WHERE active = 1 AND (expires_at = 0 OR expires_at > ?)
	`, now).Scan(&activeTotal, &tempCount, &permCount)
	_ = s.store.DB.QueryRow(`
		SELECT COUNT(*) FROM ban_events WHERE action IN ('auto_perm','auto_temp') AND created_at >= ?
	`, now-3600).Scan(&auto1h)
	return
}

func (s *Server) applyBan(ctx context.Context, ip, banType, source, reason, jail string, err4, err5, durationSec int64) error {
	s.ruleMu.Lock()
	defer s.ruleMu.Unlock()
	if err := s.storeBan(ctx, ip, banType, source, reason, jail, err4, err5, durationSec); err != nil {
		return err
	}
	return s.syncNginxBlockedIPs(ctx)
}

func (s *Server) storeBan(ctx context.Context, ip, banType, source, reason, jail string, err4, err5, durationSec int64) error {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return errors.New("无效的 IP 地址")
	}
	normIP := parsed.String()
	if isProtectedSystemIP(normIP) {
		return errors.New("内网、回环或保留地址受系统保护，禁止封禁")
	}
	if s.loadWhitelist().Match(normIP) {
		return errors.New("该 IP 在系统白名单中，已阻止封禁操作（如需封禁请先移出白名单）")
	}

	if banType != "perm" {
		banType = "temp"
		if durationSec <= 0 {
			durationSec = 3600
		}
	}
	if source == "" {
		source = "manual"
	}

	now := time.Now().Unix()
	var expiresAt int64
	if banType == "temp" {
		expiresAt = now + durationSec
	}

	// Enforce active ban capacity cap for new bans
	var alreadyActive int
	_ = s.store.DB.QueryRow(`SELECT COUNT(*) FROM ip_bans WHERE ip = ? AND active = 1 AND (expires_at = 0 OR expires_at > ?)`, normIP, now).Scan(&alreadyActive)
	if alreadyActive == 0 {
		rule := s.loadBanRule()
		activeTotal, _, _, _ := s.banCounts(now)
		if activeTotal >= rule.MaxActiveBans {
			return fmt.Errorf("当前活跃封禁数已达上限 (%d/%d)，为防止封禁过多已触发保护，请先清理旧封禁或调整上限", activeTotal, rule.MaxActiveBans)
		}
	}

	if reason == "" {
		if banType == "perm" {
			reason = "手动永久封禁"
		} else {
			reason = fmt.Sprintf("手动临时封禁 (%d 分钟)", max(1, durationSec/60))
		}
	}

	_, err := s.store.DB.Exec(`
		INSERT INTO ip_bans(ip, ban_type, source, reason, jail, err_4xx, err_5xx, expires_at, active, created_at, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
		ON CONFLICT(ip) DO UPDATE SET
			ban_type=excluded.ban_type,
			source=excluded.source,
			reason=excluded.reason,
			jail=excluded.jail,
			err_4xx=excluded.err_4xx, err_5xx=excluded.err_5xx,
 created_at=CASE WHEN ip_bans.active=0 THEN excluded.created_at ELSE ip_bans.created_at END,
 expires_at=excluded.expires_at,
			active=1,
			updated_at=excluded.updated_at
	`, normIP, banType, source, reason, jail, err4, err5, expiresAt, now, now)
	if err != nil {
		return err
	}

	action := "ban_temp"
	if source == "auto_rule" {
		action = "auto_temp"
	}
	if banType == "perm" {
		if source == "auto_rule" {
			action = "auto_perm"
		} else {
			action = "ban_perm"
		}
	}
	s.recordBanEvent(normIP, action, banType, source, reason)

	if s.f2b != nil && jail != "" {
		if err := s.f2b.BanIP(ctx, jail, normIP); err != nil {
			return fmt.Errorf("已保存面板封禁，Fail2ban 联动失败: %w", err)
		}
	}
	return nil
}

func (s *Server) removeBan(ctx context.Context, ip, reason string) error {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return errors.New("无效的 IP 地址")
	}
	normIP := parsed.String()
	now := time.Now().Unix()

	s.ruleMu.Lock()
	defer s.ruleMu.Unlock()
	res, err := s.store.DB.Exec(`UPDATE ip_bans SET active = 0, updated_at = ? WHERE ip = ? AND active = 1`, now, normIP)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		if reason == "" {
			reason = "手动解封"
		}
		s.recordBanEvent(normIP, "unban", "", "manual", reason)
	}

	// Jail bans are independent. Use the Fail2ban page to release a specific jail.
	return s.syncNginxBlockedIPs(ctx)
}

func (s *Server) expireTempBans(ctx context.Context) int {
	s.ruleMu.Lock()
	defer s.ruleMu.Unlock()
	now := time.Now().Unix()
	rows, err := s.store.DB.Query(`SELECT ip, jail FROM ip_bans WHERE active = 1 AND ban_type = 'temp' AND expires_at > 0 AND expires_at <= ?`, now)
	if err != nil {
		return 0
	}
	type expiredItem struct {
		ip, jail string
	}
	var list []expiredItem
	for rows.Next() {
		var it expiredItem
		if rows.Scan(&it.ip, &it.jail) == nil {
			list = append(list, it)
		}
	}
	rows.Close()
	if len(list) == 0 {
		return 0
	}
	expired := 0
	for _, it := range list {
		if _, err := s.store.DB.ExecContext(ctx, `UPDATE ip_bans SET active = 0, updated_at = ? WHERE ip = ?`, now, it.ip); err != nil {
			log.Printf("[ban] expire: %v", err)
			continue
		}
		expired++
		s.recordBanEvent(it.ip, "expire", "temp", "system", "临时封禁到期自动解封")

	}
	_ = s.syncNginxBlockedIPs(ctx)
	return expired
}

type autoBanCandidate struct {
	BanType    string  `json:"ban_type"`
	Reason     string  `json:"reason"`
	IP         string  `json:"ip"`
	Location   string  `json:"location"`
	ISP        string  `json:"isp"`
	TotalPV    int64   `json:"total_pv"`
	Err4xx     int64   `json:"err_4xx"`
	Err5xx     int64   `json:"err_5xx"`
	ErrTotal   int64   `json:"err_total"`
	ErrRatePct float64 `json:"err_rate_pct"`
	SampleURI  string  `json:"sample_uri"`
}

func (s *Server) evaluateAutoBans(ctx context.Context, dryRun bool) (candidates []autoBanCandidate, bannedIPs []string, skippedReason string) {
	return s.evaluateRule(ctx, dryRun, s.loadBanRule())
}
func (s *Server) evaluateRule(ctx context.Context, dryRun bool, rule BanRuleConfig) (candidates []autoBanCandidate, bannedIPs []string, skippedReason string) {
	s.ruleMu.Lock()
	defer s.ruleMu.Unlock()
	if !dryRun && !rule.Enabled {
		return nil, nil, "自动封禁未开启"
	}

	now := time.Now().Unix()
	activeTotal, _, _, auto1h := s.banCounts(now)
	if !dryRun {
		if activeTotal >= rule.MaxActiveBans {
			return nil, nil, fmt.Sprintf("活跃封禁数已达上限 (%d/%d)，已自动熔断", activeTotal, rule.MaxActiveBans)
		}
		if auto1h >= rule.MaxAutoBansPerHour {
			return nil, nil, fmt.Sprintf("近 1 小时自动封禁数已达上限 (%d/%d)，已暂停本轮自动封禁", auto1h, rule.MaxAutoBansPerHour)
		}
	}

	since := now - int64(rule.WindowMinutes)*60
	args := []any{now - 300, since, now, now, now - 3600}
	exclude := ""
	for _, h := range proxy.MCPHosts() {
		exclude += " AND lower(l.host)<>?"
		args = append(args, h)
	}
	args = append(args, rule.ErrThreshold)
	// Exclude handshake traffic and historical records whose reported IP disagrees with Nginx.
	rows, err := s.store.DB.QueryContext(ctx, `
 WITH events AS (
 SELECT l.*,
  CASE WHEN status=404 THEN 1 ELSE 0 END AS missing,
  CASE WHEN status IN (400,403,404) AND lower(uri) IN ('/.env','/.git/config','/.aws/credentials','/.ssh/id_rsa') THEN 1 ELSE 0 END AS probe,
  CASE WHEN ts>=? AND method='POST' AND status IN (401,403) AND (lower(uri) LIKE '%/login' OR lower(uri) LIKE '%/signin' OR lower(uri) LIKE '%/authenticatebyname') THEN 1 ELSE 0 END AS failed
 FROM access_logs l LEFT JOIN ip_bans b ON b.ip=l.real_ip
 WHERE ts BETWEEN ? AND ?
 AND (b.ip IS NULL OR ((b.active=0 OR (b.expires_at>0 AND b.expires_at<=?)) AND ts>b.updated_at
 AND (b.updated_at<=? OR (b.expires_at>0 AND b.expires_at<=b.updated_at))))
 AND (proxy_chain='' OR substr(proxy_chain,-length('remote:'||real_ip))='remote:'||real_ip)
 AND lower(uri) NOT IN ('/mcp','/api/mcp') AND lower(uri) NOT LIKE '/mcp/%' AND lower(uri) NOT LIKE '/api/mcp/%'
 `+exclude+`)
 SELECT real_ip,MAX(country),MAX(province),MAX(city),MAX(isp),COUNT(*),SUM(missing),SUM(probe),SUM(failed),
 MAX(CASE WHEN probe=1 THEN uri END),MAX(CASE WHEN failed=1 THEN uri END),MAX(CASE WHEN missing=1 THEN uri END)
 FROM events GROUP BY real_ip
 HAVING SUM(missing)>=? OR SUM(probe)>=3 OR SUM(failed)>=6
 ORDER BY SUM(probe) DESC,SUM(missing) DESC,SUM(failed) DESC LIMIT 200`, args...)
	if err != nil {
		return nil, nil, err.Error()
	}
	defer rows.Close()
	wl := s.loadWhitelist()
	var admins map[string]struct{}
	if rule.ProtectAdminIPs {
		admins = s.loadRecentAdminIPs()
	}
	for rows.Next() {
		var it autoBanCandidate
		var country, province, city string
		var misses, probes, failures int64
		var probeURI, authURI, missingURI *string
		if err := rows.Scan(&it.IP, &country, &province, &city, &it.ISP, &it.TotalPV, &misses, &probes, &failures, &probeURI, &authURI, &missingURI); err != nil {
			return nil, nil, err.Error()
		}
		if isProtectedSystemIP(it.IP) || wl.Match(it.IP) {
			continue
		}
		it.IP = net.ParseIP(it.IP).String()
		if _, ok := admins[it.IP]; ok {
			continue
		}
		it.Location = formatLoc(country, province, city)
		it.BanType = "perm"
		switch {
		case probes >= 3:
			it.ErrTotal = probes
			it.SampleURI = *probeURI
			it.Reason = fmt.Sprintf("%d 分钟内敏感文件探测 %d 次", rule.WindowMinutes, probes)
		case misses >= int64(rule.ErrThreshold) && misses*100 >= it.TotalPV*int64(rule.MinErrorRatePct):
			it.ErrTotal = misses
			it.SampleURI = *missingURI
			it.Reason = fmt.Sprintf("%d 分钟内 404 共 %d/%d 次", rule.WindowMinutes, misses, it.TotalPV)
		case failures >= 6:
			it.ErrTotal = failures
			it.SampleURI = *authURI
			var repeat bool
			if err := s.store.DB.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM ban_events WHERE ip=? AND action='auto_temp' AND created_at>=? AND created_at>COALESCE((SELECT MAX(created_at) FROM ban_events WHERE ip=? AND action='unban'),0))", it.IP, now-86400, it.IP).Scan(&repeat); err != nil {
				return nil, nil, err.Error()
			}
			it.Reason = fmt.Sprintf("5 分钟内登录失败 %d 次", failures)
			if repeat {
				it.Reason += "，24 小时内再次触发"
			} else {
				it.BanType = "temp"
			}
		default:
			continue
		}
		it.Err4xx = it.ErrTotal
		it.ErrRatePct = math.Round(float64(it.ErrTotal)*1000/float64(it.TotalPV)) / 10
		candidates = append(candidates, it)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err.Error()
	}
	if dryRun {
		return candidates, nil, ""
	}
	for _, it := range candidates {
		if activeTotal >= rule.MaxActiveBans || auto1h >= rule.MaxAutoBansPerHour {
			skippedReason = "已达到活跃或每小时封禁上限"
			break
		}
		if err := s.storeBan(ctx, it.IP, it.BanType, "auto_rule", it.Reason, "", it.Err4xx, 0, 3600); err != nil {
			skippedReason = err.Error()
			break
		}
		bannedIPs = append(bannedIPs, it.IP)
		activeTotal++
		auto1h++
	}
	if len(bannedIPs) > 0 {
		if err := s.syncNginxBlockedIPs(ctx); err != nil {
			skippedReason = err.Error()
			log.Printf("[ban] %v", err)
		}
	}
	return
}

// RunBanMaintenance periodically expires temporary bans, refreshes DDNS whitelist domains,
// and evaluates the web-only policy.
func (s *Server) RunBanMaintenance(ctx context.Context) {
	// Resolve DDNS whitelist domains and sync existing active bans to Nginx on startup
	s.resolveWhitelistDomains(ctx)
	refresh := func() {
		if err := s.syncNginxBlockedIPs(ctx); err != nil {
			log.Printf("[ban] %v", err)
		}
	}
	refresh()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	tickCount := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tickCount++
			if tickCount%6 != 0 {
				if _, err := os.Stat(webJailDir); err == nil {
					refresh()
				}
				continue
			}
			if tickCount%24 == 0 { // Every 2 minutes refresh DDNS domains
				s.resolveWhitelistDomains(ctx)
			}
			s.expireTempBans(ctx)
			refresh()
			if _, banned, _ := s.evaluateAutoBans(ctx, false); len(banned) > 0 {
				log.Printf("[ban-auto] auto banned %d IPs: %v", len(banned), banned)
			}
		}
	}
}

func (s *Server) getIPBanState(ip string) map[string]any {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return nil
	}
	now := time.Now().Unix()
	var banType, source, reason string
	var expiresAt, createdAt int64
	err := s.store.DB.QueryRow(`
		SELECT ban_type, source, reason, expires_at, created_at
		FROM ip_bans
		WHERE ip = ? AND active = 1 AND (expires_at = 0 OR expires_at > ?)
	`, parsed.String(), now).Scan(&banType, &source, &reason, &expiresAt, &createdAt)
	if err != nil {
		return nil
	}
	return map[string]any{
		"active":     true,
		"ban_type":   banType,
		"source":     source,
		"reason":     reason,
		"expires_at": expiresAt,
		"created_at": createdAt,
	}
}

func (s *Server) handleListBans(w http.ResponseWriter, r *http.Request) {
	s.expireTempBans(r.Context())
	now := time.Now().Unix()
	rule := s.loadBanRule()
	activeTotal, tempCount, permCount, auto1h := s.banCounts(now)

	type banItem struct {
		IP        string `json:"ip"`
		BanType   string `json:"ban_type"`
		Source    string `json:"source"`
		Reason    string `json:"reason"`
		Jail      string `json:"jail"`
		Err4xx    int64  `json:"err_4xx"`
		Err5xx    int64  `json:"err_5xx"`
		ExpiresAt int64  `json:"expires_at"`
		CreatedAt int64  `json:"created_at"`
		UpdatedAt int64  `json:"updated_at"`
		Location  string `json:"location"`
		ISP       string `json:"isp"`
	}

	items := make([]banItem, 0, 64)
	rows, err := s.store.DB.Query(`
		SELECT ip, ban_type, source, reason, jail, err_4xx, err_5xx, expires_at, created_at, updated_at
		FROM ip_bans
		WHERE active = 1 AND (expires_at = 0 OR expires_at > ?)
		ORDER BY CASE WHEN ban_type = 'perm' THEN 0 ELSE 1 END, updated_at DESC
	`, now)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var it banItem
			if rows.Scan(&it.IP, &it.BanType, &it.Source, &it.Reason, &it.Jail, &it.Err4xx, &it.Err5xx, &it.ExpiresAt, &it.CreatedAt, &it.UpdatedAt) == nil {
				if s.geo != nil {
					loc := s.geo.Lookup(it.IP)
					it.Location = formatLoc(loc.Country, loc.Province, loc.City)
					it.ISP = loc.ISP
				} else {
					it.Location = "未知"
				}
				items = append(items, it)
			}
		}
	}

	type banEventRow struct {
		ID        int64  `json:"id"`
		IP        string `json:"ip"`
		Action    string `json:"action"`
		BanType   string `json:"ban_type"`
		Source    string `json:"source"`
		Reason    string `json:"reason"`
		CreatedAt int64  `json:"created_at"`
	}
	events := make([]banEventRow, 0, 100)
	eRows, err := s.store.DB.Query(`SELECT id, ip, action, ban_type, source, reason, created_at FROM ban_events ORDER BY id DESC LIMIT 120`)
	if err == nil {
		defer eRows.Close()
		for eRows.Next() {
			var ev banEventRow
			if eRows.Scan(&ev.ID, &ev.IP, &ev.Action, &ev.BanType, &ev.Source, &ev.Reason, &ev.CreatedAt) == nil {
				events = append(events, ev)
			}
		}
	}

	capPct := 0.0
	if rule.MaxActiveBans > 0 {
		capPct = math.Min(100, math.Round(float64(activeTotal)*1000/float64(rule.MaxActiveBans))/10)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"items":      items,
		"events":     events,
		"rule":       rule,
		"current_ip": auth.ClientIP(r),
		"stats": map[string]any{
			"active_total":           activeTotal,
			"temp_count":             tempCount,
			"perm_count":             permCount,
			"max_active_bans":        rule.MaxActiveBans,
			"auto_bans_1h":           auto1h,
			"max_auto_bans_per_hour": rule.MaxAutoBansPerHour,
			"circuit_broken":         activeTotal >= rule.MaxActiveBans,
			"rate_limited":           auto1h >= rule.MaxAutoBansPerHour,
			"capacity_pct":           capPct,
		},
	})
}

func (s *Server) handleCreateBan(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IP          string `json:"ip"`
		BanType     string `json:"ban_type"`     // "temp" | "perm"
		DurationSec int64  `json:"duration_sec"` // used when temp
		Jail        string `json:"jail"`
		Reason      string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	parsed := net.ParseIP(strings.TrimSpace(body.IP))
	if parsed == nil {
		writeErr(w, http.StatusBadRequest, "无效的 IP 地址")
		return
	}
	if cur := auth.ClientIP(r); cur != "" && parsed.String() == cur {
		writeErr(w, http.StatusBadRequest, "不能封禁当前正在访问管理面板的 IP")
		return
	}
	if body.BanType != "perm" {
		body.BanType = "temp"
		if body.DurationSec <= 0 {
			body.DurationSec = 3600
		}
	}
	if err := s.applyBan(r.Context(), parsed.String(), body.BanType, "manual", strings.TrimSpace(body.Reason), strings.TrimSpace(body.Jail), 0, 0, body.DurationSec); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ip": parsed.String(), "ban_type": body.BanType})
}

func (s *Server) handleRemoveBan(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IP     string `json:"ip"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	if err := s.removeBan(r.Context(), body.IP, strings.TrimSpace(body.Reason)); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleConvertBan(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IP          string `json:"ip"`
		BanType     string `json:"ban_type"` // "temp" | "perm"
		DurationSec int64  `json:"duration_sec"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	if body.BanType != "perm" {
		body.BanType = "temp"
		if body.DurationSec <= 0 {
			body.DurationSec = 3600
		}
	}
	reason := "手动转为永久封禁"
	if body.BanType == "temp" {
		reason = fmt.Sprintf("手动转为临时封禁 (%d 分钟)", max(1, body.DurationSec/60))
	}
	if err := s.applyBan(r.Context(), body.IP, body.BanType, "manual", reason, "", 0, 0, body.DurationSec); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleCleanupBans(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Mode string `json:"mode"` // "expired" | "temp" | "auto_perm"
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	now := time.Now().Unix()
	var affected int64
	if body.Mode != "expired" {
		s.ruleMu.Lock()
		defer s.ruleMu.Unlock()
	}
	switch body.Mode {
	case "expired":
		affected = int64(s.expireTempBans(r.Context()))
	case "temp":
		res, err := s.store.DB.Exec(`UPDATE ip_bans SET active = 0, updated_at = ? WHERE active = 1 AND ban_type = 'temp'`, now)
		if err == nil {
			affected, _ = res.RowsAffected()
			if affected > 0 {
				s.recordBanEvent("*", "prune", "temp", "manual", fmt.Sprintf("批量清理临时封禁 (%d 条)", affected))
			}
		}
		_ = s.syncNginxBlockedIPs(r.Context())
	case "auto_perm":
		res, err := s.store.DB.Exec(`UPDATE ip_bans SET active = 0, updated_at = ? WHERE active = 1 AND source = 'auto_rule' AND ban_type='perm'`, now)
		if err == nil {
			affected, _ = res.RowsAffected()
			if affected > 0 {
				s.recordBanEvent("*", "prune", "perm", "manual", fmt.Sprintf("批量清空自动永封 (%d 条)", affected))
			}
		}
		_ = s.syncNginxBlockedIPs(r.Context())
	default:
		writeErr(w, http.StatusBadRequest, "未知清理模式")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cleaned": affected})
}

func (s *Server) handleSaveBanRule(w http.ResponseWriter, r *http.Request) {
	var body BanRuleConfig
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	saved, err := s.saveBanRule(body)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rule": saved})
}

func (s *Server) handlePreviewBanRule(w http.ResponseWriter, r *http.Request) {
	rule := s.loadBanRule()
	now := time.Now().Unix()
	activeTotal, _, _, auto1h := s.banCounts(now)
	if r.Method == http.MethodPost {
		if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
			writeErr(w, 400, "规则格式错误")
			return
		}
		rule = normalizeBanRule(rule)
	}
	cands, _, problem := s.evaluateRule(r.Context(), true, rule)
	if problem != "" {
		writeErr(w, 500, problem)
		return
	}
	if cands == nil {
		cands = []autoBanCandidate{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"candidates":     cands,
		"circuit_broken": activeTotal >= rule.MaxActiveBans,
		"rate_limited":   auto1h >= rule.MaxAutoBansPerHour,
	})
}

func (s *Server) handleEvaluateBanRule(w http.ResponseWriter, r *http.Request) {
	cands, banned, skipped := s.evaluateAutoBans(r.Context(), false)
	if banned == nil {
		banned = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"matched":        len(cands),
		"banned":         banned,
		"skipped_reason": skipped,
	})
}
