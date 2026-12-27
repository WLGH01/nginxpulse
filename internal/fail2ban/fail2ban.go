package fail2ban

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type JailStatus struct {
	Name            string   `json:"name"`
	Description     string   `json:"description"`
	Enabled         bool     `json:"enabled"`
	CurrentlyFailed int      `json:"currently_failed"`
	TotalFailed     int      `json:"total_failed"`
	CurrentlyBanned int      `json:"currently_banned"`
	TotalBanned     int      `json:"total_banned"`
	BannedIPs       []string `json:"banned_ips"`
	LogPaths        []string `json:"log_paths"`
	MaxRetry        int      `json:"maxretry"`
	FindTime        int      `json:"findtime"`
	BanTime         int      `json:"bantime"`
	IgnoreIP        string   `json:"ignoreip"`
	Filter          string   `json:"filter"`
	Managed         bool     `json:"managed"`
}

type LogEvent struct {
	Time   string `json:"time"`
	Jail   string `json:"jail"`
	Action string `json:"action"` // Ban | Unban | Found | Restore
	IP     string `json:"ip"`
	Raw    string `json:"raw"`
}

type Overview struct {
	Running         bool         `json:"running"`
	JailCount       int          `json:"jail_count"`
	CurrentlyBanned int          `json:"currently_banned"`
	TotalBanned     int          `json:"total_banned"`
	TotalFailed     int          `json:"total_failed"`
	Jails           []JailStatus `json:"jails"`
	Error           string       `json:"error,omitempty"`
}

type JailConfig struct {
	Name      string `json:"name"`
	Enabled   bool   `json:"enabled"`
	Filter    string `json:"filter"`
	LogPath   string `json:"logpath"`
	Port      string `json:"port"`
	MaxRetry  int    `json:"maxretry"`
	FindTime  string `json:"findtime"`
	BanTime   string `json:"bantime"`
	IgnoreIP  string `json:"ignoreip"`
	BanAction string `json:"banaction"`
	Backend   string `json:"backend"`
}

type Manager struct {
	DryRun  bool
	JailDir string

	cacheMu     sync.Mutex
	cachedOv    Overview
	cachedAt    time.Time
	hasCachedOv bool
}

func NewManager(dryRun bool) *Manager {
	return &Manager{
		DryRun:  dryRun,
		JailDir: "/etc/fail2ban/jail.d",
	}
}

func (m *Manager) InvalidateCache() {
	m.cacheMu.Lock()
	m.hasCachedOv = false
	m.cacheMu.Unlock()
}

var (
	reJailName = regexp.MustCompile(`^[a-zA-Z0-9_-]{2,40}$`)
	reNumber   = regexp.MustCompile(`(\d+)`)
	reLogLine  = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}),\d+\s+\S+\s+\[\d+\]:\s+\w+\s+\[([^\]]+)\]\s+(Ban|Unban|Found|Restore Ban)\s+([0-9a-fA-F:\.]+)`)
)

const statusCacheTTL = 4 * time.Second

func (m *Manager) Status(ctx context.Context) Overview {
	if m.DryRun {
		return Overview{
			Running:         true,
			JailCount:       3,
			CurrentlyBanned: 2,
			TotalBanned:     18,
			TotalFailed:     412,
			Jails: []JailStatus{
				{Name: "sshd", Enabled: true, CurrentlyFailed: 1, TotalFailed: 385, CurrentlyBanned: 1, TotalBanned: 11, BannedIPs: []string{"192.0.2.47"}, MaxRetry: 5, FindTime: 600, BanTime: 3600, Filter: "sshd"},
				{Name: "pulse-web", Enabled: true, CurrentlyFailed: 0, TotalFailed: 27, CurrentlyBanned: 1, TotalBanned: 7, BannedIPs: []string{"192.0.2.46"}, LogPaths: []string{"/var/log/nginx/pulse_access.log"}, MaxRetry: 10, FindTime: 600, BanTime: 900, Filter: "pulse-web", Managed: true},
				{Name: "3x-ipl", Enabled: true, CurrentlyFailed: 0, TotalFailed: 0, CurrentlyBanned: 0, TotalBanned: 0, LogPaths: []string{"/var/log/x-ui/3xipl.log"}, MaxRetry: 1, FindTime: 32, BanTime: 1800, Filter: "3x-ipl"},
			},
		}
	}

	m.cacheMu.Lock()
	if m.hasCachedOv && time.Since(m.cachedAt) < statusCacheTTL {
		ov := m.cachedOv
		ov.Jails = append([]JailStatus(nil), m.cachedOv.Jails...)
		m.cacheMu.Unlock()
		return ov
	}
	m.cacheMu.Unlock()

	out, err := exec.CommandContext(ctx, "fail2ban-client", "status").CombinedOutput()
	if err != nil {
		return Overview{Running: false, Error: strings.TrimSpace(string(out))}
	}

	var jailNames []string
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "Jail list:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				for _, j := range strings.Split(parts[1], ",") {
					j = strings.TrimSpace(j)
					if j != "" {
						jailNames = append(jailNames, j)
					}
				}
			}
		}
	}

	ov := Overview{Running: true, JailCount: len(jailNames), Jails: make([]JailStatus, len(jailNames))}
	var wg sync.WaitGroup
	for i, name := range jailNames {
		wg.Add(1)
		go func(idx int, jailName string) {
			defer wg.Done()
			ov.Jails[idx] = m.inspectJail(ctx, jailName)
		}(i, name)
	}
	wg.Wait()
	for _, js := range ov.Jails {
		ov.CurrentlyBanned += js.CurrentlyBanned
		ov.TotalBanned += js.TotalBanned
		ov.TotalFailed += js.TotalFailed
	}

	m.cacheMu.Lock()
	m.cachedOv = ov
	m.cachedOv.Jails = append([]JailStatus(nil), ov.Jails...)
	m.cachedAt = time.Now()
	m.hasCachedOv = true
	m.cacheMu.Unlock()

	return ov
}

func defaultJailDesc(name string) string {
	switch name {
	case "sshd":
		return "SSH 暴力破解防御：监控 22 端口登录失败，自动用 nftables 封禁爆破来源 IP（支持阶梯递增封禁至 1 周）"
	case "npm-auth", "pulse-web":
		return "Web 扫描与鉴权防御：监控 Nginx 日志中的 401/403/444 及恶意扫描（.env / index.php / wp-login / device.rsp）"
	case "3x-ipl":
		return "X-UI 节点防滥用：监控 3x-ui IP 限制日志，拦截异常多 IP 并发连接"
	default:
		return "自定义 Fail2ban 防护规则"
	}
}

func (m *Manager) inspectJail(ctx context.Context, name string) JailStatus {
	js := JailStatus{Name: name, Description: defaultJailDesc(name), Enabled: true, BannedIPs: []string{}, LogPaths: []string{}, Filter: m.detectJailFilter(name)}

	if _, err := os.Stat(filepath.Join(m.JailDir, "pulse-"+name+".conf")); err == nil {
		js.Managed = true
	}

	out, err := exec.CommandContext(ctx, "fail2ban-client", "status", name).CombinedOutput()
	if err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			l := strings.TrimSpace(line)
			switch {
			case strings.Contains(l, "Currently failed:"):
				js.CurrentlyFailed = lastInt(l)
			case strings.Contains(l, "Total failed:"):
				js.TotalFailed = lastInt(l)
			case strings.Contains(l, "Currently banned:"):
				js.CurrentlyBanned = lastInt(l)
			case strings.Contains(l, "Total banned:"):
				js.TotalBanned = lastInt(l)
			case strings.Contains(l, "Banned IP list:"):
				parts := strings.SplitN(l, ":", 2)
				if len(parts) == 2 {
					for _, ip := range strings.Fields(parts[1]) {
						if ip != "" {
							js.BannedIPs = append(js.BannedIPs, ip)
						}
					}
				}
			case strings.Contains(l, "File list:"):
				parts := strings.SplitN(l, ":", 2)
				if len(parts) == 2 {
					for _, f := range strings.Fields(parts[1]) {
						if f != "" {
							js.LogPaths = append(js.LogPaths, f)
						}
					}
				}
			}
		}
	}

	var wg sync.WaitGroup
	wg.Add(4)
	go func() { defer wg.Done(); js.MaxRetry = m.getJailInt(ctx, name, "maxretry") }()
	go func() { defer wg.Done(); js.FindTime = m.getJailInt(ctx, name, "findtime") }()
	go func() { defer wg.Done(); js.BanTime = m.getJailInt(ctx, name, "bantime") }()
	go func() { defer wg.Done(); js.IgnoreIP = m.getJailStr(ctx, name, "ignoreip") }()
	wg.Wait()
	return js
}

func (m *Manager) getJailInt(ctx context.Context, jail, key string) int {
	out, err := exec.CommandContext(ctx, "fail2ban-client", "get", jail, key).CombinedOutput()
	if err != nil {
		return 0
	}
	return lastInt(string(out))
}

func (m *Manager) getJailStr(ctx context.Context, jail, key string) string {
	out, err := exec.CommandContext(ctx, "fail2ban-client", "get", jail, key).CombinedOutput()
	if err != nil {
		return ""
	}
	var vals []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "|-") || strings.HasPrefix(line, "`-") {
			v := strings.TrimSpace(strings.TrimLeft(line, "|-` "))
			if v != "" {
				vals = append(vals, v)
			}
		}
	}
	return strings.Join(vals, " ")
}

func (m *Manager) BanIP(ctx context.Context, jail, ip string) error {
	ip = strings.TrimSpace(ip)
	if net.ParseIP(ip) == nil {
		return errors.New("无效的 IP 地址")
	}
	if !reJailName.MatchString(jail) {
		return errors.New("无效的 Jail 名称")
	}
	if m.DryRun {
		return nil
	}
	out, err := exec.CommandContext(ctx, "fail2ban-client", "set", jail, "banip", ip).CombinedOutput()
	if err != nil {
		return fmt.Errorf("封禁失败: %s", strings.TrimSpace(string(out)))
	}
	m.InvalidateCache()
	return nil
}

func (m *Manager) UnbanIP(ctx context.Context, jail, ip string) error {
	ip = strings.TrimSpace(ip)
	if net.ParseIP(ip) == nil {
		return errors.New("无效的 IP 地址")
	}
	if !reJailName.MatchString(jail) {
		return errors.New("无效的 Jail 名称")
	}
	if m.DryRun {
		return nil
	}
	out, err := exec.CommandContext(ctx, "fail2ban-client", "set", jail, "unbanip", ip).CombinedOutput()
	if err != nil {
		return fmt.Errorf("解封失败: %s", strings.TrimSpace(string(out)))
	}
	m.InvalidateCache()
	return nil
}

func containsControlOrNewline(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

// UpdateJailParams updates maxretry/findtime/bantime/ignoreip live AND persists an override file.
func (m *Manager) UpdateJailParams(ctx context.Context, cfg JailConfig) error {
	if !reJailName.MatchString(cfg.Name) {
		return errors.New("Jail 名称仅支持字母、数字、下划线和连字符")
	}
	for _, field := range []struct {
		label string
		val   string
	}{
		{"filter", cfg.Filter},
		{"port", cfg.Port},
		{"backend", cfg.Backend},
		{"findtime", cfg.FindTime},
		{"bantime", cfg.BanTime},
		{"ignoreip", cfg.IgnoreIP},
		{"banaction", cfg.BanAction},
	} {
		if containsControlOrNewline(field.val) {
			return fmt.Errorf("%s 包含非法换行或控制字符", field.label)
		}
	}
	if m.DryRun {
		return nil
	}
	if cfg.MaxRetry <= 0 {
		cfg.MaxRetry = 5
	}
	if strings.TrimSpace(cfg.FindTime) == "" {
		cfg.FindTime = "10m"
	}
	if strings.TrimSpace(cfg.BanTime) == "" {
		cfg.BanTime = "1h"
	}
	if strings.TrimSpace(cfg.BanAction) == "" {
		cfg.BanAction = "nftables[type=multiport]"
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf("[%s]\n", cfg.Name))
	if cfg.Enabled {
		b.WriteString("enabled = true\n")
	} else {
		b.WriteString("enabled = false\n")
	}
	if cfg.Filter != "" {
		b.WriteString(fmt.Sprintf("filter = %s\n", strings.TrimSpace(cfg.Filter)))
	}
	if formatted := formatLogPath(cfg.LogPath); formatted != "" {
		b.WriteString(fmt.Sprintf("logpath = %s\n", formatted))
	}
	if cfg.Port != "" {
		b.WriteString(fmt.Sprintf("port = %s\n", strings.TrimSpace(cfg.Port)))
	}
	if cfg.Backend != "" {
		b.WriteString(fmt.Sprintf("backend = %s\n", strings.TrimSpace(cfg.Backend)))
	}
	b.WriteString(fmt.Sprintf("maxretry = %d\n", cfg.MaxRetry))
	b.WriteString(fmt.Sprintf("findtime = %s\n", strings.TrimSpace(cfg.FindTime)))
	b.WriteString(fmt.Sprintf("bantime = %s\n", strings.TrimSpace(cfg.BanTime)))
	if strings.TrimSpace(cfg.IgnoreIP) != "" {
		b.WriteString(fmt.Sprintf("ignoreip = %s\n", strings.TrimSpace(cfg.IgnoreIP)))
	}

	overridePath := filepath.Join(m.JailDir, fmt.Sprintf("zzz-pulse-%s.conf", cfg.Name))
	prevContent, hadPrev := os.ReadFile(overridePath)
	if err := os.WriteFile(overridePath, []byte(b.String()), 0o644); err != nil {
		return fmt.Errorf("写入配置失败: %w", err)
	}

	out, err := exec.CommandContext(ctx, "fail2ban-client", "reload").CombinedOutput()
	if err != nil {
		if hadPrev == nil {
			_ = os.WriteFile(overridePath, prevContent, 0o644)
		} else {
			_ = os.Remove(overridePath)
		}
		// Reload again after rollback so existing jails are restored immediately
		_, _ = exec.CommandContext(ctx, "fail2ban-client", "reload").CombinedOutput()
		m.InvalidateCache()
		return fmt.Errorf("fail2ban reload 失败（已回滚并恢复原有规则）: %s", strings.TrimSpace(string(out)))
	}
	m.InvalidateCache()
	return nil
}

func (m *Manager) Reload(ctx context.Context) (string, error) {
	if m.DryRun {
		return "dry-run reload ok", nil
	}
	out, err := exec.CommandContext(ctx, "fail2ban-client", "reload").CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("reload 失败: %s", strings.TrimSpace(string(out)))
	}
	m.InvalidateCache()
	return strings.TrimSpace(string(out)), nil
}

// ReadFilterConfig returns the filter definition & matching jail files for human inspection.
func (m *Manager) ReadFilterConfig(jailName string) (string, error) {
	if !reJailName.MatchString(jailName) {
		return "", errors.New("无效的 Jail 名称")
	}
	if m.DryRun {
		return fmt.Sprintf("# [mock] filter for %s\n[Definition]\nfailregex = ^\\{\"time\":.*\"remote_addr\":\"<HOST>\".*\"status\":(401|403|444),\n", jailName), nil
	}
	var out strings.Builder
	// 1. Jail config snippet
	for _, cand := range []string{
		filepath.Join(m.JailDir, "zzz-pulse-"+jailName+".conf"),
		filepath.Join(m.JailDir, jailName+".conf"),
		filepath.Join(m.JailDir, "defaults-debian.conf"),
		"/etc/fail2ban/jail.local",
	} {
		if raw, err := os.ReadFile(cand); err == nil && strings.Contains(string(raw), "["+jailName+"]") {
			out.WriteString(fmt.Sprintf("# === Jail 配置: %s ===\n%s\n\n", cand, strings.TrimSpace(string(raw))))
			break
		}
	}
	// 2. Filter definition
	filterName := jailName
	if jailName == "npm-auth" {
		filterName = "pulse-web"
	}
	for _, cand := range []string{
		filepath.Join("/etc/fail2ban/filter.d", filterName+".conf"),
		filepath.Join("/etc/fail2ban/filter.d", jailName+".conf"),
	} {
		if raw, err := os.ReadFile(cand); err == nil {
			out.WriteString(fmt.Sprintf("# === Filter 匹配规则: %s ===\n%s\n", cand, strings.TrimSpace(string(raw))))
			break
		}
	}
	if out.Len() == 0 {
		return "# 未找到对应的本地配置文件", nil
	}
	return out.String(), nil
}

// RecentEvents parses the tail of /var/log/fail2ban.log for Ban / Unban / Found actions.
func (m *Manager) RecentEvents(limit int) []LogEvent {
	if limit <= 0 {
		limit = 150
	}
	if m.DryRun {
		return []LogEvent{
			{Time: "2026-12-06 16:50:12", Jail: "sshd", Action: "Ban", IP: "192.0.2.48", Raw: "NOTICE [sshd] Ban 192.0.2.48"},
			{Time: "2026-12-06 16:48:05", Jail: "npm-auth", Action: "Found", IP: "192.0.2.46", Raw: "INFO [npm-auth] Found 192.0.2.46"},
		}
	}
	f, err := os.Open("/var/log/fail2ban.log")
	if err != nil {
		return []LogEvent{}
	}
	defer f.Close()

	// Seek to tail ~256KB to stay ultra low-memory regardless of total log size
	const maxTailBytes int64 = 256 * 1024
	if fi, statErr := f.Stat(); statErr == nil && fi.Size() > maxTailBytes {
		_, _ = f.Seek(-maxTailBytes, io.SeekEnd)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxTailBytes+4096))
	if err != nil {
		return []LogEvent{}
	}
	lines := strings.Split(string(raw), "\n")
	events := make([]LogEvent, 0, limit)
	for i := len(lines) - 1; i >= 0 && len(events) < limit; i-- {
		line := strings.TrimSpace(lines[i])
		if m := reLogLine.FindStringSubmatch(line); len(m) == 5 {
			act := m[3]
			if act == "Restore Ban" {
				act = "Restore"
			}
			events = append(events, LogEvent{
				Time:   m[1],
				Jail:   m[2],
				Action: act,
				IP:     m[4],
				Raw:    line,
			})
		}
	}
	return events
}

func lastInt(s string) int {
	matches := reNumber.FindAllString(s, -1)
	if len(matches) == 0 {
		return 0
	}
	v, _ := strconv.Atoi(matches[len(matches)-1])
	return v
}

// formatLogPath converts space/comma/newline-separated log paths into valid Fail2ban multi-line INI format,
// avoiding the "File option must be 'head' or 'tail'" error when multiple paths appear on one line.
func formatLogPath(raw string) string {
	var paths []string
	for _, seg := range strings.FieldsFunc(raw, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' }) {
		for _, tok := range strings.Fields(seg) {
			low := strings.ToLower(tok)
			if (low == "head" || low == "tail") && len(paths) > 0 {
				paths[len(paths)-1] += " " + low
				continue
			}
			paths = append(paths, tok)
		}
	}
	if len(paths) == 0 {
		return ""
	}
	return strings.Join(paths, "\n          ")
}

// detectJailFilter reads the actual `filter = ...` directive for a jail from local config files.
func (m *Manager) detectJailFilter(jailName string) string {
	for _, cand := range []string{
		filepath.Join(m.JailDir, "zzz-pulse-"+jailName+".conf"),
		filepath.Join(m.JailDir, jailName+".conf"),
		filepath.Join(m.JailDir, "defaults-debian.conf"),
		"/etc/fail2ban/jail.local",
	} {
		raw, err := os.ReadFile(cand)
		if err != nil {
			continue
		}
		inSection := false
		for _, line := range strings.Split(string(raw), "\n") {
			l := strings.TrimSpace(line)
			if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, ";") {
				continue
			}
			if strings.HasPrefix(l, "[") && strings.HasSuffix(l, "]") {
				inSection = strings.TrimSpace(l[1:len(l)-1]) == jailName
				continue
			}
			if inSection {
				if k, v, ok := strings.Cut(l, "="); ok && strings.TrimSpace(strings.ToLower(k)) == "filter" {
					if fv := strings.TrimSpace(v); fv != "" {
						return fv
					}
				}
			}
		}
	}
	return jailName
}
