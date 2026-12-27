package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"nginx-pulse/internal/db"
)

var (
	reSafeDomain       = regexp.MustCompile(`^[a-zA-Z0-9*._-]+$`)
	reSafeHost         = regexp.MustCompile(`^[a-zA-Z0-9._:\[\]-]+$`)
	reSafeBodySize     = regexp.MustCompile(`^(0|\d+[kKmMgG]?)$`)
	reSafeLocationPath = regexp.MustCompile(`^(?:=\s*|~\*?\s*|\^~\s*)?/[a-zA-Z0-9._~:/?#@!$&'()*+,;=%-]*$`)
	reSafeAccessRule   = regexp.MustCompile(`^(all|[0-9a-fA-F:./]+)$`)
)

// ValidateProxyHost checks user-supplied fields before writing Nginx configs to prevent directive injection.
func ValidateProxyHost(p ProxyHost) error {
	if len(p.DomainNames) == 0 {
		return errors.New("请至少填写一个域名")
	}
	for _, d := range p.DomainNames {
		if !reSafeDomain.MatchString(d) {
			return fmt.Errorf("域名包含非法字符: %q", d)
		}
	}
	if p.ForwardScheme != "http" && p.ForwardScheme != "https" {
		return errors.New("转发协议仅支持 http 或 https")
	}
	if !reSafeHost.MatchString(p.ForwardHost) {
		return fmt.Errorf("转发目标主机包含非法字符: %q", p.ForwardHost)
	}
	if p.ForwardPort <= 0 || p.ForwardPort > 65535 {
		return errors.New("转发端口必须在 1~65535 之间")
	}
	if p.ClientMaxBody != "" && !reSafeBodySize.MatchString(strings.TrimSpace(p.ClientMaxBody)) {
		return fmt.Errorf("client_max_body_size 格式无效: %q", p.ClientMaxBody)
	}
	for _, loc := range p.CustomLocations {
		path := strings.TrimSpace(loc.Path)
		if path == "" {
			continue
		}
		if strings.ContainsAny(path, ";{}\r\n") || !reSafeLocationPath.MatchString(path) {
			return fmt.Errorf("自定义路径包含非法字符: %q", path)
		}
		if loc.ForwardScheme != "" && loc.ForwardScheme != "http" && loc.ForwardScheme != "https" {
			return fmt.Errorf("自定义路径转发协议仅支持 http 或 https: %q", loc.ForwardScheme)
		}
		if loc.ForwardHost != "" && !reSafeHost.MatchString(loc.ForwardHost) {
			return fmt.Errorf("自定义路径转发主机包含非法字符: %q", loc.ForwardHost)
		}
		if loc.ForwardPort < 0 || loc.ForwardPort > 65535 {
			return fmt.Errorf("自定义路径转发端口无效: %d", loc.ForwardPort)
		}
	}
	return nil
}

func ValidateRedirectionHost(rh RedirectionHost) error {
	if len(rh.DomainNames) == 0 {
		return errors.New("请至少填写一个源域名")
	}
	for _, d := range rh.DomainNames {
		if !reSafeDomain.MatchString(d) {
			return fmt.Errorf("源域名包含非法字符: %q", d)
		}
	}
	if rh.ForwardScheme != "http" && rh.ForwardScheme != "https" {
		return errors.New("重定向协议仅支持 http 或 https")
	}
	target := strings.TrimSpace(rh.ForwardDomain)
	if target == "" || strings.ContainsAny(target, " \t\r\n;{}") {
		return fmt.Errorf("目标域名格式无效: %q", rh.ForwardDomain)
	}
	if rh.HTTPCode != 301 && rh.HTTPCode != 302 && rh.HTTPCode != 307 && rh.HTTPCode != 308 {
		return errors.New("HTTP 重定向状态码仅支持 301/302/307/308")
	}
	return nil
}

func ValidateDeadHost(dh DeadHost) error {
	if len(dh.DomainNames) == 0 {
		return errors.New("请至少填写一个域名")
	}
	for _, d := range dh.DomainNames {
		if !reSafeDomain.MatchString(d) {
			return fmt.Errorf("域名包含非法字符: %q", d)
		}
	}
	return nil
}

func ValidateStreamHost(sh StreamHost) error {
	if sh.IncomingPort <= 0 || sh.IncomingPort > 65535 {
		return errors.New("入站端口必须在 1~65535 之间")
	}
	if sh.ForwardingPort <= 0 || sh.ForwardingPort > 65535 {
		return errors.New("目标端口必须在 1~65535 之间")
	}
	if !reSafeHost.MatchString(strings.TrimSpace(sh.ForwardingHost)) {
		return fmt.Errorf("目标主机包含非法字符: %q", sh.ForwardingHost)
	}
	return nil
}

func ValidateAccessList(al AccessList) error {
	name := strings.TrimSpace(al.Name)
	if name == "" || strings.ContainsAny(name, "\"\r\n;{}") {
		return errors.New("访问列表名称不能为空或包含引号、分号、换行等非法字符")
	}
	for _, ip := range splitLines(al.AllowIPs) {
		if !reSafeAccessRule.MatchString(ip) {
			return fmt.Errorf("允许规则包含非法字符: %q", ip)
		}
	}
	for _, ip := range splitLines(al.DenyIPs) {
		if !reSafeAccessRule.MatchString(ip) {
			return fmt.Errorf("拒绝规则包含非法字符: %q", ip)
		}
	}
	for _, u := range al.BasicAuthUsers {
		if strings.ContainsAny(u.Username, ":\r\n") {
			return fmt.Errorf("Basic Auth 用户名包含非法字符: %q", u.Username)
		}
	}
	return nil
}

type CustomLocation struct {
	Path           string `json:"path"`
	ForwardScheme  string `json:"forward_scheme"`
	ForwardHost    string `json:"forward_host"`
	ForwardPort    int    `json:"forward_port"`
	AdvancedConfig string `json:"advanced_config"`
}

type ProxyHost struct {
	ID              int64            `json:"id"`
	DomainNames     []string         `json:"domain_names"`
	Alias           string           `json:"alias"`
	GroupTag        string           `json:"group_tag"`
	ForwardScheme   string           `json:"forward_scheme"`
	ForwardHost     string           `json:"forward_host"`
	ForwardPort     int              `json:"forward_port"`
	CertificateID   int64            `json:"certificate_id"`
	SSLForced       bool             `json:"ssl_forced"`
	HTTP2Support    bool             `json:"http2_support"`
	Websocket       bool             `json:"websocket"`
	HSTSEnabled     bool             `json:"hsts_enabled"`
	BlockExploits   bool             `json:"block_exploits"`
	CachingEnabled  bool             `json:"caching_enabled"`
	ClientMaxBody   string           `json:"client_max_body"`
	ProxyTimeout    int              `json:"proxy_timeout"`
	LinkType        string           `json:"link_type"` // local | frp | tunnel
	CustomLocations []CustomLocation `json:"custom_locations"`
	AdvancedConfig  string           `json:"advanced_config"`
	AccessListID    int64            `json:"access_list_id"`
	Enabled         bool             `json:"enabled"`
	CreatedAt       int64            `json:"created_at"`
	UpdatedAt       int64            `json:"updated_at"`
}

type DeadHost struct {
	ID            int64    `json:"id"`
	DomainNames   []string `json:"domain_names"`
	CertificateID int64    `json:"certificate_id"`
	SSLForced     bool     `json:"ssl_forced"`
	HSTSEnabled   bool     `json:"hsts_enabled"`
	Enabled       bool     `json:"enabled"`
	CreatedAt     int64    `json:"created_at"`
}

type StreamHost struct {
	ID             int64  `json:"id"`
	IncomingPort   int    `json:"incoming_port"`
	ForwardingHost string `json:"forwarding_host"`
	ForwardingPort int    `json:"forwarding_port"`
	TCPForwarding  bool   `json:"tcp_forwarding"`
	UDPForwarding  bool   `json:"udp_forwarding"`
	Remark         string `json:"remark"`
	Enabled        bool   `json:"enabled"`
	CreatedAt      int64  `json:"created_at"`
}

type Certificate struct {
	ID        int64    `json:"id"`
	Name      string   `json:"name"`
	Provider  string   `json:"provider"`
	Domains   []string `json:"domains"`
	CertPath  string   `json:"cert_path"`
	KeyPath   string   `json:"key_path"`
	ExpiresAt int64    `json:"expires_at"`
	AutoRenew bool     `json:"auto_renew"`
	CreatedAt int64    `json:"created_at"`
}

type RedirectionHost struct {
	ID            int64    `json:"id"`
	DomainNames   []string `json:"domain_names"`
	ForwardScheme string   `json:"forward_scheme"`
	ForwardDomain string   `json:"forward_domain"`
	HTTPCode      int      `json:"http_code"`
	PreservePath  bool     `json:"preserve_path"`
	CertificateID int64    `json:"certificate_id"`
	SSLForced     bool     `json:"ssl_forced"`
	Enabled       bool     `json:"enabled"`
	CreatedAt     int64    `json:"created_at"`
}

type BasicAuthUser struct {
	Username string `json:"username"`
	Password string `json:"password,omitempty"` // plaintext only on write
	Hash     string `json:"hash,omitempty"`
}

type AccessList struct {
	ID             int64           `json:"id"`
	Name           string          `json:"name"`
	AllowIPs       string          `json:"allow_ips"`
	DenyIPs        string          `json:"deny_ips"`
	BasicAuthUsers []BasicAuthUser `json:"basic_auth_users"`
	CreatedAt      int64           `json:"created_at"`
}

type Manager struct {
	Store     *db.Store
	NginxDir  string // e.g. /etc/nginx/pulse
	CertsDir  string // e.g. /opt/nginx-pulse/data/certs
	LEDir     string // e.g. /opt/nginx-pulse/data/letsencrypt (unified Certbot config dir)
	AccessDir string // e.g. /opt/nginx-pulse/data/access
	LogPath   string // e.g. /var/log/nginx/pulse_access.log
	ACMEDir   string // e.g. /var/www/acme
	DryRun    bool   // true in mock/Windows mode

	syncMu sync.Mutex
}

func NewManager(store *db.Store, nginxDir, dataDir, logPath string, dryRun bool) *Manager {
	if nginxDir == "" {
		nginxDir = "/etc/nginx/pulse"
	}
	if logPath == "" {
		logPath = "/var/log/nginx/pulse_access.log"
	}
	return &Manager{
		Store:     store,
		NginxDir:  nginxDir,
		CertsDir:  filepath.Join(dataDir, "certs"),
		LEDir:     filepath.Join(dataDir, "letsencrypt"),
		AccessDir: filepath.Join(dataDir, "access"),
		LogPath:   logPath,
		ACMEDir:   "/var/www/acme",
		DryRun:    dryRun,
	}
}

func (m *Manager) loadCertMap(ctx context.Context) map[int64]Certificate {
	out := make(map[int64]Certificate)
	rows, err := m.Store.DB.QueryContext(ctx, `SELECT id, name, provider, domains, cert_path, key_path, expires_at, auto_renew, created_at FROM certificates`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var c Certificate
		var doms string
		var ar int
		if rows.Scan(&c.ID, &c.Name, &c.Provider, &doms, &c.CertPath, &c.KeyPath, &c.ExpiresAt, &ar, &c.CreatedAt) == nil {
			_ = json.Unmarshal([]byte(doms), &c.Domains)
			c.AutoRenew = ar != 0
			out[c.ID] = c
		}
	}
	return out
}

func (m *Manager) loadAccessMap(ctx context.Context) map[int64]AccessList {
	out := make(map[int64]AccessList)
	rows, err := m.Store.DB.QueryContext(ctx, `SELECT id, name, allow_ips, deny_ips, basic_auth_users, created_at FROM access_lists`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var a AccessList
		var usersRaw string
		if rows.Scan(&a.ID, &a.Name, &a.AllowIPs, &a.DenyIPs, &usersRaw, &a.CreatedAt) == nil {
			_ = json.Unmarshal([]byte(usersRaw), &a.BasicAuthUsers)
			out[a.ID] = a
		}
	}
	return out
}

// SyncAndReload regenerates all Nginx host configs, validates with `nginx -t`,
// rolls back automatically on failure, and reloads Nginx on success.
func (m *Manager) SyncAndReload(ctx context.Context) (string, error) {
	if m.DryRun {
		return "dry-run (mock mode): skipped nginx reload", nil
	}

	m.syncMu.Lock()
	defer m.syncMu.Unlock()

	hostsDir := filepath.Join(m.NginxDir, "hosts")
	backupDir := filepath.Join(m.NginxDir, "hosts.bak")
	for _, d := range []string{m.NginxDir, hostsDir, m.CertsDir, m.AccessDir, m.ACMEDir, filepath.Dir(m.LogPath)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return "", fmt.Errorf("mkdir %s: %w", d, err)
		}
	}

	// 1. Write shared http_pulse.conf and proxy_params.conf
	if err := m.writeBaseConfigs(); err != nil {
		return "", err
	}

	// 2. Backup existing hosts dir
	_ = os.RemoveAll(backupDir)
	_ = copyDir(hostsDir, backupDir)

	rollback := func() {
		_ = os.RemoveAll(hostsDir)
		_ = os.Rename(backupDir, hostsDir)
	}

	// 3. Clear & regenerate all host files
	entries, _ := os.ReadDir(hostsDir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".conf") {
			_ = os.Remove(filepath.Join(hostsDir, e.Name()))
		}
	}

	certs := m.loadCertMap(ctx)
	accessLists := m.loadAccessMap(ctx)

	// Write htpasswd files for access lists
	for _, al := range accessLists {
		if len(al.BasicAuthUsers) > 0 {
			var lines []string
			for _, u := range al.BasicAuthUsers {
				if u.Username != "" && u.Hash != "" {
					lines = append(lines, fmt.Sprintf("%s:%s", u.Username, u.Hash))
				}
			}
			_ = os.WriteFile(filepath.Join(m.AccessDir, fmt.Sprintf("al_%d.htpasswd", al.ID)), []byte(strings.Join(lines, "\n")+"\n"), 0o644)
		}
	}

	// Generate proxy hosts
	rows, err := m.Store.DB.QueryContext(ctx, `
		SELECT id, domain_names, alias, group_tag, forward_scheme, forward_host, forward_port,
		       certificate_id, ssl_forced, http2_support, websocket, hsts_enabled, block_exploits,
		       caching_enabled, client_max_body, proxy_timeout, link_type, custom_locations,
		       advanced_config, access_list_id, enabled, created_at, updated_at
		FROM proxy_hosts WHERE enabled = 1 ORDER BY id ASC
	`)
	if err != nil {
		rollback()
		return "", err
	}
	var proxies []ProxyHost
	for rows.Next() {
		var p ProxyHost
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
			p.SSLForced = sslF != 0
			p.HTTP2Support = h2 != 0
			p.Websocket = ws != 0
			p.HSTSEnabled = hsts != 0
			p.BlockExploits = blk != 0
			p.CachingEnabled = cache != 0
			p.Enabled = en != 0
			proxies = append(proxies, p)
		}
	}
	rows.Close()

	for _, p := range proxies {
		if len(p.DomainNames) == 0 {
			continue
		}
		conf := m.renderProxyHost(p, certs, accessLists)
		if err := os.WriteFile(filepath.Join(hostsDir, fmt.Sprintf("proxy_%d.conf", p.ID)), []byte(conf), 0o644); err != nil {
			rollback()
			return "", err
		}
	}

	// Generate dead hosts (404)
	dRows, err := m.Store.DB.QueryContext(ctx, `
		SELECT id, domain_names, certificate_id, ssl_forced, hsts_enabled, enabled, created_at
		FROM dead_hosts WHERE enabled = 1 ORDER BY id ASC
	`)
	if err == nil {
		for dRows.Next() {
			var dh DeadHost
			var doms string
			var sslF, hsts, en int
			if dRows.Scan(&dh.ID, &doms, &dh.CertificateID, &sslF, &hsts, &en, &dh.CreatedAt) == nil {
				_ = json.Unmarshal([]byte(doms), &dh.DomainNames)
				dh.SSLForced = sslF != 0
				dh.HSTSEnabled = hsts != 0
				dh.Enabled = en != 0
				if len(dh.DomainNames) > 0 {
					conf := m.renderDeadHost(dh, certs)
					_ = os.WriteFile(filepath.Join(hostsDir, fmt.Sprintf("dead_%d.conf", dh.ID)), []byte(conf), 0o644)
				}
			}
		}
		dRows.Close()
	}

	// Generate stream hosts (TCP/UDP) if any enabled
	m.writeStreamConfig(ctx)

	// Generate redirection hosts
	rRows, err := m.Store.DB.QueryContext(ctx, `
		SELECT id, domain_names, forward_scheme, forward_domain, http_code, preserve_path, certificate_id, ssl_forced, enabled, created_at
		FROM redirection_hosts WHERE enabled = 1 ORDER BY id ASC
	`)
	if err == nil {
		var redirs []RedirectionHost
		for rRows.Next() {
			var rh RedirectionHost
			var doms string
			var pp, sslF, en int
			if rRows.Scan(&rh.ID, &doms, &rh.ForwardScheme, &rh.ForwardDomain, &rh.HTTPCode, &pp, &rh.CertificateID, &sslF, &en, &rh.CreatedAt) == nil {
				_ = json.Unmarshal([]byte(doms), &rh.DomainNames)
				rh.PreservePath = pp != 0
				rh.SSLForced = sslF != 0
				rh.Enabled = en != 0
				redirs = append(redirs, rh)
			}
		}
		rRows.Close()
		for _, rh := range redirs {
			if len(rh.DomainNames) == 0 {
				continue
			}
			conf := m.renderRedirHost(rh, certs)
			if err := os.WriteFile(filepath.Join(hostsDir, fmt.Sprintf("redir_%d.conf", rh.ID)), []byte(conf), 0o644); err != nil {
				rollback()
				return "", err
			}
		}
	}

	// 4. Test Nginx config
	testCmd := exec.CommandContext(ctx, "nginx", "-t")
	testOut, err := testCmd.CombinedOutput()
	if err != nil {
		rollback()
		return string(testOut), fmt.Errorf("nginx -t 校验失败（已自动回滚）:\n%s", string(testOut))
	}

	// 5. Reload Nginx (start if not active)
	reloadCmd := exec.CommandContext(ctx, "nginx", "-s", "reload")
	if out, rErr := reloadCmd.CombinedOutput(); rErr != nil {
		// Try systemctl reload or start if pid wasn't running
		_, _ = exec.CommandContext(ctx, "systemctl", "reload-or-restart", "nginx").CombinedOutput()
		_ = out
	}

	_ = os.RemoveAll(backupDir)
	return strings.TrimSpace(string(testOut)), nil
}

func (m *Manager) writeBaseConfigs() error {
	httpPulse := fmt.Sprintf(`# Auto-generated by NginxPulse
server_tokens off;

map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

limit_req_zone $binary_remote_addr zone=pulse_req:4m rate=30r/s;

log_format pulse_json escape=json '{'
  '"time":"$time_iso8601",'
  '"remote_addr":"$remote_addr",'
  '"x_forwarded_for":"$http_x_forwarded_for",'
  '"cf_ip":"$http_cf_connecting_ip",'
  '"host":"$host",'
  '"method":"$request_method",'
  '"uri":"$uri",'
  '"status":$status,'
  '"bytes_sent":$body_bytes_sent,'
  '"request_length":$request_length,'
  '"request_time":$request_time,'
  '"upstream_time":"$upstream_response_time",'
  '"upstream_addr":"$upstream_addr",'
  '"protocol":"$server_protocol",'
  '"referer":"$http_referer",'
  '"user_agent":"$http_user_agent"'
'}';

server_names_hash_bucket_size 128;

include %s/blocked_ips.conf;

# Block direct IP / unknown domain access on HTTP & HTTPS (no cert leak)
# Logged separately to pulse_blocked.log so scanner junk never pollutes business dashboards
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    listen 443 ssl http2 default_server;
    listen [::]:443 ssl http2 default_server;
    server_name _;
    ssl_reject_handshake on;
    access_log /var/log/nginx/pulse_blocked.log pulse_json;
    if ($pulse_blocked_ip) { return 444; }
    return 444;
}

include %s/hosts/*.conf;
`, m.NginxDir, m.NginxDir)

	proxyParams := `proxy_set_header Host $host;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto $scheme;
proxy_set_header X-Forwarded-Host $host;
proxy_set_header X-Forwarded-Port $server_port;
proxy_buffering off;
`

	blockedPath := filepath.Join(m.NginxDir, "blocked_ips.conf")
	if _, err := os.Stat(blockedPath); os.IsNotExist(err) {
		if wErr := os.WriteFile(blockedPath, []byte(renderBlockedIPsConf(BlockList{})), 0o644); wErr != nil {
			return wErr
		}
	}

	if err := os.WriteFile(filepath.Join(m.NginxDir, "proxy_params.conf"), []byte(proxyParams), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(m.NginxDir, "http_pulse.conf"), []byte(httpPulse), 0o644); err != nil {
		return err
	}
	// Ensure /etc/nginx/conf.d/nginx-pulse.conf includes http_pulse.conf
	confD := "/etc/nginx/conf.d/nginx-pulse.conf"
	if _, err := os.Stat("/etc/nginx/conf.d"); err == nil {
		_ = os.WriteFile(confD, []byte(fmt.Sprintf("include %s/http_pulse.conf;\n", m.NginxDir)), 0o644)
	}
	return nil
}

func (m *Manager) renderProxyHost(p ProxyHost, certs map[int64]Certificate, accessLists map[int64]AccessList) string {
	var b bytes.Buffer
	names := strings.Join(p.DomainNames, " ")
	cert, hasCert := certs[p.CertificateID]
	if hasCert {
		if _, err := os.Stat(cert.CertPath); err != nil {
			hasCert = false
		}
	}

	b.WriteString(fmt.Sprintf("# Proxy Host #%d (%s)\n", p.ID, names))
	b.WriteString("server {\n")
	b.WriteString("  listen 80;\n")
	b.WriteString("  listen [::]:80;\n")
	if hasCert {
		b.WriteString("  listen 443 ssl http2;\n")
		b.WriteString("  listen [::]:443 ssl http2;\n")
	}
	b.WriteString(fmt.Sprintf("  server_name %s;\n\n", names))
	b.WriteString(fmt.Sprintf("  set $forward_scheme %s;\n", p.ForwardScheme))
	b.WriteString(fmt.Sprintf("  set $server \"%s\";\n", p.ForwardHost))
	b.WriteString(fmt.Sprintf("  set $port %d;\n\n", p.ForwardPort))

	b.WriteString(fmt.Sprintf("  access_log %s pulse_json;\n", m.LogPath))
	b.WriteString("  if ($pulse_blocked_ip) { return 444; }\n")

	if hasCert {
		b.WriteString(fmt.Sprintf("  ssl_certificate %s;\n", cert.CertPath))
		b.WriteString(fmt.Sprintf("  ssl_certificate_key %s;\n", cert.KeyPath))
		b.WriteString("  ssl_protocols TLSv1.2 TLSv1.3;\n")
		b.WriteString("  ssl_prefer_server_ciphers off;\n")
		b.WriteString("  ssl_session_cache shared:SSL:10m;\n")
		b.WriteString("  ssl_session_timeout 1d;\n")
		b.WriteString("  add_header X-Content-Type-Options \"nosniff\" always;\n")
		b.WriteString("  add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n")
		if p.HSTSEnabled {
			b.WriteString("  add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n")
		}
	}

	// Avoid duplicate client_max_body_size if specified in advanced_config
	if !strings.Contains(p.AdvancedConfig, "client_max_body_size") {
		cmb := strings.TrimSpace(p.ClientMaxBody)
		if cmb == "" {
			cmb = "100m"
		}
		b.WriteString(fmt.Sprintf("  client_max_body_size %s;\n", cmb))
	}

	// Serve only HTTP-01 token files from the dedicated webroot. The site's
	// basic authentication still applies to all proxied locations.
	fmt.Fprintf(&b, `
  location ^~ /.well-known/acme-challenge/ {
    root %s;
    default_type "text/plain";
    if ($uri !~ "^/[.]well-known/acme-challenge/[A-Za-z0-9_-]+$") { return 404; }
    auth_basic off;
    try_files $uri =404;
  }
`, m.ACMEDir)

	// Force HTTPS redirect
	if hasCert && p.SSLForced {
		b.WriteString("\n  if ($scheme = http) {\n    return 301 https://$host$request_uri;\n  }\n")
	}

	// Basic block exploits
	if p.BlockExploits {
		b.WriteString("\n  if ($request_uri ~* \"(\\.\\./|etc/passwd|union.*select|eval\\()\") {\n    return 403;\n  }\n")
	}

	// Access list
	if al, ok := accessLists[p.AccessListID]; ok {
		b.WriteString("\n  # Access List: " + al.Name + "\n")
		for _, ip := range splitLines(al.AllowIPs) {
			b.WriteString(fmt.Sprintf("  allow %s;\n", ip))
		}
		for _, ip := range splitLines(al.DenyIPs) {
			b.WriteString(fmt.Sprintf("  deny %s;\n", ip))
		}
		if strings.TrimSpace(al.AllowIPs) != "" && strings.TrimSpace(al.DenyIPs) == "" {
			b.WriteString("  deny all;\n")
		}
		if len(al.BasicAuthUsers) > 0 {
			b.WriteString(fmt.Sprintf("  auth_basic \"%s\";\n", al.Name))
			b.WriteString(fmt.Sprintf("  auth_basic_user_file %s;\n", filepath.Join(m.AccessDir, fmt.Sprintf("al_%d.htpasswd", al.ID))))
		}
	}

	// Custom advanced config
	if adv := strings.TrimSpace(p.AdvancedConfig); adv != "" {
		b.WriteString("\n  # Advanced Config\n")
		for _, line := range strings.Split(adv, "\n") {
			b.WriteString("  " + line + "\n")
		}
	}

	// Custom Locations
	for _, loc := range p.CustomLocations {
		if strings.TrimSpace(loc.Path) == "" {
			continue
		}
		scheme := loc.ForwardScheme
		if scheme == "" {
			scheme = p.ForwardScheme
		}
		host := loc.ForwardHost
		if host == "" {
			host = p.ForwardHost
		}
		port := loc.ForwardPort
		if port <= 0 {
			port = p.ForwardPort
		}
		b.WriteString(fmt.Sprintf("\n  location %s {\n", strings.TrimSpace(loc.Path)))
		b.WriteString("    proxy_http_version 1.1;\n")
		b.WriteString(fmt.Sprintf("    include %s/proxy_params.conf;\n", m.NginxDir))
		if p.Websocket {
			b.WriteString("    proxy_set_header Upgrade $http_upgrade;\n")
			b.WriteString("    proxy_set_header Connection $connection_upgrade;\n")
		}
		if adv := strings.TrimSpace(loc.AdvancedConfig); adv != "" {
			for _, line := range strings.Split(adv, "\n") {
				b.WriteString("    " + line + "\n")
			}
		}
		b.WriteString(fmt.Sprintf("    proxy_pass %s://%s:%d;\n", scheme, host, port))
		b.WriteString("  }\n")
	}

	// Static asset caching hint
	if p.CachingEnabled {
		b.WriteString("\n  location ~* \\.(?:css|js|jpg|jpeg|gif|png|webp|svg|ico|woff2?)$ {\n")
		b.WriteString("    expires 7d;\n")
		b.WriteString("    add_header Cache-Control \"public, immutable\";\n")
		b.WriteString("    proxy_http_version 1.1;\n")
		b.WriteString(fmt.Sprintf("    include %s/proxy_params.conf;\n", m.NginxDir))
		b.WriteString(fmt.Sprintf("    proxy_pass %s://%s:%d;\n", p.ForwardScheme, p.ForwardHost, p.ForwardPort))
		b.WriteString("  }\n")
	}

	// Default location /
	b.WriteString("\n  location / {\n")
	b.WriteString("    proxy_http_version 1.1;\n")
	b.WriteString(fmt.Sprintf("    include %s/proxy_params.conf;\n", m.NginxDir))
	if p.ProxyTimeout > 0 && !strings.Contains(p.AdvancedConfig, "proxy_read_timeout") {
		b.WriteString(fmt.Sprintf("    proxy_read_timeout %ds;\n", p.ProxyTimeout))
		b.WriteString(fmt.Sprintf("    proxy_send_timeout %ds;\n", p.ProxyTimeout))
	}
	if p.Websocket {
		b.WriteString("    proxy_set_header Upgrade $http_upgrade;\n")
		b.WriteString("    proxy_set_header Connection $connection_upgrade;\n")
	}
	b.WriteString(fmt.Sprintf("    proxy_pass %s://%s:%d;\n", p.ForwardScheme, p.ForwardHost, p.ForwardPort))
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String()
}

func (m *Manager) PreviewProxyHost(ctx context.Context, p ProxyHost) string {
	certs := m.loadCertMap(ctx)
	accessLists := m.loadAccessMap(ctx)
	return m.renderProxyHost(p, certs, accessLists)
}

func (m *Manager) renderDeadHost(dh DeadHost, certs map[int64]Certificate) string {
	var b bytes.Buffer
	names := strings.Join(dh.DomainNames, " ")
	cert, hasCert := certs[dh.CertificateID]
	if hasCert {
		if _, err := os.Stat(cert.CertPath); err != nil {
			hasCert = false
		}
	}
	b.WriteString(fmt.Sprintf("# Dead Host #%d (%s)\n", dh.ID, names))
	b.WriteString("server {\n  listen 80;\n  listen [::]:80;\n")
	if hasCert {
		b.WriteString("  listen 443 ssl http2;\n  listen [::]:443 ssl http2;\n")
		b.WriteString(fmt.Sprintf("  ssl_certificate %s;\n  ssl_certificate_key %s;\n", cert.CertPath, cert.KeyPath))
		if dh.HSTSEnabled {
			b.WriteString("  add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n")
		}
	}
	b.WriteString(fmt.Sprintf("  server_name %s;\n", names))
	b.WriteString(fmt.Sprintf("  access_log %s pulse_json;\n", m.LogPath))
	b.WriteString("  if ($pulse_blocked_ip) { return 444; }\n")
	if hasCert && dh.SSLForced {
		b.WriteString("  if ($scheme = http) { return 301 https://$host$request_uri; }\n")
	}
	b.WriteString("  return 404;\n}\n")
	return b.String()
}

func (m *Manager) writeStreamConfig(ctx context.Context) {
	rows, err := m.Store.DB.QueryContext(ctx, `
		SELECT incoming_port, forwarding_host, forwarding_port, tcp_forwarding, udp_forwarding
		FROM stream_hosts WHERE enabled = 1 ORDER BY incoming_port ASC
	`)
	if err != nil {
		return
	}
	defer rows.Close()
	var b bytes.Buffer
	count := 0
	for rows.Next() {
		var inPort, fPort, tcp, udp int
		var fHost string
		if rows.Scan(&inPort, &fHost, &fPort, &tcp, &udp) == nil {
			if tcp != 0 {
				b.WriteString(fmt.Sprintf("  server {\n    listen %d;\n    proxy_pass %s:%d;\n  }\n", inPort, fHost, fPort))
				count++
			}
			if udp != 0 {
				b.WriteString(fmt.Sprintf("  server {\n    listen %d udp;\n    proxy_pass %s:%d;\n  }\n", inPort, fHost, fPort))
				count++
			}
		}
	}
	streamPath := filepath.Join(m.NginxDir, "streams.conf")
	if count == 0 {
		_ = os.Remove(streamPath)
		return
	}
	_ = os.WriteFile(streamPath, []byte("stream {\n"+b.String()+"}\n"), 0o644)
}

func (m *Manager) renderRedirHost(rh RedirectionHost, certs map[int64]Certificate) string {
	var b bytes.Buffer
	names := strings.Join(rh.DomainNames, " ")
	cert, hasCert := certs[rh.CertificateID]
	if hasCert {
		if _, err := os.Stat(cert.CertPath); err != nil {
			hasCert = false
		}
	}
	code := rh.HTTPCode
	if code != 301 && code != 302 && code != 307 && code != 308 {
		code = 301
	}

	b.WriteString(fmt.Sprintf("# Redirection Host #%d (%s)\n", rh.ID, names))
	b.WriteString("server {\n")
	b.WriteString("  listen 80;\n  listen [::]:80;\n")
	if hasCert {
		b.WriteString("  listen 443 ssl http2;\n  listen [::]:443 ssl http2;\n")
		b.WriteString(fmt.Sprintf("  ssl_certificate %s;\n", cert.CertPath))
		b.WriteString(fmt.Sprintf("  ssl_certificate_key %s;\n", cert.KeyPath))
	}
	b.WriteString(fmt.Sprintf("  server_name %s;\n", names))
	b.WriteString(fmt.Sprintf("  access_log %s pulse_json;\n", m.LogPath))
	b.WriteString("  if ($pulse_blocked_ip) { return 444; }\n")
	target := fmt.Sprintf("%s://%s", rh.ForwardScheme, strings.TrimRight(rh.ForwardDomain, "/"))
	if rh.PreservePath {
		target += "$request_uri"
	}
	b.WriteString(fmt.Sprintf("  return %d %s;\n", code, target))
	b.WriteString("}\n")
	return b.String()
}

// SyncBlockedIPs updates Nginx geo blocklist and safely reloads Nginx when managed.
func (m *Manager) SyncBlockedIPs(ctx context.Context, ips BlockList) error {
	if m == nil || m.DryRun {
		return nil
	}
	m.syncMu.Lock()
	defer m.syncMu.Unlock()

	if err := os.MkdirAll(m.NginxDir, 0o755); err != nil {
		return err
	}
	blockedPath := filepath.Join(m.NginxDir, "blocked_ips.conf")
	prev, hadPrev := os.ReadFile(blockedPath)
	next := renderBlockedIPsConf(ips)
	if hadPrev == nil && string(prev) == next {
		return nil
	}
	if hadPrev != nil && !os.IsNotExist(hadPrev) {
		return hadPrev
	}
	if err := replaceBlockFile(blockedPath, []byte(next)); err != nil {
		return err
	}
	httpPulsePath := filepath.Join(m.NginxDir, "http_pulse.conf")
	if _, err := os.Stat(httpPulsePath); os.IsNotExist(err) {
		return nil
	}

	for _, args := range [][]string{{"-t"}, {"-s", "reload"}} {
		if out, err := exec.CommandContext(ctx, "nginx", args...).CombinedOutput(); err != nil {
			var rollback error
			if hadPrev == nil {
				rollback = replaceBlockFile(blockedPath, prev)
			} else {
				rollback = os.Remove(blockedPath)
			}
			return fmt.Errorf("更新 Nginx 封禁名单失败: %w %s (回滚结果: %v)", err, strings.TrimSpace(string(out)), rollback)
		}
	}
	return nil
}

func replaceBlockFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".blocked-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err = tmp.Chmod(0644); err == nil {
		_, err = tmp.Write(data)
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), path)
}

func splitLines(s string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == ',' || r == ';' }) {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func copyDir(src, dst string) error {
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err == nil {
			_ = os.WriteFile(filepath.Join(dst, e.Name()), data, 0o644)
		}
	}
	return nil
}
