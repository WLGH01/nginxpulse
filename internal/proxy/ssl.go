package proxy

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type CertMeta struct {
	Domains   []string
	ExpiresAt int64
}

func ParseCertFile(certPath string) (*CertMeta, error) {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	return ParseCertPEM(raw)
}

func ParseCertPEM(raw []byte) (*CertMeta, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("无效的 PEM 证书格式")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	doms := cert.DNSNames
	if len(doms) == 0 && cert.Subject.CommonName != "" {
		doms = []string{cert.Subject.CommonName}
	}
	return &CertMeta{
		Domains:   doms,
		ExpiresAt: cert.NotAfter.Unix(),
	}, nil
}

// CreateCustomCert saves uploaded PEM cert & key and records it in SQLite.
func (m *Manager) CreateCustomCert(ctx context.Context, name, certPEM, keyPEM string) (*Certificate, error) {
	meta, err := ParseCertPEM([]byte(certPEM))
	if err != nil {
		return nil, fmt.Errorf("证书解析失败: %w", err)
	}
	if strings.TrimSpace(keyPEM) == "" {
		return nil, errors.New("私钥不能为空")
	}
	if name == "" && len(meta.Domains) > 0 {
		name = strings.Join(meta.Domains, ", ")
	}

	dirName := fmt.Sprintf("custom_%d", time.Now().UnixNano())
	dir := filepath.Join(m.CertsDir, dirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	certPath := filepath.Join(dir, "fullchain.pem")
	keyPath := filepath.Join(dir, "privkey.pem")
	if err := os.WriteFile(certPath, []byte(certPEM), 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, []byte(keyPEM), 0o600); err != nil {
		return nil, err
	}

	domJSON, _ := json.Marshal(meta.Domains)
	now := time.Now().Unix()
	res, err := m.Store.DB.ExecContext(ctx, `
		INSERT INTO certificates(name, provider, domains, cert_path, key_path, expires_at, auto_renew, created_at)
		VALUES(?, 'custom', ?, ?, ?, ?, 0, ?)
	`, name, string(domJSON), certPath, keyPath, meta.ExpiresAt, now)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &Certificate{
		ID:        id,
		Name:      name,
		Provider:  "custom",
		Domains:   meta.Domains,
		CertPath:  certPath,
		KeyPath:   keyPath,
		ExpiresAt: meta.ExpiresAt,
		CreatedAt: now,
	}, nil
}

// RequestLetsEncrypt invokes certbot via HTTP-01 webroot OR Cloudflare DNS-01 (supports wildcard certificates).
func (m *Manager) RequestLetsEncrypt(ctx context.Context, domains []string, email, challenge, cfToken string) (*Certificate, error) {
	if len(domains) == 0 {
		return nil, errors.New("请至少输入一个域名")
	}
	if email == "" {
		return nil, errors.New("请提供 Let's Encrypt 通知邮箱")
	}
	if m.DryRun {
		return nil, errors.New("演示模式不支持实际申请 Let's Encrypt 证书")
	}

	_ = os.MkdirAll(m.LEDir, 0o700)
	_ = os.MkdirAll(m.ACMEDir, 0o755)
	_ = os.MkdirAll("/tmp/certbot-work", 0o755)
	_ = os.MkdirAll("/tmp/certbot-logs", 0o755)

	args := []string{
		"certonly",
		"--config-dir", m.LEDir,
		"--work-dir", "/tmp/certbot-work",
		"--logs-dir", "/tmp/certbot-logs",
		"--non-interactive", "--agree-tos", "-m", email,
		"--keep-until-expiring",
	}

	provider := "letsencrypt"
	if challenge == "dns-cloudflare" {
		if strings.TrimSpace(cfToken) == "" {
			return nil, errors.New("使用 Cloudflare DNS-01 需要提供 API Token")
		}
		credDir := filepath.Join(m.LEDir, "credentials")
		_ = os.MkdirAll(credDir, 0o700)
		credPath := filepath.Join(credDir, fmt.Sprintf("cf_%d.ini", time.Now().UnixNano()))
		if err := os.WriteFile(credPath, []byte("dns_cloudflare_api_token = "+strings.TrimSpace(cfToken)+"\n"), 0o600); err != nil {
			return nil, err
		}
		args = append(args, "--dns-cloudflare", "--dns-cloudflare-credentials", credPath, "--dns-cloudflare-propagation-seconds", "20")
		provider = "letsencrypt-dns"
	} else {
		args = append(args, "--webroot", "-w", m.ACMEDir)
	}

	certName := strings.TrimPrefix(strings.TrimSpace(domains[0]), "*.")
	args = append(args, "--cert-name", certName)
	for _, d := range domains {
		d = strings.TrimSpace(d)
		if d != "" {
			args = append(args, "-d", d)
		}
	}

	cmd := exec.CommandContext(ctx, "certbot", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("certbot 申请失败:\n%s", string(out))
	}

	certPath := filepath.Join(m.LEDir, "live", certName, "fullchain.pem")
	keyPath := filepath.Join(m.LEDir, "live", certName, "privkey.pem")
	meta, err := ParseCertFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("证书已签发但读取失败: %w", err)
	}

	domJSON, _ := json.Marshal(meta.Domains)
	name := strings.Join(domains, ", ")
	now := time.Now().Unix()
	res, err := m.Store.DB.ExecContext(ctx, `
		INSERT INTO certificates(name, provider, domains, cert_path, key_path, expires_at, auto_renew, created_at)
		VALUES(?, ?, ?, ?, ?, ?, 1, ?)
	`, name, provider, string(domJSON), certPath, keyPath, meta.ExpiresAt, now)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &Certificate{
		ID:        id,
		Name:      name,
		Provider:  provider,
		Domains:   meta.Domains,
		CertPath:  certPath,
		KeyPath:   keyPath,
		ExpiresAt: meta.ExpiresAt,
		AutoRenew: true,
		CreatedAt: now,
	}, nil
}

// RenewAllCerts runs certbot renew against NginxPulse's unified LEDir (supports both HTTP-01 & Cloudflare DNS-01),
// reloads Nginx on renewal, and refreshes all expires_at timestamps in SQLite.
func (m *Manager) RenewAllCerts(ctx context.Context) (string, error) {
	if m.DryRun {
		return "dry-run: skipped certbot renew", nil
	}

	_ = os.MkdirAll("/tmp/certbot-work", 0o755)
	_ = os.MkdirAll("/tmp/certbot-logs", 0o755)

	var msgs []string
	if _, err := os.Stat(filepath.Join(m.LEDir, "renewal")); err == nil {
		cmd := exec.CommandContext(ctx, "certbot", "renew",
			"--config-dir", m.LEDir,
			"--work-dir", "/tmp/certbot-work",
			"--logs-dir", "/tmp/certbot-logs",
			"--non-interactive",
			"--deploy-hook", "nginx -s reload",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return string(out), fmt.Errorf("certbot renew 失败:\n%s", string(out))
		}
		msgs = append(msgs, strings.TrimSpace(string(out)))
	}

	// Refresh expires_at from disk for all certificates
	rows, err := m.Store.DB.QueryContext(ctx, `SELECT id, cert_path FROM certificates`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var id int64
			var path string
			if rows.Scan(&id, &path) == nil {
				if meta, pErr := ParseCertFile(path); pErr == nil {
					_, _ = m.Store.DB.ExecContext(ctx, `UPDATE certificates SET expires_at = ? WHERE id = ?`, meta.ExpiresAt, id)
				}
			}
		}
	}

	_ = m.Store.SetSetting("cert_last_renew", fmt.Sprintf("%d", time.Now().Unix()))
	if len(msgs) == 0 {
		return "已完成证书状态检查（暂无需要续期的证书）", nil
	}
	return "自动续期检查完成，所有即将到期证书已更新并重载 Nginx", nil
}

// StartAutoRenew runs a background scheduler every 12 hours to auto-renew expiring certs.
func (m *Manager) StartAutoRenew(ctx context.Context) {
	if m.DryRun {
		return
	}
	ticker := time.NewTicker(12 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if msg, err := m.RenewAllCerts(ctx); err != nil {
				log.Printf("[ssl-renew] auto-renew warning: %v", err)
			} else {
				log.Printf("[ssl-renew] %s", msg)
			}
		}
	}
}
