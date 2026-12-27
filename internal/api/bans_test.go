package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"nginx-pulse/internal/ingest"
)

func TestManualTempPermConvertAndCleanup(t *testing.T) {
	srv, store := newTestServer(t)
	ctx := context.Background()

	// Protected private/loopback IP must be rejected
	if err := srv.applyBan(ctx, "127.0.0.1", "perm", "manual", "", "", 0, 0, 0); err == nil {
		t.Fatal("expected error banning loopback IP")
	}
	if err := srv.applyBan(ctx, "192.168.1.5", "perm", "manual", "", "", 0, 0, 0); err == nil {
		t.Fatal("expected error banning private IP")
	}

	// Whitelisted IP must be rejected
	_, _ = srv.saveWhitelist([]string{"203.0.113.10"})
	if err := srv.applyBan(ctx, "203.0.113.10", "perm", "manual", "", "", 0, 0, 0); err == nil {
		t.Fatal("expected error banning whitelisted IP")
	}

	// Temp ban
	if err := srv.applyBan(ctx, "192.0.2.51", "temp", "manual", "test temp", "", 0, 0, 3600); err != nil {
		t.Fatalf("apply temp ban: %v", err)
	}
	st := srv.getIPBanState("192.0.2.51")
	if st == nil || st["ban_type"] != "temp" {
		t.Fatalf("expected active temp ban, got %+v", st)
	}

	// Convert temp -> perm
	req := httptest.NewRequest(http.MethodPost, "/api/bans/convert", bytes.NewBufferString(`{"ip":"192.0.2.51","ban_type":"perm"}`))
	rec := httptest.NewRecorder()
	srv.handleConvertBan(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("convert failed: %d %s", rec.Code, rec.Body.String())
	}
	st = srv.getIPBanState("192.0.2.51")
	if st == nil || st["ban_type"] != "perm" {
		t.Fatalf("expected perm ban after convert, got %+v", st)
	}

	// Expired temp ban gets deactivated automatically
	if err := srv.applyBan(ctx, "192.0.2.52", "temp", "manual", "short", "", 0, 0, 1); err != nil {
		t.Fatalf("apply short temp ban: %v", err)
	}
	_, _ = store.DB.Exec(`UPDATE ip_bans SET expires_at = ? WHERE ip = '192.0.2.52'`, time.Now().Unix()-10)
	if n := srv.expireTempBans(ctx); n != 1 {
		t.Fatalf("expected 1 expired ban, got %d", n)
	}
	if srv.getIPBanState("192.0.2.52") != nil {
		t.Fatal("expected expired temp ban to be inactive")
	}

	// Unban perm ban
	if err := srv.removeBan(ctx, "192.0.2.51", "done"); err != nil {
		t.Fatalf("remove ban: %v", err)
	}
	if srv.getIPBanState("192.0.2.51") != nil {
		t.Fatal("expected unbanned IP to be inactive")
	}
}

func TestAutoPermBanLenientRuleAndSafeguards(t *testing.T) {
	srv, store := newTestServer(t)
	ctx := context.Background()
	now := time.Now().Unix()

	// Configure lenient rule with small test numbers
	_, err := srv.saveBanRule(BanRuleConfig{
		Enabled:            true,
		WindowMinutes:      60,
		ErrThreshold:       20,
		MinErrorRatePct:    50,
		Ignore499:          true,
		ProtectAdminIPs:    true,
		MaxActiveBans:      25,
		MaxAutoBansPerHour: 2,
	})
	if err != nil {
		t.Fatalf("save ban rule: %v", err)
	}

	// Whitelist IP1 & mark IP5 as recent admin login IP
	_, _ = srv.saveWhitelist([]string{"198.51.100.1"})
	_, _ = store.DB.Exec(`INSERT INTO login_audit(ip, username, success, created_at) VALUES('198.51.100.5', 'admin', 1, ?)`, now-60)

	pipe := ingest.NewPipeline(store)
	var batch []*ingest.ParsedLog

	// 1. Whitelisted IP (198.51.100.1): 30x 404 (100% error) -> MUST NOT BE BANNED
	for i := 0; i < 30; i++ {
		batch = append(batch, &ingest.ParsedLog{Ts: now - 10, Host: "a.example", RealIP: "198.51.100.1", Method: "GET", URI: "/x", Status: 404})
	}
	// 2. High-traffic normal IP (198.51.100.2): 25x 404 + 100x 200 (20% error < 50%) -> MUST NOT BE BANNED
	for i := 0; i < 25; i++ {
		batch = append(batch, &ingest.ParsedLog{Ts: now - 10, Host: "a.example", RealIP: "198.51.100.2", Method: "GET", URI: "/x", Status: 404})
	}
	for i := 0; i < 100; i++ {
		batch = append(batch, &ingest.ParsedLog{Ts: now - 10, Host: "a.example", RealIP: "198.51.100.2", Method: "GET", URI: "/ok", Status: 200})
	}
	// 3. Media user with 499s (198.51.100.3): 25x 499 + 5x 200 -> 499 ignored -> MUST NOT BE BANNED
	for i := 0; i < 25; i++ {
		batch = append(batch, &ingest.ParsedLog{Ts: now - 10, Host: "a.example", RealIP: "198.51.100.3", Method: "GET", URI: "/stream", Status: 499})
	}
	// 4. Recent admin IP (198.51.100.5): 25x 500 -> protected -> MUST NOT BE BANNED
	for i := 0; i < 25; i++ {
		batch = append(batch, &ingest.ParsedLog{Ts: now - 10, Host: "a.example", RealIP: "198.51.100.5", Method: "GET", URI: "/boom", Status: 500})
	}
	// 5. Three real attackers (198.51.100.10, .11, .12): >= 20 errors and >= 50% error rate
	// Hourly rate limit is 2, so at most 2 of the 3 should be auto-perm-banned in this cycle!
	for idx, ip := range []string{"198.51.100.10", "198.51.100.11", "198.51.100.12"} {
		cnt := 40 - idx*5
		for i := 0; i < cnt; i++ {
			st := 404
			if i%5 == 0 {
				st = 502
			}
			batch = append(batch, &ingest.ParsedLog{Ts: now - 10, Host: "a.example", RealIP: ip, Method: "GET", URI: "/.env", Status: st})
		}
		batch = append(batch, &ingest.ParsedLog{Ts: now - 10, Host: "a.example", RealIP: ip, Method: "GET", URI: "/", Status: 200})
	}

	if err := pipe.FlushBatch(batch); err != nil {
		t.Fatalf("flush batch: %v", err)
	}

	// Dry-run preview should list the 3 attackers without banning anyone
	req := httptest.NewRequest(http.MethodGet, "/api/bans/preview", nil)
	rec := httptest.NewRecorder()
	srv.handlePreviewBanRule(rec, req)
	var prev struct {
		Candidates []autoBanCandidate `json:"candidates"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &prev)
	if len(prev.Candidates) != 3 {
		t.Fatalf("expected 3 preview candidates, got %d (%+v)", len(prev.Candidates), prev.Candidates)
	}
	if srv.getIPBanState("198.51.100.10") != nil {
		t.Fatal("dry-run preview must not ban IPs")
	}

	// Run auto evaluation -> hourly cap (2) must prevent banning the 3rd attacker
	cands, banned, skipped := srv.evaluateAutoBans(ctx, false)
	if len(cands) != 3 {
		t.Fatalf("expected 3 matched candidates, got %d", len(cands))
	}
	if len(banned) != 2 {
		t.Fatalf("expected hourly rate cap to allow 2 bans, got %d (%v)", len(banned), banned)
	}
	if skipped == "" {
		t.Fatal("expected skippedReason when hitting hourly cap")
	}
	if st := srv.getIPBanState("198.51.100.10"); st == nil || st["ban_type"] != "perm" || st["source"] != "auto_rule" {
		t.Fatalf("expected 198.51.100.10 to be auto_rule perm banned, got %+v", st)
	}
	if srv.getIPBanState("198.51.100.1") != nil || srv.getIPBanState("198.51.100.2") != nil || srv.getIPBanState("198.51.100.3") != nil || srv.getIPBanState("198.51.100.5") != nil {
		t.Fatal("protected/low-rate/499/whitelisted IPs must not be banned")
	}

	// Cleanup auto_perm restores cleanly
	req = httptest.NewRequest(http.MethodPost, "/api/bans/cleanup", bytes.NewBufferString(`{"mode":"auto_perm"}`))
	rec = httptest.NewRecorder()
	srv.handleCleanupBans(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("cleanup auto_perm failed: %d", rec.Code)
	}
	if srv.getIPBanState("198.51.100.10") != nil {
		t.Fatal("expected auto_perm cleanup to deactivate auto bans")
	}

	// Verify MaxActiveBans circuit breaker
	_, _ = srv.saveBanRule(BanRuleConfig{
		Enabled:            true,
		WindowMinutes:      60,
		ErrThreshold:       20,
		MinErrorRatePct:    50,
		Ignore499:          true,
		ProtectAdminIPs:    true,
		MaxActiveBans:      20,
		MaxAutoBansPerHour: 100,
	})
	for i := 1; i <= 20; i++ {
		ip := fmt.Sprintf("192.0.2.%d", i)
		if err := srv.applyBan(ctx, ip, "perm", "manual", "fill cap", "", 0, 0, 0); err != nil {
			t.Fatalf("fill cap %s: %v", ip, err)
		}
	}
	if err := srv.applyBan(ctx, "192.0.2.99", "temp", "manual", "over cap", "", 0, 0, 600); err == nil {
		t.Fatal("expected error when exceeding MaxActiveBans cap")
	}
}

func TestListBansGeoLookupAndSecurityHeaders(t *testing.T) {
	srv, _ := newTestServer(t)
	ctx := context.Background()

	// Manually ban an IP with zero agg_ip_hour history; handleListBans should resolve GeoIP via s.geo directly.
	if err := srv.applyBan(ctx, "192.0.2.81", "perm", "manual", "manual geo check", "", 0, 0, 0); err != nil {
		t.Fatalf("apply ban: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/bans", nil)
	rec := httptest.NewRecorder()
	srv.handleListBans(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("list bans status %d", rec.Code)
	}
	var resp struct {
		Items []struct {
			IP       string `json:"ip"`
			Location string `json:"location"`
			ISP      string `json:"isp"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode bans: %v", err)
	}
	if len(resp.Items) != 1 || resp.Items[0].Location == "" || resp.Items[0].Location == "未知" {
		t.Fatalf("expected geoip location resolved without agg_ip_hour rows, got %+v", resp.Items)
	}

	// Verify router adds security headers
	h := srv.Router(nil)
	sReq := httptest.NewRequest(http.MethodGet, "/api/auth/status", nil)
	sRec := httptest.NewRecorder()
	h.ServeHTTP(sRec, sReq)
	if sRec.Header().Get("X-Content-Type-Options") != "nosniff" || sRec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing security headers: %+v", sRec.Header())
	}
}
