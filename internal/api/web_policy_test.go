package api

import (
	"context"
	"nginx-pulse/internal/ingest"
	"testing"
	"time"
)

func TestWebPolicyIsolationAndRepeat(t *testing.T) {
	t.Setenv("PULSE_MCP_HOSTS", "bridge.example.test")
	s, store := newTestServer(t)
	rule := defaultBanRuleConfig()
	rule.Enabled = true
	ctx := context.Background()
	now := time.Now().Unix()
	pipe := ingest.NewPipeline(store)
	add := func(ip, host, uri string, status, n int, ts int64) {
		t.Helper()
		batch := make([]*ingest.ParsedLog, n)
		for i := range batch {
			batch[i] = &ingest.ParsedLog{Ts: ts, Host: host, RealIP: ip, URI: uri, Method: "POST", Status: status}
		}
		if err := pipe.FlushBatch(batch); err != nil {
			t.Fatal(err)
		}
	}
	const host = "web.example.test"
	const login = "198.51.100.6"
	add("198.51.100.1", "bridge.example.test", "/.env", 404, 120, now-10)
	add("198.51.100.2", host, "/api/mcp/login", 401, 8, now-10)
	add("198.51.100.3", host, "/mcp", 404, 120, now-10)
	add("198.51.100.4", host, "/login", 502, 120, now-10)
	add("198.51.100.5", host, "/.env", 404, 3, now-10)
	add(login, host, "/login", 401, 6, now-10)
	c, b, msg := s.evaluateRule(ctx, false, rule)
	if msg != "" || len(c) != 2 || len(b) != 2 || s.getIPBanState(login)["ban_type"] != "temp" || s.getIPBanState("198.51.100.5")["ban_type"] != "perm" {
		t.Fatalf("%+v %v %s", c, b, msg)
	}
	if _, err := store.DB.Exec("UPDATE ip_bans SET expires_at=? WHERE ip=?", now-3, login); err != nil {
		t.Fatal(err)
	}
	if s.expireTempBans(ctx) != 1 {
		t.Fatal("expiry")
	}
	if _, err := store.DB.Exec("UPDATE ip_bans SET updated_at=? WHERE ip=?", now-2, login); err != nil {
		t.Fatal(err)
	}
	if c, _, msg := s.evaluateRule(ctx, true, rule); len(c) != 0 || msg != "" {
		t.Fatalf("old events reused: %+v %s", c, msg)
	}
	add(login, host, "/login", 403, 6, now)
	if c, _, msg := s.evaluateRule(ctx, true, rule); len(c) != 1 || c[0].BanType != "perm" || msg != "" {
		t.Fatalf("repeat: %+v %s", c, msg)
	}
}
