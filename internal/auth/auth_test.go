package auth

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"nginx-pulse/internal/db"
)

func TestClientIPTrustedVsUntrusted(t *testing.T) {
	// Direct public client: must NOT trust spoofed X-Forwarded-For / CF-Connecting-IP
	reqPublic := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	reqPublic.RemoteAddr = "198.51.100.10:45678"
	reqPublic.Header.Set("CF-Connecting-IP", "192.0.2.31")
	reqPublic.Header.Set("X-Forwarded-For", "192.0.2.32")
	if got := ClientIP(reqPublic); got != "198.51.100.10" {
		t.Fatalf("expected direct public IP 198.51.100.10, got %s", got)
	}

	// Behind local reverse proxy (127.0.0.1): trust the address set by Nginx
	reqProxy := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	reqProxy.RemoteAddr = "127.0.0.1:54321"
	reqProxy.Header.Set("CF-Connecting-IP", "192.0.2.31")
	reqProxy.Header.Set("X-Real-IP", "203.0.113.9")
	if got := ClientIP(reqProxy); got != "203.0.113.9" {
		t.Fatalf("expected proxied IP 203.0.113.9, got %s", got)
	}
}

func TestVerifyRequestCacheAndRevocation(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	mgr, err := NewManager(store, "test-secret-123456", false)
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	if err := mgr.CreateAdmin("admin", "secret123"); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	tok, u, _, err := mgr.Authenticate("127.0.0.1", "test-ua", "admin", "secret123", false)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	req.AddCookie(&http.Cookie{Name: CookieName, Value: tok})

	// First verify populates cache; second hits cache
	if _, err := mgr.VerifyRequest(req); err != nil {
		t.Fatalf("first verify failed: %v", err)
	}
	if _, err := mgr.VerifyRequest(req); err != nil {
		t.Fatalf("cached verify failed: %v", err)
	}

	// Updating credentials increments token_version and invalidates cache
	if err := mgr.UpdateCredentials(u.ID, "secret123", "admin", "newpass456"); err != nil {
		t.Fatalf("update credentials: %v", err)
	}
	if _, err := mgr.VerifyRequest(req); err == nil {
		t.Fatal("expected old token to be rejected after credential update")
	}
}
