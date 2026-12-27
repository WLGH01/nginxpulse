package db

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestSettingsCacheAndCleanupBanEvents(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	if store.DBPath != dbPath {
		t.Fatalf("expected DBPath %q, got %q", dbPath, store.DBPath)
	}

	if got := store.GetSetting("missing", "fallback"); got != "fallback" {
		t.Fatalf("expected fallback, got %q", got)
	}
	if err := store.SetSetting("k1", "v1"); err != nil {
		t.Fatalf("set setting: %v", err)
	}
	if got := store.GetSetting("k1", ""); got != "v1" {
		t.Fatalf("expected cached v1, got %q", got)
	}
	if err := store.SetSetting("k1", "v2"); err != nil {
		t.Fatalf("update setting: %v", err)
	}
	if got := store.GetSetting("k1", ""); got != "v2" {
		t.Fatalf("expected updated v2, got %q", got)
	}
	store.InvalidateSettingsCache()
	if got := store.GetSetting("k1", ""); got != "v2" {
		t.Fatalf("expected v2 from db after invalidate, got %q", got)
	}

	now := time.Now().Unix()
	oldTs := now - 100*86400
	_, err = store.DB.Exec(`INSERT INTO ban_events(ip, action, ban_type, source, reason, created_at) VALUES('192.0.2.31', 'ban_perm', 'perm', 'manual', 'old', ?)`, oldTs)
	if err != nil {
		t.Fatalf("insert old ban_event: %v", err)
	}
	_, err = store.DB.Exec(`INSERT INTO ban_events(ip, action, ban_type, source, reason, created_at) VALUES('192.0.2.32', 'ban_perm', 'perm', 'manual', 'recent', ?)`, now-60)
	if err != nil {
		t.Fatalf("insert recent ban_event: %v", err)
	}

	if err := store.Cleanup(context.Background(), 3, 200000, 90); err != nil {
		t.Fatalf("cleanup: %v", err)
	}

	var cnt int
	if err := store.DB.QueryRow(`SELECT COUNT(*) FROM ban_events`).Scan(&cnt); err != nil {
		t.Fatalf("count ban_events: %v", err)
	}
	if cnt != 1 {
		t.Fatalf("expected 1 remaining ban_event after cleanup, got %d", cnt)
	}
}
