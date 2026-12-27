package fail2ban

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestFormatLogPath(t *testing.T) {
	got := formatLogPath("/var/log/nginx/pulse_access.log /var/log/nginx/pulse_blocked.log")
	want := "/var/log/nginx/pulse_access.log\n          /var/log/nginx/pulse_blocked.log"
	if got != want {
		t.Fatalf("formatLogPath space-separated:\ngot:  %q\nwant: %q", got, want)
	}

	gotOpt := formatLogPath("/var/log/nginx/a.log tail\n/var/log/nginx/b.log")
	wantOpt := "/var/log/nginx/a.log tail\n          /var/log/nginx/b.log"
	if gotOpt != wantOpt {
		t.Fatalf("formatLogPath with tail option:\ngot:  %q\nwant: %q", gotOpt, wantOpt)
	}
}

func TestDetectJailFilter(t *testing.T) {
	dir := t.TempDir()
	conf := "[npm-auth]\nenabled = true\nfilter = pulse-web\n"
	if err := os.WriteFile(filepath.Join(dir, "npm-auth.conf"), []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	m := &Manager{JailDir: dir}
	if got := m.detectJailFilter("npm-auth"); got != "pulse-web" {
		t.Fatalf("expected filter pulse-web, got %q", got)
	}
}

func TestUpdateJailParamsRejectsNewlineInjection(t *testing.T) {
	m := NewManager(true)
	err := m.UpdateJailParams(context.Background(), JailConfig{
		Name:     "npm-auth",
		FindTime: "10m\naction = evil",
	})
	if err == nil {
		t.Fatal("expected error when jail parameter contains newline")
	}
}
