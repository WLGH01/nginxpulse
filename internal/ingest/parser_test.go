package ingest

import (
	"path/filepath"
	"testing"

	"nginx-pulse/internal/db"
	"nginx-pulse/internal/geoip"
)

func TestExtractRealIP(t *testing.T) {
	ip, _ := ExtractRealIP("192.0.2.33", "192.0.2.34, 10.0.0.1", "127.0.0.1")
	if ip != "127.0.0.1" {
		t.Fatalf("expected Nginx peer, got %s", ip)
	}
	ip, _ = ExtractRealIP("-", "-", "203.0.113.5:54321")
	if ip != "203.0.113.5" {
		t.Fatalf("expected remote_addr 203.0.113.5, got %s", ip)
	}
}

func TestNormalizeURI(t *testing.T) {
	cases := map[string]string{
		"/":                                 "/",
		"/emby/Items/123456/Images/Primary": "/emby/Items/{id}/Images/Primary",
		"/api/v1/users/550e8400-e29b-41d4-a716-446655440000": "/api/v1/users/{id}",
		"/assets/index.js": "/assets/index.js",
	}
	for in, want := range cases {
		if got := NormalizeURI(in); got != want {
			t.Errorf("NormalizeURI(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDetectStream(t *testing.T) {
	if DetectStream(101, "/ws", 0, 0.1) != 1 {
		t.Error("expected 101 to be detected as stream")
	}
	if DetectStream(200, "/api/health", 1024, 0.02) != 0 {
		t.Error("expected normal API request not to be stream")
	}
	if DetectStream(200, "/download/file.iso", 10*1024*1024, 2.0) != 1 {
		t.Error("expected large transfer to be stream")
	}
}

func TestParseUA(t *testing.T) {
	osName, browser, device, isBot, botName := ParseUA("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36")
	if osName != "Windows" || browser != "Chrome" || device != "PC" || isBot != 0 || botName != "" {
		t.Fatalf("unexpected browser UA parse: %s %s %s %d %s", osName, browser, device, isBot, botName)
	}

	_, _, _, isBot, botName = ParseUA("curl/8.4.0")
	if isBot != 1 || botName != "curl" {
		t.Fatalf("expected curl bot, got isBot=%d botName=%s", isBot, botName)
	}
}

func TestPipelineFlushBatchPreAggregation(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	geo := geoip.New("")
	p := NewPipeline(store)

	line1 := []byte(`{"time":"2026-12-06T10:00:05+08:00","remote_addr":"192.0.2.35","host":"app.example.test","method":"GET","uri":"/api/items/12345","status":200,"bytes_sent":1000,"request_length":200,"request_time":0.05,"upstream_time":"0.02","protocol":"HTTP/2.0","user_agent":"Mozilla/5.0 (Windows NT 10.0) Chrome/120.0.0.0"}`)
	line2 := []byte(`{"time":"2026-12-06T10:00:15+08:00","remote_addr":"192.0.2.35","host":"app.example.test","method":"GET","uri":"/api/items/67890","status":200,"bytes_sent":2000,"request_length":300,"request_time":0.15,"upstream_time":"0.05","protocol":"HTTP/2.0","user_agent":"Mozilla/5.0 (Windows NT 10.0) Chrome/120.0.0.0"}`)

	l1, err := ParseLine(line1, geo)
	if err != nil {
		t.Fatalf("parse line1: %v", err)
	}
	l2, err := ParseLine(line2, geo)
	if err != nil {
		t.Fatalf("parse line2: %v", err)
	}

	if err := p.FlushBatch([]*ParsedLog{l1, l2}); err != nil {
		t.Fatalf("flush batch: %v", err)
	}

	var pv, uv, bytesSent int64
	if err := store.DB.QueryRow(`SELECT pv, uv, bytes_sent FROM agg_minute WHERE host = 'app.example.test'`).Scan(&pv, &uv, &bytesSent); err != nil {
		t.Fatalf("query agg_minute: %v", err)
	}
	if pv != 2 || uv != 1 || bytesSent != 3000 {
		t.Fatalf("unexpected agg_minute: pv=%d uv=%d bytes=%d", pv, uv, bytesSent)
	}

	var uriPV int64
	if err := store.DB.QueryRow(`SELECT pv FROM agg_uri_hour WHERE host = 'app.example.test' AND uri = '/api/items/{id}'`).Scan(&uriPV); err != nil {
		t.Fatalf("query agg_uri_hour: %v", err)
	}
	if uriPV != 2 {
		t.Fatalf("expected normalized uri pv=2, got %d", uriPV)
	}
}

func TestUVOutOfOrderAndRestart(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	a := &ParsedLog{Ts: 3660, Host: "a.example", RealIP: "192.0.2.31"}
	late := &ParsedLog{Ts: 3600, Host: "a.example", RealIP: "192.0.2.32"}
	other := &ParsedLog{Ts: 3660, Host: "b.example", RealIP: "192.0.2.31"}
	p := NewPipeline(store)
	if err := p.FlushBatch([]*ParsedLog{a, late, a, other}); err != nil {
		t.Fatal(err)
	}
	if err := NewPipeline(store).FlushBatch([]*ParsedLog{a, late}); err != nil {
		t.Fatal(err)
	}
	for query, want := range map[string]int{
		"SELECT uv FROM agg_minute WHERE bucket=3660 AND host='a.example'": 1,
		"SELECT uv FROM agg_minute WHERE bucket=3600 AND host='a.example'": 1,
		"SELECT uv FROM agg_hour WHERE host='a.example'":                   2,
		"SELECT uv FROM agg_hour WHERE host='b.example'":                   1,
		"SELECT pv FROM agg_hour WHERE host='a.example'":                   5,
	} {
		var n int
		if err := store.DB.QueryRow(query).Scan(&n); err != nil || n != want {
			t.Errorf("%s: got %d want %d, error %v", query, n, want, err)
		}
	}
}
