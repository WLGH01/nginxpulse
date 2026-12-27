package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"nginx-pulse/internal/auth"
	"nginx-pulse/internal/db"
	"nginx-pulse/internal/fail2ban"
	"nginx-pulse/internal/geoip"
	"nginx-pulse/internal/ingest"
)

// Keep GeoIP tests deterministic without shipping a location database.
type fixtureGeo struct{}

func (fixtureGeo) Lookup(ip string) geoip.Location {
	switch ip {
	case "192.0.2.81", "192.0.2.82":
		return geoip.Location{Country: "中国", Province: "广东", City: "广州市", ISP: "电信"}
	case "192.0.2.83":
		return geoip.Location{Country: "中国", Province: "广东", City: "深圳市", ISP: "移动"}
	}
	return geoip.Location{Country: "未知", Province: "未知", City: "未知", ISP: "未知"}
}

func TestParseAndMatchWhitelist(t *testing.T) {
	entries, err := parseWhitelistEntries([]string{
		" 192.0.2.33, 192.168.1.50/24\n192.0.2.33 ; 2001:db8::0:1 ; CLIENT.EXAMPLE ; geo:广东省/电信 ",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(entries) != 5 {
		t.Fatalf("expected 5 deduplicated entries, got %v", entries)
	}
	if entries[1] != "192.168.1.0/24" {
		t.Fatalf("expected normalized CIDR 192.168.1.0/24, got %s", entries[1])
	}
	if entries[2] != "2001:db8::1" {
		t.Fatalf("expected normalized IPv6 2001:db8::1, got %s", entries[2])
	}
	if entries[3] != "client.example" {
		t.Fatalf("expected lowercased domain client.example, got %s", entries[3])
	}
	if entries[4] != "geo:广东/电信" {
		t.Fatalf("expected normalized geo rule geo:广东/电信, got %s", entries[4])
	}

	geo := fixtureGeo{}

	wl := buildIPWhitelistWithContext(entries, map[string][]string{
		"client.example": {"203.0.113.55"},
	}, geo)
	if !wl.Match("192.0.2.33") {
		t.Fatal("expected exact IPv4 match")
	}
	if !wl.Match("::ffff:192.0.2.33") {
		t.Fatal("expected IPv4-mapped IPv6 match")
	}
	if !wl.Match("192.168.1.222") {
		t.Fatal("expected CIDR match")
	}
	if !wl.Match("2001:db8:0:0::1") {
		t.Fatal("expected normalized IPv6 match")
	}
	if !wl.Match("203.0.113.55") {
		t.Fatal("expected DDNS resolved IP match")
	}
	// 192.0.2.81 & 192.0.2.82 are matching IPs
	if !wl.Match("192.0.2.81") {
		t.Fatalf("expected matching IP 192.0.2.81 to match geo:广东/电信 (loc=%+v)", geo.Lookup("192.0.2.81"))
	}
	if !wl.Match("192.0.2.82") {
		t.Fatalf("expected matching IP 192.0.2.82 to match geo:广东/电信 (loc=%+v)", geo.Lookup("192.0.2.82"))
	}
	if wl.Match("192.0.2.35") {
		t.Fatal("did not expect 192.0.2.35 to match")
	}
	if wl.Match("192.0.2.83") {
		t.Fatalf("did not expect other ISP 192.0.2.83 to match whitelist (loc=%+v)", geo.Lookup("192.0.2.83"))
	}

	if _, err := parseWhitelistEntries([]string{"999.999.999.999"}); err == nil {
		t.Fatal("expected error for invalid IP 999.999.999.999")
	}
}

func newTestServer(t *testing.T) (*Server, *db.Store) {
	t.Helper()
	store, err := db.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	authMgr, err := auth.NewManager(store, "test-secret", false)
	if err != nil {
		t.Fatalf("auth manager: %v", err)
	}
	f2b := fail2ban.NewManager(true)
	geo := fixtureGeo{}
	srv := NewServer(context.Background(), store, authMgr, nil, nil, f2b, geo, true)
	return srv, store
}

func TestWhitelistFiltersErrorsButRecordsStatusCodes(t *testing.T) {
	srv, store := newTestServer(t)
	now := time.Now().Unix()

	// Seed logs:
	// - 10.20.30.40 (whitelisted exact IP): 1x 200, 3x 404, 1x 500
	// - 172.16.5.99 (whitelisted via CIDR 172.16.0.0/16): 2x 403
	// - 192.0.2.46 (attacker IP, not whitelisted): 1x 200, 4x 404, 1x 502
	pipe := ingest.NewPipeline(store)
	batch := []*ingest.ParsedLog{
		{Ts: now - 30, Host: "app.example.test", RealIP: "10.20.30.40", Method: "GET", URI: "/ok", Status: 200, RequestTime: 0.05},
		{Ts: now - 25, Host: "app.example.test", RealIP: "10.20.30.40", Method: "GET", URI: "/missing-1", Status: 404, RequestTime: 0.05},
		{Ts: now - 24, Host: "app.example.test", RealIP: "10.20.30.40", Method: "GET", URI: "/missing-2", Status: 404, RequestTime: 0.05},
		{Ts: now - 23, Host: "app.example.test", RealIP: "10.20.30.40", Method: "GET", URI: "/missing-3", Status: 404, RequestTime: 0.05},
		{Ts: now - 22, Host: "app.example.test", RealIP: "10.20.30.40", Method: "GET", URI: "/boom", Status: 500, RequestTime: 0.10},
		{Ts: now - 20, Host: "app.example.test", RealIP: "172.16.5.99", Method: "GET", URI: "/admin", Status: 403, RequestTime: 0.03},
		{Ts: now - 19, Host: "app.example.test", RealIP: "172.16.5.99", Method: "GET", URI: "/admin", Status: 403, RequestTime: 0.03},
		{Ts: now - 15, Host: "app.example.test", RealIP: "192.0.2.46", Method: "GET", URI: "/index.html", Status: 200, RequestTime: 0.02},
		{Ts: now - 10, Host: "app.example.test", RealIP: "192.0.2.46", Method: "GET", URI: "/.env", Status: 404, RequestTime: 0.02},
		{Ts: now - 9, Host: "app.example.test", RealIP: "192.0.2.46", Method: "GET", URI: "/.env", Status: 404, RequestTime: 0.02},
		{Ts: now - 8, Host: "app.example.test", RealIP: "192.0.2.46", Method: "GET", URI: "/wp-login.php", Status: 404, RequestTime: 0.02},
		{Ts: now - 7, Host: "app.example.test", RealIP: "192.0.2.46", Method: "GET", URI: "/wp-login.php", Status: 404, RequestTime: 0.02},
		{Ts: now - 6, Host: "app.example.test", RealIP: "192.0.2.46", Method: "GET", URI: "/badgw", Status: 502, RequestTime: 0.02},
	}
	if err := pipe.FlushBatch(batch); err != nil {
		t.Fatalf("flush batch: %v", err)
	}

	if _, err := srv.saveWhitelist([]string{"10.20.30.40", "172.16.0.0/16"}); err != nil {
		t.Fatalf("save whitelist: %v", err)
	}

	// 1. Overview: KPI status codes still include whitelisted IPs, alerts exclude them
	req := httptest.NewRequest(http.MethodGet, "/api/overview?range=24h", nil)
	rec := httptest.NewRecorder()
	srv.handleOverview(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("overview status %d", rec.Code)
	}
	var ov struct {
		KPI struct {
			PV   int64 `json:"pv"`
			S2xx int64 `json:"s2xx"`
			S4xx int64 `json:"s4xx"`
			S5xx int64 `json:"s5xx"`
		} `json:"kpi"`
		Alerts []struct {
			RealIP string `json:"real_ip"`
		} `json:"alerts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &ov); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if ov.KPI.PV != 13 || ov.KPI.S2xx != 2 || ov.KPI.S4xx != 9 || ov.KPI.S5xx != 2 {
		t.Fatalf("expected all status codes recorded in KPI, got %+v", ov.KPI)
	}
	if len(ov.Alerts) != 5 {
		t.Fatalf("expected 5 alerts from non-whitelisted IP, got %d", len(ov.Alerts))
	}
	for _, a := range ov.Alerts {
		if a.RealIP != "192.0.2.46" {
			t.Fatalf("unexpected whitelisted IP in alerts: %s", a.RealIP)
		}
	}

	// 2. Status analytics: codes still recorded, errors exclude whitelisted IPs unless include_whitelist=1
	req = httptest.NewRequest(http.MethodGet, "/api/status?range=24h", nil)
	rec = httptest.NewRecorder()
	srv.handleStatusAnalytics(rec, req)
	var st struct {
		Summary struct {
			S2xx int64 `json:"s2xx"`
			S4xx int64 `json:"s4xx"`
			S5xx int64 `json:"s5xx"`
		} `json:"summary"`
		Codes []struct {
			Status int   `json:"status"`
			PV     int64 `json:"pv"`
		} `json:"codes"`
		Errors []struct {
			RealIP string `json:"real_ip"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if st.Summary.S2xx != 2 || st.Summary.S4xx != 9 || st.Summary.S5xx != 2 {
		t.Fatalf("expected all status codes recorded in summary, got %+v", st.Summary)
	}
	codeMap := map[int]int64{}
	for _, c := range st.Codes {
		codeMap[c.Status] = c.PV
	}
	if codeMap[200] != 2 || codeMap[403] != 2 || codeMap[404] != 7 || codeMap[500] != 1 || codeMap[502] != 1 {
		t.Fatalf("expected exact status counts preserved, got %+v", codeMap)
	}
	for _, e := range st.Errors {
		if e.RealIP == "10.20.30.40" || e.RealIP == "172.16.5.99" {
			t.Fatalf("whitelisted IP %s should not appear in filtered status errors", e.RealIP)
		}
	}

	// With include_whitelist=1, whitelisted errors should be visible on demand
	req = httptest.NewRequest(http.MethodGet, "/api/status?range=24h&include_whitelist=1", nil)
	rec = httptest.NewRecorder()
	srv.handleStatusAnalytics(rec, req)
	var stInc struct {
		Errors []struct {
			RealIP string `json:"real_ip"`
		} `json:"errors"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &stInc)
	if len(stInc.Errors) <= len(st.Errors) {
		t.Fatalf("expected more error rows when include_whitelist=1 (filtered=%d, all=%d)", len(st.Errors), len(stInc.Errors))
	}

	// 3. GeoIP: top_pv_ips retains whitelisted IP with whitelisted=true; suspicious_ips excludes them
	req = httptest.NewRequest(http.MethodGet, "/api/geoip?range=24h", nil)
	rec = httptest.NewRecorder()
	srv.handleGeoIP(rec, req)
	var geo struct {
		TopPV []struct {
			IP          string `json:"ip"`
			Err4xx      int64  `json:"err_4xx"`
			Err5xx      int64  `json:"err_5xx"`
			Whitelisted bool   `json:"whitelisted"`
		} `json:"top_pv_ips"`
		Suspicious []struct {
			IP string `json:"ip"`
		} `json:"suspicious_ips"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &geo)
	var sawWL bool
	for _, row := range geo.TopPV {
		if row.IP == "10.20.30.40" {
			sawWL = true
			if !row.Whitelisted || row.Err4xx != 3 || row.Err5xx != 1 {
				t.Fatalf("expected whitelisted flag and status error counts preserved, got %+v", row)
			}
		}
	}
	if !sawWL {
		t.Fatal("expected whitelisted IP in top_pv_ips")
	}
	if len(geo.Suspicious) != 1 || geo.Suspicious[0].IP != "192.0.2.46" {
		t.Fatalf("expected only attacker IP in suspicious_ips, got %+v", geo.Suspicious)
	}

	// 4. IP detail: statuses recorded + whitelisted=true
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("ip", "10.20.30.40")
	req = httptest.NewRequest(http.MethodGet, "/api/ip/10.20.30.40?range=24h", nil).WithContext(context.WithValue(context.Background(), chi.RouteCtxKey, rctx))
	rec = httptest.NewRecorder()
	srv.handleIPDetail(rec, req)
	var ipDet struct {
		Whitelisted bool `json:"whitelisted"`
		Statuses    []struct {
			Status int   `json:"status"`
			Count  int64 `json:"count"`
		} `json:"statuses"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &ipDet)
	if !ipDet.Whitelisted || len(ipDet.Statuses) != 3 {
		t.Fatalf("expected whitelisted=true and 3 status codes recorded, got %+v", ipDet)
	}

	// 5. Domain detail: err_logs excludes whitelisted IPs
	dctx := chi.NewRouteContext()
	dctx.URLParams.Add("host", "app.example.test")
	req = httptest.NewRequest(http.MethodGet, "/api/domains/app.example.test/detail?range=24h", nil).WithContext(context.WithValue(context.Background(), chi.RouteCtxKey, dctx))
	rec = httptest.NewRecorder()
	srv.handleDomainDetail(rec, req)
	var domDet struct {
		ErrLogs []struct {
			RealIP string `json:"real_ip"`
		} `json:"err_logs"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &domDet)
	for _, el := range domDet.ErrLogs {
		if el.RealIP != "192.0.2.46" {
			t.Fatalf("unexpected whitelisted IP in domain err_logs: %s", el.RealIP)
		}
	}

	// 6. Fail2ban candidates exclude whitelisted IPs & ban rejects whitelisted IPs
	req = httptest.NewRequest(http.MethodGet, "/api/fail2ban/candidates", nil)
	rec = httptest.NewRecorder()
	srv.handleFail2banCandidates(rec, req)
	var f2bResp struct {
		Items []struct {
			IP string `json:"ip"`
		} `json:"items"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &f2bResp)
	if len(f2bResp.Items) != 1 || f2bResp.Items[0].IP != "192.0.2.46" {
		t.Fatalf("expected only non-whitelisted candidate, got %+v", f2bResp.Items)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/fail2ban/ban", bytes.NewBufferString(`{"jail":"npm-auth","ip":"172.16.5.99"}`))
	rec = httptest.NewRecorder()
	srv.handleFail2banBan(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when trying to ban whitelisted IP, got %d", rec.Code)
	}

	// 7. Whitelist add/remove endpoints
	req = httptest.NewRequest(http.MethodPost, "/api/whitelist/add", bytes.NewBufferString(`{"ip":"203.0.113.9"}`))
	rec = httptest.NewRecorder()
	srv.handleAddWhitelist(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("add whitelist status %d: %s", rec.Code, rec.Body.String())
	}
	if !srv.loadWhitelist().Match("203.0.113.9") {
		t.Fatal("expected 203.0.113.9 to be whitelisted after add")
	}

	req = httptest.NewRequest(http.MethodPost, "/api/whitelist/remove", bytes.NewBufferString(`{"ip":"203.0.113.9"}`))
	rec = httptest.NewRecorder()
	srv.handleRemoveWhitelist(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("remove whitelist status %d", rec.Code)
	}
	if srv.loadWhitelist().Match("203.0.113.9") {
		t.Fatal("expected 203.0.113.9 to be removed from whitelist")
	}

	// 8. GET /api/whitelist returns items and current_ip
	req = httptest.NewRequest(http.MethodGet, "/api/whitelist", nil)
	rec = httptest.NewRecorder()
	srv.handleGetWhitelist(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("get whitelist status %d", rec.Code)
	}
	var wlGet struct {
		Items []string `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &wlGet); err != nil || len(wlGet.Items) != 2 {
		t.Fatalf("expected 2 whitelist items from GET /api/whitelist, got %s", rec.Body.String())
	}
}
