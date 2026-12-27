package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"nginx-pulse/internal/ingest"
)

func TestAdjacentWindows(t *testing.T) {
	for _, rng := range []string{"1h", "6h", "24h", "7d", "30d", "90d"} {
		req := httptest.NewRequest("GET", "/api/overview?range="+rng, nil)
		for _, now := range []int64{1800000000, 1800000001, 1800003599} {
			w := windowAt(req, now)
			step := int64(3600)
			if w.UseMin {
				step = 60
			}
			if w.From%step != 0 || w.PrevTo+1 != w.From || w.PrevTo-w.PrevFrom+1 != w.Duration ||
				(w.To-w.From)/step+1 != w.Duration/step {
				t.Fatalf("bad %s window: %+v", rng, w)
			}
		}
	}
}

func TestHourlyReportEdgesAndDistinctVisitors(t *testing.T) {
	s, store := newTestServer(t)
	// 02:31 through 03:30:25. The preceding period ends within hour 02.
	w := windowAt(httptest.NewRequest("GET", "/api/overview?range=1h", nil), 3*3600+30*60+25)
	entry := func(ts int64, ip, host string) *ingest.ParsedLog {
		return &ingest.ParsedLog{Ts: ts, Host: host, RealIP: ip, Status: 404, BytesSent: 40, URI: "/sample"}
	}
	p := ingest.NewPipeline(store)
	if err := p.FlushBatch([]*ingest.ParsedLog{
		entry(w.PrevFrom-1, "192.0.2.10", "a.example"),
		entry(w.PrevFrom, "192.0.2.11", "a.example"),
		entry(w.PrevTo, "192.0.2.12", "a.example"),
		entry(w.From, "192.0.2.13", "a.example"),
		entry(w.To-10, "192.0.2.13", "a.example"),
		entry(w.To, "192.0.2.14", "a.example"),
		entry(w.To, "192.0.2.15", "b.example"),
	}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	cur := s.queryTotals(ctx, "agg_minute", w.From, w.To, "a.example", true)
	prev := s.queryTotals(ctx, "agg_minute", w.PrevFrom, w.PrevTo, "a.example", false)
	if cur.PV != 3 || cur.UV != 2 || prev.PV != 2 || prev.UV != 2 {
		t.Fatalf("incorrect visitors: current=%+v previous=%+v", cur, prev)
	}
	for _, tbl := range []hourlyTable{ipHour, geoHour, statusHour, clientHour, refererHour, uriHour} {
		var pv int
		err := store.DB.QueryRow("SELECT SUM(pv) FROM "+w.hourly(tbl)+" WHERE bucket BETWEEN ? AND ? AND host=?", w.From, w.To, "a.example").Scan(&pv)
		if err != nil || pv != 3 {
			t.Errorf("%s: pv=%d err=%v", tbl.name, pv, err)
		}
	}
	// Full hours remain available even when raw logs have been pruned.
	if _, err := store.DB.Exec("DELETE FROM access_logs"); err != nil {
		t.Fatal(err)
	}
	h := s.queryTotals(ctx, "agg_hour", 2*3600, 4*3600-1, "a.example", false)
	if h.PV != 4 || h.UV != 3 {
		t.Errorf("lost historical aggregates: %+v", h)
	}
}

func TestConfiguredDomainOptions(t *testing.T) {
	s, store := newTestServer(t)
	_, err := store.DB.Exec(`INSERT INTO domains(host,alias,auto_discovered,first_seen_at,last_seen_at)
		VALUES ('b.example','B',0,1,1), ('unknown.example','',1,1,1), ('a.example','',0,1,1)`)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/api/domains?options=1", nil)
	rec := httptest.NewRecorder()
	s.handleListDomains(rec, req)
	var result map[string][]map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	items := result["domains"]
	if len(result) != 1 || len(items) != 2 || len(items[0]) != 2 || items[0]["host"] != "a.example" || items[1]["alias"] != "B" {
		t.Fatal(rec.Body.String())
	}
}
