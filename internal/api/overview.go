package api

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"sort"
	"time"

	"nginx-pulse/internal/auth"
)

type aggTotals struct {
	PV           int64
	UV           int64
	BytesSent    int64
	ReqLen       int64
	S2xx         int64
	S3xx         int64
	S4xx         int64
	S5xx         int64
	ReqTimeSum   float64
	UpTimeSum    float64
	UpCount      int64
	StreamPV     int64
	ShortPV      int64
	ShortReqSum  float64
	ActiveDomain int64
}

func (s *Server) queryTotals(ctx context.Context, table string, from, to int64, host string, live bool) aggTotals {
	var t aggTotals
	where := "WHERE bucket >= ? AND bucket <= ?"
	args := []any{from, to}
	if host != "" {
		where += " AND host = ?"
		args = append(args, host)
	}
	q := fmt.Sprintf(`
		SELECT COALESCE(SUM(pv),0), COALESCE(SUM(uv),0), COALESCE(SUM(bytes_sent),0),
		       COALESCE(SUM(request_length),0), COALESCE(SUM(s_2xx),0), COALESCE(SUM(s_3xx),0),
		       COALESCE(SUM(s_4xx),0), COALESCE(SUM(s_5xx),0), COALESCE(SUM(req_time_sum),0),
		       COALESCE(SUM(up_time_sum),0), COALESCE(SUM(up_count),0),
		       COALESCE(SUM(stream_pv),0), COALESCE(SUM(short_pv),0), COALESCE(SUM(short_req_sum),0),
		       COUNT(DISTINCT host)
		FROM %s %s`, table, where)
	_ = s.store.DB.QueryRowContext(ctx, q, args...).Scan(
		&t.PV, &t.UV, &t.BytesSent, &t.ReqLen,
		&t.S2xx, &t.S3xx, &t.S4xx, &t.S5xx,
		&t.ReqTimeSum, &t.UpTimeSum, &t.UpCount,
		&t.StreamPV, &t.ShortPV, &t.ShortReqSum, &t.ActiveDomain,
	)

	if t.PV == 0 {
		return t
	}
	// Count a visitor only once, including across the partial hour boundaries.
	var distinctIP int64
	ipQuery := "SELECT COUNT(DISTINCT real_ip) FROM " + ipHour.source(from, to, live) + " " + where
	if err := s.store.DB.QueryRowContext(ctx, ipQuery, args...).Scan(&distinctIP); err == nil && distinctIP > 0 {
		t.UV = distinctIP
	}
	return t
}

func pctDelta(cur, prev float64) float64 {
	if prev == 0 {
		if cur == 0 {
			return 0
		}
		return 100
	}
	return math.Round(((cur-prev)/prev)*1000) / 10
}

func (s *Server) queryPercentiles(ctx context.Context, from, to int64, host string) (p50, p95, p99 float64) {
	where := "WHERE ts >= ? AND ts <= ? AND is_stream = 0"
	args := []any{from, to}
	if host != "" {
		where += " AND host = ?"
		args = append(args, host)
	}
	// Sample up to 4000 recent points in window for fast bounded-memory percentile calculation
	rows, err := s.store.DB.QueryContext(ctx, `SELECT request_time FROM access_logs `+where+` ORDER BY ts DESC LIMIT 4000`, args...)
	if err != nil {
		return 0, 0, 0
	}
	defer rows.Close()
	vals := make([]float64, 0, 256)
	for rows.Next() {
		var v float64
		if rows.Scan(&v) == nil {
			vals = append(vals, v)
		}
	}
	if len(vals) == 0 {
		return 0, 0, 0
	}
	sort.Float64s(vals)
	pick := func(q float64) float64 {
		idx := int(math.Ceil(q*float64(len(vals)))) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(vals) {
			idx = len(vals) - 1
		}
		return math.Round(vals[idx]*10000) / 10 // ms
	}
	return pick(0.50), pick(0.95), pick(0.99)
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	win := parseWindow(r)
	table := "agg_hour"
	stepSec := int64(3600)
	if win.UseMin {
		table = "agg_minute"
		stepSec = 60
	}

	cur := s.queryTotals(r.Context(), table, win.From, win.To, win.Host, true)
	prev := s.queryTotals(r.Context(), table, win.PrevFrom, win.PrevTo, win.Host, false)
	_, p95Ms, _ := s.queryPercentiles(r.Context(), win.From, win.To, win.Host)

	avgMs := 0.0
	if cur.ShortPV > 0 {
		avgMs = math.Round((cur.ShortReqSum/float64(cur.ShortPV))*10000) / 10
	} else if cur.PV > 0 {
		avgMs = math.Round((cur.ReqTimeSum/float64(cur.PV))*10000) / 10
	}
	prevAvgMs := 0.0
	if prev.ShortPV > 0 {
		prevAvgMs = math.Round((prev.ShortReqSum/float64(prev.ShortPV))*10000) / 10
	} else if prev.PV > 0 {
		prevAvgMs = math.Round((prev.ReqTimeSum/float64(prev.PV))*10000) / 10
	}
	errRate := 0.0
	if cur.PV > 0 {
		// Emphasize genuine 5xx + non-stream 4xx; keep metric calm for FRP/media traffic
		errRate = math.Round((float64(cur.S5xx)/float64(cur.PV))*1000) / 10
	}
	err4xx5xxRate := 0.0
	if cur.PV > 0 {
		err4xx5xxRate = math.Round((float64(cur.S4xx+cur.S5xx)/float64(cur.PV))*1000) / 10
	}
	prevErrRate := 0.0
	if prev.PV > 0 {
		prevErrRate = math.Round((float64(prev.S5xx)/float64(prev.PV))*1000) / 10
	}

	// Time series
	where := "WHERE bucket >= ? AND bucket <= ?"
	args := []any{win.From, win.To}
	if win.Host != "" {
		where += " AND host = ?"
		args = append(args, win.Host)
	}
	qSeries := fmt.Sprintf(`
		SELECT bucket, SUM(pv), SUM(uv), SUM(bytes_sent), SUM(request_length),
		       SUM(s_2xx), SUM(s_3xx), SUM(s_4xx), SUM(s_5xx),
		       SUM(req_time_sum), SUM(short_pv), SUM(short_req_sum), SUM(up_time_sum), SUM(up_count)
		FROM %s %s GROUP BY bucket ORDER BY bucket ASC`, table, where)

	type seriesPoint struct {
		Ts          int64   `json:"ts"`
		PV          int64   `json:"pv"`
		UV          int64   `json:"uv"`
		BytesSent   int64   `json:"bytes_sent"`
		ReqLen      int64   `json:"request_length"`
		BandwidthKB float64 `json:"bandwidth_kb"`
		S2xx        int64   `json:"s2xx"`
		S3xx        int64   `json:"s3xx"`
		S4xx        int64   `json:"s4xx"`
		S5xx        int64   `json:"s5xx"`
		AvgMs       float64 `json:"avg_ms"`
		UpMs        float64 `json:"up_ms"`
	}

	rows, err := s.store.DB.QueryContext(r.Context(), qSeries, args...)
	series := make([]seriesPoint, 0, 120)
	var peakBW, curBW float64
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var pt seriesPoint
			var rSum, sSum, uSum float64
			var sPV, uCnt int64
			if rows.Scan(&pt.Ts, &pt.PV, &pt.UV, &pt.BytesSent, &pt.ReqLen, &pt.S2xx, &pt.S3xx, &pt.S4xx, &pt.S5xx, &rSum, &sPV, &sSum, &uSum, &uCnt) == nil {
				pt.BandwidthKB = math.Round((float64(pt.BytesSent)/float64(stepSec)/1024.0)*100) / 100
				if pt.BandwidthKB > peakBW {
					peakBW = pt.BandwidthKB
				}
				if pt.Ts == win.To-win.To%stepSec {
					curBW = pt.BandwidthKB
				}
				if sPV > 0 {
					pt.AvgMs = math.Round((sSum/float64(sPV))*10000) / 10
				} else if pt.PV > 0 {
					pt.AvgMs = math.Round((rSum/float64(pt.PV))*10000) / 10
				}
				if uCnt > 0 {
					pt.UpMs = math.Round((uSum/float64(uCnt))*10000) / 10
				}
				series = append(series, pt)
			}
		}
	}

	// Top domains in window
	type domainSummary struct {
		Host      string  `json:"host"`
		Alias     string  `json:"alias"`
		PV        int64   `json:"pv"`
		BytesSent int64   `json:"bytes_sent"`
		S2xx      int64   `json:"s2xx"`
		S3xx      int64   `json:"s3xx"`
		S4xx      int64   `json:"s4xx"`
		S5xx      int64   `json:"s5xx"`
		AvgMs     float64 `json:"avg_ms"`
	}
	topDomains := make([]domainSummary, 0, 8)
	dRows, err := s.store.DB.QueryContext(r.Context(), fmt.Sprintf(`
		SELECT a.host, COALESCE(d.alias,''), SUM(a.pv), SUM(a.bytes_sent),
		       SUM(a.s_2xx), SUM(a.s_3xx), SUM(a.s_4xx), SUM(a.s_5xx),
		       CASE WHEN SUM(a.short_pv)>0 THEN ROUND((SUM(a.short_req_sum)/SUM(a.short_pv))*1000, 1)
		            WHEN SUM(a.pv)>0 THEN ROUND((SUM(a.req_time_sum)/SUM(a.pv))*1000, 1) ELSE 0 END
		FROM %s a LEFT JOIN domains d ON a.host = d.host
		WHERE a.bucket >= ? AND a.bucket <= ?
		GROUP BY a.host ORDER BY SUM(a.pv) DESC LIMIT 8`, table), win.From, win.To)
	if err == nil {
		defer dRows.Close()
		for dRows.Next() {
			var ds domainSummary
			if dRows.Scan(&ds.Host, &ds.Alias, &ds.PV, &ds.BytesSent, &ds.S2xx, &ds.S3xx, &ds.S4xx, &ds.S5xx, &ds.AvgMs) == nil {
				topDomains = append(topDomains, ds)
			}
		}
	}

	// Recent errors or slow requests (excluding whitelisted IPs while keeping status code metrics intact)
	wl := s.loadWhitelist()
	type alertRow struct {
		Ts        int64   `json:"ts"`
		Host      string  `json:"host"`
		Method    string  `json:"method"`
		URI       string  `json:"uri"`
		Status    int     `json:"status"`
		RealIP    string  `json:"real_ip"`
		Location  string  `json:"location"`
		RequestMs float64 `json:"request_ms"`
	}
	alerts := make([]alertRow, 0, 10)
	aWhere := "WHERE ts BETWEEN ? AND ? AND is_stream = 0 AND ((status >= 400 AND status != 499) OR request_time >= 1.5)"
	aArgs := []any{win.From, win.To}
	if win.Host != "" {
		aWhere += " AND host = ?"
		aArgs = append(aArgs, win.Host)
	}
	if notInSQL, notInArgs := wl.NotInClause("real_ip"); notInSQL != "" {
		aWhere += notInSQL
		aArgs = append(aArgs, notInArgs...)
	}
	alertLimit := 10
	if wl.HasCIDR() {
		alertLimit = 200
	}
	aRows, err := s.store.DB.QueryContext(r.Context(), fmt.Sprintf(`
		SELECT ts, host, method, uri, status, real_ip, country, province, city, request_time
		FROM access_logs %s ORDER BY ts DESC LIMIT %d`, aWhere, alertLimit), aArgs...)
	if err == nil {
		for aRows.Next() {
			var ar alertRow
			var c, p, ci string
			var rt float64
			if aRows.Scan(&ar.Ts, &ar.Host, &ar.Method, &ar.URI, &ar.Status, &ar.RealIP, &c, &p, &ci, &rt) == nil {
				if wl.Match(ar.RealIP) {
					continue
				}
				ar.Location = formatLoc(c, p, ci)
				ar.RequestMs = math.Round(rt*10000) / 10
				alerts = append(alerts, ar)
				if len(alerts) >= 10 {
					break
				}
			}
		}
		aRows.Close()
	}

	now := time.Now()
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).Unix()
	var enabled, total, due, banned, today int
	err = s.store.DB.QueryRowContext(r.Context(), `SELECT
 (SELECT COUNT(*) FROM proxy_hosts WHERE enabled=1),
 (SELECT COUNT(*) FROM proxy_hosts),
 (SELECT COUNT(*) FROM certificates WHERE expires_at>0 AND expires_at<=?),
 (SELECT COUNT(*) FROM ip_bans WHERE active=1 AND (expires_at=0 OR expires_at>?)),
 (SELECT COUNT(*) FROM ban_events WHERE created_at>=? AND action IN ('auto_temp','auto_perm','ban_temp','ban_perm'))`, now.Add(14*24*time.Hour).Unix(), now.Unix(), midnight).Scan(&enabled, &total, &due, &banned, &today)
	ip := auth.ClientIP(r)
	var summary map[string]any
	if err == nil {
		summary = map[string]any{"enabled": enabled, "total": total, "due": due, "banned": banned, "today": today, "ip": ip, "trusted": wl.Match(ip)}
	}
	recent := make([]map[string]any, 0, 4)
	if rows, err := s.store.DB.QueryContext(r.Context(), "SELECT ip,action,created_at FROM ban_events ORDER BY id DESC LIMIT 4"); err == nil {
		for rows.Next() {
			var target, action string
			var ts int64
			if rows.Scan(&target, &action, &ts) == nil {
				recent = append(recent, map[string]any{"ip": target, "action": action, "ts": ts})
			}
		}
		rows.Close()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"system": summary, "security_events": recent,
		"kpi": map[string]any{
			"pv":               cur.PV,
			"pv_delta":         pctDelta(float64(cur.PV), float64(prev.PV)),
			"uv":               cur.UV,
			"uv_delta":         pctDelta(float64(cur.UV), float64(prev.UV)),
			"active_domains":   cur.ActiveDomain,
			"bytes_sent":       cur.BytesSent,
			"bytes_delta":      pctDelta(float64(cur.BytesSent), float64(prev.BytesSent)),
			"request_length":   cur.ReqLen,
			"current_bw_kb":    curBW,
			"peak_bw_kb":       peakBW,
			"avg_ms":           avgMs,
			"avg_ms_delta":     pctDelta(avgMs, prevAvgMs),
			"p95_ms":           p95Ms,
			"stream_pv":        cur.StreamPV,
			"error_rate":       errRate,
			"err_4xx5xx_rate":  err4xx5xxRate,
			"error_rate_delta": math.Round((errRate-prevErrRate)*10) / 10,
			"s2xx":             cur.S2xx,
			"s3xx":             cur.S3xx,
			"s4xx":             cur.S4xx,
			"s5xx":             cur.S5xx,
		},
		"series":          series,
		"top_domains":     topDomains,
		"alerts":          alerts,
		"whitelist_count": len(wl.raw),
	})
}

func formatLoc(country, province, city string) string {
	if country == "中国" {
		if province != "" && province != "未知" && city != "" && city != "未知" && province != city {
			return province + " " + city
		}
		if province != "" && province != "未知" {
			return province
		}
		return "中国"
	}
	if country == "" || country == "未知" {
		return "未知"
	}
	if city != "" && city != "未知" && city != country {
		return country + " " + city
	}
	return country
}
