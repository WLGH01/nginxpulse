package api

import (
	"fmt"
	"math"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
)

func (s *Server) handleGeoIP(w http.ResponseWriter, r *http.Request) {
	win := parseWindow(r)
	where := "WHERE bucket >= ? AND bucket <= ?"
	args := []any{win.From, win.To}
	if win.Host != "" {
		where += " AND host = ?"
		args = append(args, win.Host)
	}

	type kv struct {
		Name      string `json:"name"`
		PV        int64  `json:"pv"`
		BytesSent int64  `json:"bytes_sent"`
	}

	queryKV := func(col string, extraWhere string, limit int) []kv {
		res := make([]kv, 0, limit)
		q := fmt.Sprintf(`SELECT %s, SUM(pv), SUM(bytes_sent) FROM `+win.hourly(geoHour)+` %s %s GROUP BY %s ORDER BY SUM(pv) DESC LIMIT %d`,
			col, where, extraWhere, col, limit)
		rows, err := s.store.DB.QueryContext(r.Context(), q, args...)
		if err != nil {
			return res
		}
		defer rows.Close()
		for rows.Next() {
			var item kv
			if rows.Scan(&item.Name, &item.PV, &item.BytesSent) == nil {
				res = append(res, item)
			}
		}
		return res
	}

	countries := queryKV("country", "", 30)
	provinces := queryKV("province", "AND country = '中国' AND province != '未知'", 34)
	cities := queryKV("city", "AND city != '未知'", 15)
	isps := queryKV("isp", "", 12)

	wl := s.loadWhitelist()

	type ipRank struct {
		IP          string `json:"ip"`
		Country     string `json:"country"`
		Province    string `json:"province"`
		City        string `json:"city"`
		Location    string `json:"location"`
		ISP         string `json:"isp"`
		PV          int64  `json:"pv"`
		BytesSent   int64  `json:"bytes_sent"`
		Err4xx      int64  `json:"err_4xx"`
		Err5xx      int64  `json:"err_5xx"`
		Suspicious  int64  `json:"suspicious"`
		Whitelisted bool   `json:"whitelisted"`
	}

	queryIPs := func(orderBy, extra string, excludeWL bool) []ipRank {
		res := make([]ipRank, 0, 100)
		qWhere := where
		qArgs := append([]any(nil), args...)
		limit := 200
		if excludeWL {
			if notInSQL, notInArgs := wl.NotInClause("real_ip"); notInSQL != "" {
				qWhere += notInSQL
				qArgs = append(qArgs, notInArgs...)
			}
			if wl.HasCIDR() {
				limit = 1000
			}
		}
		q := fmt.Sprintf(`
			SELECT real_ip, MAX(country), MAX(province), MAX(city), MAX(isp),
			       SUM(pv), SUM(bytes_sent), SUM(err_4xx), SUM(err_5xx), SUM(suspicious)
			FROM `+win.hourly(ipHour)+` %s %s
			GROUP BY real_ip ORDER BY %s DESC LIMIT %d`, qWhere, extra, orderBy, limit)
		rows, err := s.store.DB.QueryContext(r.Context(), q, qArgs...)
		if err != nil {
			return res
		}
		defer rows.Close()
		for rows.Next() {
			var it ipRank
			if rows.Scan(&it.IP, &it.Country, &it.Province, &it.City, &it.ISP, &it.PV, &it.BytesSent, &it.Err4xx, &it.Err5xx, &it.Suspicious) == nil {
				it.Whitelisted = wl.Match(it.IP)
				if excludeWL && it.Whitelisted {
					continue
				}
				it.Location = formatLoc(it.Country, it.Province, it.City)
				res = append(res, it)
				if len(res) >= 200 {
					break
				}
			}
		}
		return res
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"countries":       countries,
		"provinces":       provinces,
		"cities":          cities,
		"isps":            isps,
		"top_pv_ips":      queryIPs("SUM(pv)", "", false),
		"top_traffic_ips": queryIPs("SUM(bytes_sent)", "", false),
		"suspicious_ips":  queryIPs("SUM(suspicious)", "AND suspicious > 0", true),
	})
}

func (s *Server) handleIPDetail(w http.ResponseWriter, r *http.Request) {
	ip := chi.URLParam(r, "ip")
	win := parseWindow(r)

	var country, province, city, isp string
	var totalPV, totalBytes, err4, err5, susp int64
	_ = s.store.DB.QueryRowContext(r.Context(), `
		SELECT COALESCE(MAX(country),'未知'), COALESCE(MAX(province),'未知'), COALESCE(MAX(city),'未知'), COALESCE(MAX(isp),'未知'),
		       COALESCE(SUM(pv),0), COALESCE(SUM(bytes_sent),0), COALESCE(SUM(err_4xx),0), COALESCE(SUM(err_5xx),0), COALESCE(SUM(suspicious),0)
		FROM `+win.hourly(ipHour)+` WHERE real_ip = ? AND bucket BETWEEN ? AND ?`, ip, win.From, win.To).Scan(
		&country, &province, &city, &isp, &totalPV, &totalBytes, &err4, &err5, &susp,
	)

	type hostHit struct {
		Host      string `json:"host"`
		PV        int64  `json:"pv"`
		BytesSent int64  `json:"bytes_sent"`
	}
	hosts := make([]hostHit, 0, 10)
	hRows, err := s.store.DB.QueryContext(r.Context(), `
		SELECT host, SUM(pv), SUM(bytes_sent) FROM `+win.hourly(ipHour)+`
		WHERE real_ip = ? AND bucket BETWEEN ? AND ? GROUP BY host ORDER BY SUM(pv) DESC`, ip, win.From, win.To)
	if err == nil {
		defer hRows.Close()
		for hRows.Next() {
			var hh hostHit
			if hRows.Scan(&hh.Host, &hh.PV, &hh.BytesSent) == nil {
				hosts = append(hosts, hh)
			}
		}
	}

	type statusHit struct {
		Status int   `json:"status"`
		Count  int64 `json:"count"`
	}
	statuses := make([]statusHit, 0, 8)
	stRows, err := s.store.DB.QueryContext(r.Context(), `
		SELECT status, COUNT(*) FROM access_logs
		WHERE real_ip = ? AND ts BETWEEN ? AND ? GROUP BY status ORDER BY COUNT(*) DESC`, ip, win.From, win.To)
	if err == nil {
		defer stRows.Close()
		for stRows.Next() {
			var sh statusHit
			if stRows.Scan(&sh.Status, &sh.Count) == nil {
				statuses = append(statuses, sh)
			}
		}
	}

	type reqRow struct {
		Ts         int64   `json:"ts"`
		Host       string  `json:"host"`
		Method     string  `json:"method"`
		URI        string  `json:"uri"`
		Status     int     `json:"status"`
		BytesSent  int64   `json:"bytes_sent"`
		RequestMs  float64 `json:"request_ms"`
		ProxyChain string  `json:"proxy_chain"`
		UserAgent  string  `json:"user_agent"`
	}
	recent := make([]reqRow, 0, 50)
	rRows, err := s.store.DB.QueryContext(r.Context(), `
		SELECT ts, host, method, uri, status, bytes_sent, request_time, proxy_chain, user_agent
		FROM access_logs WHERE real_ip = ? AND ts BETWEEN ? AND ? ORDER BY ts DESC LIMIT 50`, ip, win.From, win.To)
	if err == nil {
		defer rRows.Close()
		for rRows.Next() {
			var rr reqRow
			var rt float64
			if rRows.Scan(&rr.Ts, &rr.Host, &rr.Method, &rr.URI, &rr.Status, &rr.BytesSent, &rt, &rr.ProxyChain, &rr.UserAgent) == nil {
				rr.RequestMs = math.Round(rt*10000) / 10
				recent = append(recent, rr)
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ip":          ip,
		"whitelisted": s.loadWhitelist().Match(ip),
		"ban":         s.getIPBanState(ip),
		"country":     country,
		"province":    province,
		"city":        city,
		"location":    formatLoc(country, province, city),
		"isp":         isp,
		"pv":          totalPV,
		"bytes_sent":  totalBytes,
		"err_4xx":     err4,
		"err_5xx":     err5,
		"suspicious":  susp,
		"hosts":       hosts,
		"statuses":    statuses,
		"recent":      recent,
	})
}

func (s *Server) handleStatusAnalytics(w http.ResponseWriter, r *http.Request) {
	win := parseWindow(r)
	table := "agg_hour"
	if win.UseMin {
		table = "agg_minute"
	}

	where := "WHERE bucket >= ? AND bucket <= ?"
	args := []any{win.From, win.To}
	if win.Host != "" {
		where += " AND host = ?"
		args = append(args, win.Host)
	}

	// Stacked trend
	type stPt struct {
		Ts   int64 `json:"ts"`
		S2xx int64 `json:"s2xx"`
		S3xx int64 `json:"s3xx"`
		S4xx int64 `json:"s4xx"`
		S5xx int64 `json:"s5xx"`
	}
	trend := make([]stPt, 0, 120)
	var sum2, sum3, sum4, sum5 int64
	rows, err := s.store.DB.QueryContext(r.Context(), fmt.Sprintf(`
		SELECT bucket, SUM(s_2xx), SUM(s_3xx), SUM(s_4xx), SUM(s_5xx)
		FROM %s %s GROUP BY bucket ORDER BY bucket ASC`, table, where), args...)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var pt stPt
			if rows.Scan(&pt.Ts, &pt.S2xx, &pt.S3xx, &pt.S4xx, &pt.S5xx) == nil {
				sum2 += pt.S2xx
				sum3 += pt.S3xx
				sum4 += pt.S4xx
				sum5 += pt.S5xx
				trend = append(trend, pt)
			}
		}
	}

	// Exact status codes breakdown
	type codeItem struct {
		Status int   `json:"status"`
		PV     int64 `json:"pv"`
	}
	codes := make([]codeItem, 0, 20)
	hWhere := "WHERE bucket >= ? AND bucket <= ?"
	hArgs := []any{win.From, win.To}
	if win.Host != "" {
		hWhere += " AND host = ?"
		hArgs = append(hArgs, win.Host)
	}
	cRows, err := s.store.DB.QueryContext(r.Context(), `SELECT status, SUM(pv) FROM `+win.hourly(statusHour)+` `+hWhere+` GROUP BY status ORDER BY SUM(pv) DESC`, hArgs...)
	if err == nil {
		defer cRows.Close()
		for cRows.Next() {
			var ci codeItem
			if cRows.Scan(&ci.Status, &ci.PV) == nil {
				codes = append(codes, ci)
			}
		}
	}

	// Top error aggregates (400/403/404/499/500/502/504)
	wl := s.loadWhitelist()
	includeWL := r.URL.Query().Get("include_whitelist") == "1"
	type errAgg struct {
		Host        string `json:"host"`
		Status      int    `json:"status"`
		URI         string `json:"uri"`
		RealIP      string `json:"real_ip"`
		Location    string `json:"location"`
		Count       int64  `json:"count"`
		LastTs      int64  `json:"last_ts"`
		Whitelisted bool   `json:"whitelisted"`
	}
	errList := make([]errAgg, 0, 100)
	eWhere := "WHERE ts BETWEEN ? AND ? AND status IN (400,401,403,404,499,500,502,503,504)"
	eArgs := []any{win.From, win.To}
	if win.Host != "" {
		eWhere += " AND host = ?"
		eArgs = append(eArgs, win.Host)
	}
	errLimit := 200
	if !includeWL {
		if notInSQL, notInArgs := wl.NotInClause("real_ip"); notInSQL != "" {
			eWhere += notInSQL
			eArgs = append(eArgs, notInArgs...)
		}
		if wl.HasCIDR() {
			errLimit = 1000
		}
	}
	eRows, err := s.store.DB.QueryContext(r.Context(), fmt.Sprintf(`
		SELECT host, status, uri, real_ip, MAX(country), MAX(province), MAX(city), COUNT(*), MAX(ts)
		FROM access_logs %s
		GROUP BY host, status, uri, real_ip
		ORDER BY COUNT(*) DESC LIMIT %d`, eWhere, errLimit), eArgs...)
	if err == nil {
		defer eRows.Close()
		for eRows.Next() {
			var ea errAgg
			var c, p, ci string
			if eRows.Scan(&ea.Host, &ea.Status, &ea.URI, &ea.RealIP, &c, &p, &ci, &ea.Count, &ea.LastTs) == nil {
				ea.Whitelisted = wl.Match(ea.RealIP)
				if !includeWL && ea.Whitelisted {
					continue
				}
				ea.Location = formatLoc(c, p, ci)
				errList = append(errList, ea)
				if len(errList) >= 200 {
					break
				}
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"summary":           map[string]int64{"s2xx": sum2, "s3xx": sum3, "s4xx": sum4, "s5xx": sum5},
		"trend":             trend,
		"codes":             codes,
		"errors":            errList,
		"whitelist_count":   len(wl.raw),
		"include_whitelist": includeWL,
	})
}

func (s *Server) handleClientsAnalytics(w http.ResponseWriter, r *http.Request) {
	win := parseWindow(r)
	where := "WHERE bucket >= ? AND bucket <= ?"
	args := []any{win.From, win.To}
	if win.Host != "" {
		where += " AND host = ?"
		args = append(args, win.Host)
	}

	type item struct {
		Name string `json:"name"`
		PV   int64  `json:"pv"`
	}
	queryDim := func(col, extra string, limit int) []item {
		res := make([]item, 0, limit)
		q := fmt.Sprintf(`SELECT %s, SUM(pv) FROM `+win.hourly(clientHour)+` %s %s GROUP BY %s ORDER BY SUM(pv) DESC LIMIT %d`,
			col, where, extra, col, limit)
		rows, err := s.store.DB.QueryContext(r.Context(), q, args...)
		if err != nil {
			return res
		}
		defer rows.Close()
		for rows.Next() {
			var it item
			if rows.Scan(&it.Name, &it.PV) == nil {
				res = append(res, it)
			}
		}
		return res
	}

	osList := queryDim("os", "AND is_bot = 0", 10)
	browserList := queryDim("browser", "AND is_bot = 0", 10)
	deviceList := queryDim("device_type", "", 10)
	botList := queryDim("bot_name", "AND is_bot = 1", 15)

	var humanPV, botPV int64
	_ = s.store.DB.QueryRowContext(r.Context(), `SELECT COALESCE(SUM(CASE WHEN is_bot=0 THEN pv ELSE 0 END),0), COALESCE(SUM(CASE WHEN is_bot=1 THEN pv ELSE 0 END),0) FROM `+win.hourly(clientHour)+` `+where, args...).Scan(&humanPV, &botPV)

	// Referers
	refList := make([]item, 0, 20)
	var directPV, externalPV int64
	rRows, err := s.store.DB.QueryContext(r.Context(), `SELECT referer_host, SUM(pv) FROM `+win.hourly(refererHour)+` `+where+` GROUP BY referer_host ORDER BY SUM(pv) DESC LIMIT 20`, args...)
	if err == nil {
		defer rRows.Close()
		for rRows.Next() {
			var rh string
			var pv int64
			if rRows.Scan(&rh, &pv) == nil {
				if rh == "" {
					directPV += pv
				} else {
					externalPV += pv
					refList = append(refList, item{Name: rh, PV: pv})
				}
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"os":          osList,
		"browsers":    browserList,
		"devices":     deviceList,
		"bots":        botList,
		"human_pv":    humanPV,
		"bot_pv":      botPV,
		"referers":    refList,
		"direct_pv":   directPV,
		"external_pv": externalPV,
	})
}

func (s *Server) handleLatencyAnalytics(w http.ResponseWriter, r *http.Request) {
	win := parseWindow(r)
	table := "agg_hour"
	if win.UseMin {
		table = "agg_minute"
	}
	where := "WHERE bucket >= ? AND bucket <= ?"
	args := []any{win.From, win.To}
	if win.Host != "" {
		where += " AND host = ?"
		args = append(args, win.Host)
	}

	p50, p95, p99 := s.queryPercentiles(r.Context(), win.From, win.To, win.Host)

	var l1, l2, l3, l4, pv, shortPV, streamPV, upCnt int64
	var reqSum, shortReqSum, upSum float64
	_ = s.store.DB.QueryRowContext(r.Context(), fmt.Sprintf(`
		SELECT COALESCE(SUM(lat_lt100),0), COALESCE(SUM(lat_100_500),0),
		       COALESCE(SUM(lat_500_1000),0), COALESCE(SUM(lat_gt1000),0),
		       COALESCE(SUM(pv),0), COALESCE(SUM(short_pv),0), COALESCE(SUM(stream_pv),0),
		       COALESCE(SUM(req_time_sum),0), COALESCE(SUM(short_req_sum),0),
		       COALESCE(SUM(up_time_sum),0), COALESCE(SUM(up_count),0)
		FROM %s %s`, table, where), args...).Scan(&l1, &l2, &l3, &l4, &pv, &shortPV, &streamPV, &reqSum, &shortReqSum, &upSum, &upCnt)

	avgReqMs, avgUpMs := 0.0, 0.0
	if shortPV > 0 {
		avgReqMs = math.Round((shortReqSum/float64(shortPV))*10000) / 10
	} else if pv > 0 {
		avgReqMs = math.Round((reqSum/float64(pv))*10000) / 10
	}
	if upCnt > 0 {
		avgUpMs = math.Round((upSum/float64(upCnt))*10000) / 10
	}

	// Trend: request_time vs upstream_time
	type latPt struct {
		Ts    int64   `json:"ts"`
		ReqMs float64 `json:"req_ms"`
		UpMs  float64 `json:"up_ms"`
	}
	trend := make([]latPt, 0, 120)
	tRows, err := s.store.DB.QueryContext(r.Context(), fmt.Sprintf(`
		SELECT bucket, SUM(pv), SUM(req_time_sum), SUM(short_pv), SUM(short_req_sum), SUM(up_time_sum), SUM(up_count)
		FROM %s %s GROUP BY bucket ORDER BY bucket ASC`, table, where), args...)
	if err == nil {
		defer tRows.Close()
		for tRows.Next() {
			var b, p, sp, uc int64
			var rs, srs, us float64
			if tRows.Scan(&b, &p, &rs, &sp, &srs, &us, &uc) == nil {
				pt := latPt{Ts: b}
				if sp > 0 {
					pt.ReqMs = math.Round((srs/float64(sp))*10000) / 10
				} else if p > 0 {
					pt.ReqMs = math.Round((rs/float64(p))*10000) / 10
				}
				if uc > 0 {
					pt.UpMs = math.Round((us/float64(uc))*10000) / 10
				}
				trend = append(trend, pt)
			}
		}
	}

	// Load configurable slow thresholds (ms): local vs cross-border FRP/tunnel
	localThreshMs := s.getIntSetting("slow_threshold_local_ms", 800)
	frpThreshMs := s.getIntSetting("slow_threshold_frp_ms", 2000)

	// Build host -> link_type map
	linkMap := make(map[string]string)
	if lmRows, err := s.store.DB.QueryContext(r.Context(), `SELECT domain_names, link_type FROM proxy_hosts`); err == nil {
		for lmRows.Next() {
			var raw, lt string
			if lmRows.Scan(&raw, &lt) == nil {
				for _, part := range strings.Split(strings.Trim(raw, "[]\""), ",") {
					h := strings.Trim(strings.TrimSpace(part), "\"")
					if h != "" {
						linkMap[h] = lt
					}
				}
			}
		}
		lmRows.Close()
	}

	// Slowest short requests (excluding WebSocket / media streams)
	type slowRow struct {
		Ts           int64   `json:"ts"`
		Host         string  `json:"host"`
		LinkType     string  `json:"link_type"`
		IsOverThresh bool    `json:"is_over_thresh"`
		Method       string  `json:"method"`
		URI          string  `json:"uri"`
		Status       int     `json:"status"`
		RequestMs    float64 `json:"request_ms"`
		UpstreamMs   float64 `json:"upstream_ms"`
		UpstreamAddr string  `json:"upstream_addr"`
		RealIP       string  `json:"real_ip"`
		Location     string  `json:"location"`
	}
	slow := make([]slowRow, 0, 100)
	sWhere := "WHERE ts BETWEEN ? AND ? AND is_stream = 0"
	sArgs := []any{win.From, win.To}
	if win.Host != "" {
		sWhere += " AND host = ?"
		sArgs = append(sArgs, win.Host)
	}
	sRows, err := s.store.DB.QueryContext(r.Context(), `
		SELECT ts, host, method, uri, status, request_time, upstream_time, upstream_addr, real_ip, country, province, city
		FROM access_logs `+sWhere+` ORDER BY request_time DESC LIMIT 200`, sArgs...)
	if err == nil {
		defer sRows.Close()
		for sRows.Next() {
			var sr slowRow
			var rt, ut float64
			var c, p, ci string
			if sRows.Scan(&sr.Ts, &sr.Host, &sr.Method, &sr.URI, &sr.Status, &rt, &ut, &sr.UpstreamAddr, &sr.RealIP, &c, &p, &ci) == nil {
				sr.RequestMs = math.Round(rt*10000) / 10
				if ut >= 0 {
					sr.UpstreamMs = math.Round(ut*10000) / 10
				}
				sr.Location = formatLoc(c, p, ci)
				lt := linkMap[sr.Host]
				if lt == "" {
					lt = "local"
				}
				sr.LinkType = lt
				thresh := float64(localThreshMs)
				if lt == "frp" || lt == "tunnel" {
					thresh = float64(frpThreshMs)
				}
				sr.IsOverThresh = sr.RequestMs >= thresh
				slow = append(slow, sr)
			}
		}
	}

	// Recent FRP long connections / streams (shown separately!)
	streams := make([]slowRow, 0, 50)
	stWhere := "WHERE ts BETWEEN ? AND ? AND is_stream = 1"
	if win.Host != "" {
		stWhere += " AND host = ?"
	}
	stRows, err := s.store.DB.QueryContext(r.Context(), `
		SELECT ts, host, method, uri, status, request_time, upstream_time, upstream_addr, real_ip, country, province, city
		FROM access_logs `+stWhere+` ORDER BY ts DESC LIMIT 100`, sArgs...)
	if err == nil {
		defer stRows.Close()
		for stRows.Next() {
			var sr slowRow
			var rt, ut float64
			var c, p, ci string
			if stRows.Scan(&sr.Ts, &sr.Host, &sr.Method, &sr.URI, &sr.Status, &rt, &ut, &sr.UpstreamAddr, &sr.RealIP, &c, &p, &ci) == nil {
				sr.RequestMs = math.Round(rt*10000) / 10
				if ut >= 0 {
					sr.UpstreamMs = math.Round(ut*10000) / 10
				}
				sr.Location = formatLoc(c, p, ci)
				sr.LinkType = linkMap[sr.Host]
				streams = append(streams, sr)
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"p50_ms":                  p50,
		"p95_ms":                  p95,
		"p99_ms":                  p99,
		"avg_req_ms":              avgReqMs,
		"avg_up_ms":               avgUpMs,
		"stream_count":            streamPV,
		"slow_threshold_local_ms": localThreshMs,
		"slow_threshold_frp_ms":   frpThreshMs,
		"histogram": []map[string]any{
			{"bucket": "<100ms", "count": l1},
			{"bucket": "100~500ms", "count": l2},
			{"bucket": "500ms~1s", "count": l3},
			{"bucket": ">1s", "count": l4},
		},
		"trend":   trend,
		"slow":    slow,
		"streams": streams,
	})
}

func (s *Server) handleTrafficAnalytics(w http.ResponseWriter, r *http.Request) {
	win := parseWindow(r)
	table := "agg_hour"
	stepSec := int64(3600)
	if win.UseMin {
		table = "agg_minute"
		stepSec = 60
	}
	where := "WHERE bucket >= ? AND bucket <= ?"
	args := []any{win.From, win.To}
	if win.Host != "" {
		where += " AND host = ?"
		args = append(args, win.Host)
	}

	type bwPt struct {
		Ts        int64   `json:"ts"`
		BytesSent int64   `json:"bytes_sent"`
		ReqLen    int64   `json:"request_length"`
		OutKBps   float64 `json:"out_kbps"`
		InKBps    float64 `json:"in_kbps"`
	}
	trend := make([]bwPt, 0, 120)
	var totalOut, totalIn int64
	rows, err := s.store.DB.QueryContext(r.Context(), fmt.Sprintf(`
		SELECT bucket, SUM(bytes_sent), SUM(request_length)
		FROM %s %s GROUP BY bucket ORDER BY bucket ASC`, table, where), args...)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var pt bwPt
			if rows.Scan(&pt.Ts, &pt.BytesSent, &pt.ReqLen) == nil {
				totalOut += pt.BytesSent
				totalIn += pt.ReqLen
				pt.OutKBps = math.Round((float64(pt.BytesSent)/float64(stepSec)/1024.0)*100) / 100
				pt.InKBps = math.Round((float64(pt.ReqLen)/float64(stepSec)/1024.0)*100) / 100
				trend = append(trend, pt)
			}
		}
	}

	// By domain
	type domT struct {
		Host      string `json:"host"`
		BytesSent int64  `json:"bytes_sent"`
		ReqLen    int64  `json:"request_length"`
		PV        int64  `json:"pv"`
	}
	byDomain := make([]domT, 0, 15)
	dRows, err := s.store.DB.QueryContext(r.Context(), fmt.Sprintf(`
		SELECT host, SUM(bytes_sent), SUM(request_length), SUM(pv)
		FROM %s %s
		GROUP BY host ORDER BY SUM(bytes_sent) DESC LIMIT 15`, table, where), args...)
	if err == nil {
		defer dRows.Close()
		for dRows.Next() {
			var dt domT
			if dRows.Scan(&dt.Host, &dt.BytesSent, &dt.ReqLen, &dt.PV) == nil {
				byDomain = append(byDomain, dt)
			}
		}
	}

	// By URI
	hWhere := "WHERE bucket >= ? AND bucket <= ?"
	hArgs := []any{win.From, win.To}
	if win.Host != "" {
		hWhere += " AND host = ?"
		hArgs = append(hArgs, win.Host)
	}
	type uriT struct {
		Host      string  `json:"host"`
		URI       string  `json:"uri"`
		Category  string  `json:"category"`
		BytesSent int64   `json:"bytes_sent"`
		Pct       float64 `json:"pct"`
		PV        int64   `json:"pv"`
	}
	byURI := make([]uriT, 0, 12)
	uRows, err := s.store.DB.QueryContext(r.Context(), `
		SELECT host, uri, SUM(bytes_sent), SUM(pv)
		FROM `+win.hourly(uriHour)+` `+hWhere+`
		GROUP BY host, uri ORDER BY SUM(bytes_sent) DESC LIMIT 12`, hArgs...)
	if err == nil {
		defer uRows.Close()
		for uRows.Next() {
			var ut uriT
			if uRows.Scan(&ut.Host, &ut.URI, &ut.BytesSent, &ut.PV) == nil {
				ut.Category = classifyURI(ut.URI)
				if totalOut > 0 {
					ut.Pct = math.Round((float64(ut.BytesSent)/float64(totalOut))*1000) / 10
				}
				byURI = append(byURI, ut)
			}
		}
	}

	// By IP
	type ipT struct {
		IP        string `json:"ip"`
		Location  string `json:"location"`
		ISP       string `json:"isp"`
		BytesSent int64  `json:"bytes_sent"`
		PV        int64  `json:"pv"`
	}
	byIP := make([]ipT, 0, 20)
	iRows, err := s.store.DB.QueryContext(r.Context(), `
		SELECT real_ip, MAX(country), MAX(province), MAX(city), MAX(isp), SUM(bytes_sent), SUM(pv)
		FROM `+win.hourly(ipHour)+` `+hWhere+`
		GROUP BY real_ip ORDER BY SUM(bytes_sent) DESC LIMIT 100`, hArgs...)
	if err == nil {
		defer iRows.Close()
		for iRows.Next() {
			var it ipT
			var c, p, ci string
			if iRows.Scan(&it.IP, &c, &p, &ci, &it.ISP, &it.BytesSent, &it.PV) == nil {
				it.Location = formatLoc(c, p, ci)
				byIP = append(byIP, it)
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"total_out": totalOut,
		"total_in":  totalIn,
		"trend":     trend,
		"by_domain": byDomain,
		"by_uri":    byURI,
		"by_ip":     byIP,
	})
}

func (s *Server) handleRecentLogs(w http.ResponseWriter, r *http.Request) {
	win := parseWindow(r)
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	statusFilter := strings.TrimSpace(r.URL.Query().Get("status"))
	methodFilter := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("method")))
	kindFilter := strings.TrimSpace(r.URL.Query().Get("kind"))
	excludeStatic := r.URL.Query().Get("exclude_static") == "1"
	excludeWL := r.URL.Query().Get("exclude_whitelist") == "1"
	wl := s.loadWhitelist()

	where := "WHERE ts BETWEEN ? AND ?"
	args := []any{win.To - win.Duration, win.To}
	if win.Host != "" {
		where += " AND host = ?"
		args = append(args, win.Host)
	}
	if methodFilter != "" {
		where += " AND method = ?"
		args = append(args, methodFilter)
	}
	switch statusFilter {
	case "2xx":
		where += " AND status >= 200 AND status < 300"
	case "3xx":
		where += " AND status >= 300 AND status < 400"
	case "4xx":
		where += " AND status >= 400 AND status < 500"
	case "5xx":
		where += " AND status >= 500"
	case "err":
		where += " AND status >= 400"
	default:
		if statusFilter != "" {
			where += " AND status = ?"
			args = append(args, statusFilter)
		}
	}
	switch kindFilter {
	case "short":
		where += " AND is_stream = 0"
	case "stream":
		where += " AND is_stream = 1"
	case "bot":
		where += " AND is_bot = 1"
	case "slow":
		where += " AND is_stream = 0 AND request_time >= 0.8"
	}
	if excludeStatic {
		where += " AND uri NOT LIKE '%.js' AND uri NOT LIKE '%.css' AND uri NOT LIKE '%.png' AND uri NOT LIKE '%.jpg' AND uri NOT LIKE '%.webp' AND uri NOT LIKE '%.svg' AND uri NOT LIKE '%.ico' AND uri NOT LIKE '%.woff%'"
	}
	if q != "" {
		where += " AND (real_ip LIKE ? OR uri LIKE ? OR host LIKE ? OR user_agent LIKE ?)"
		like := "%" + q + "%"
		args = append(args, like, like, like, like)
	}
	logLimit := 300
	if excludeWL {
		if notInSQL, notInArgs := wl.NotInClause("real_ip"); notInSQL != "" {
			where += notInSQL
			args = append(args, notInArgs...)
		}
		if wl.HasCIDR() {
			logLimit = 1000
		}
	}

	type liveRow struct {
		Ts          int64   `json:"ts"`
		Host        string  `json:"host"`
		RealIP      string  `json:"real_ip"`
		Location    string  `json:"location"`
		ISP         string  `json:"isp"`
		Method      string  `json:"method"`
		URI         string  `json:"uri"`
		Status      int     `json:"status"`
		BytesSent   int64   `json:"bytes_sent"`
		RequestMs   float64 `json:"request_ms"`
		UpstreamMs  float64 `json:"upstream_ms"`
		IsStream    int     `json:"is_stream"`
		IsBot       int     `json:"is_bot"`
		UserAgent   string  `json:"user_agent"`
		Whitelisted bool    `json:"whitelisted"`
	}

	items := make([]liveRow, 0, 150)
	rows, err := s.store.DB.QueryContext(r.Context(), fmt.Sprintf(`
		SELECT ts, host, real_ip, country, province, city, isp, method, uri, status,
		       bytes_sent, request_time, upstream_time, is_stream, is_bot, user_agent
		FROM access_logs %s ORDER BY ts DESC LIMIT %d`, where, logLimit), args...)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var lr liveRow
			var c, p, ci string
			var rt, ut float64
			if rows.Scan(&lr.Ts, &lr.Host, &lr.RealIP, &c, &p, &ci, &lr.ISP, &lr.Method, &lr.URI, &lr.Status, &lr.BytesSent, &rt, &ut, &lr.IsStream, &lr.IsBot, &lr.UserAgent) == nil {
				lr.Whitelisted = wl.Match(lr.RealIP)
				if excludeWL && lr.Whitelisted {
					continue
				}
				lr.Location = formatLoc(c, p, ci)
				lr.RequestMs = math.Round(rt*10000) / 10
				if ut >= 0 {
					lr.UpstreamMs = math.Round(ut*10000) / 10
				}
				items = append(items, lr)
				if len(items) >= 300 {
					break
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func classifyURI(uri string) string {
	low := strings.ToLower(uri)
	switch {
	case strings.Contains(low, "/videos/") || strings.Contains(low, "stream") || strings.Contains(low, ".m3u8") || strings.Contains(low, ".ts") || strings.Contains(low, ".mkv") || strings.Contains(low, ".mp4") || strings.Contains(low, "/playback"):
		return "视频流"
	case strings.Contains(low, "/images/") || strings.Contains(low, "thumb") || strings.HasSuffix(low, ".jpg") || strings.HasSuffix(low, ".png") || strings.HasSuffix(low, ".webp"):
		return "图片/海报"
	case strings.Contains(low, "/download/") || strings.Contains(low, "/files"):
		return "文件下载"
	case strings.Contains(low, "/ws") || strings.Contains(low, "/hub") || strings.Contains(low, "socket"):
		return "长连接"
	case strings.Contains(low, "/api/") || strings.Contains(low, "/identity/") || strings.Contains(low, "/prompt"):
		return "API 接口"
	case strings.HasSuffix(low, ".js") || strings.HasSuffix(low, ".css") || strings.HasSuffix(low, ".woff2"):
		return "静态资源"
	default:
		return "页面/其他"
	}
}
