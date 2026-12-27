package api

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"nginx-pulse/internal/npm"
)

func (s *Server) handleListDomains(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("options") == "1" {
		s.handleDomainOptions(w, r)
		return
	}
	win := parseWindow(r)
	table := "agg_hour"
	if win.UseMin {
		table = "agg_minute"
	}

	type domainItem struct {
		ID             int64   `json:"id"`
		Host           string  `json:"host"`
		Alias          string  `json:"alias"`
		GroupTag       string  `json:"group_tag"`
		Enabled        bool    `json:"enabled"`
		AutoDiscovered bool    `json:"auto_discovered"`
		Source         string  `json:"source"`
		NPMID          int64   `json:"npm_id"`
		ForwardTarget  string  `json:"forward_target"`
		SSLForced      bool    `json:"ssl_forced"`
		HTTP2Support   bool    `json:"http2_support"`
		Websocket      bool    `json:"websocket"`
		PV             int64   `json:"pv"`
		UV             int64   `json:"uv"`
		BytesSent      int64   `json:"bytes_sent"`
		S2xx           int64   `json:"s2xx"`
		S3xx           int64   `json:"s3xx"`
		S4xx           int64   `json:"s4xx"`
		S5xx           int64   `json:"s5xx"`
		AvgMs          float64 `json:"avg_ms"`
		LastSeenAt     int64   `json:"last_seen_at"`
	}

	q := fmt.Sprintf(`
		SELECT d.id, d.host, d.alias, d.group_tag, d.enabled, d.auto_discovered,
		       d.source, d.npm_id, d.forward_target, d.ssl_forced, d.http2_support, d.websocket, d.last_seen_at,
		       COALESCE(a.pv, 0), COALESCE(v.uv, 0), COALESCE(a.bytes_sent, 0),
		       COALESCE(a.s2xx, 0), COALESCE(a.s3xx, 0), COALESCE(a.s4xx, 0), COALESCE(a.s5xx, 0),
		       COALESCE(a.avg_ms, 0)
		FROM domains d
		LEFT JOIN (
			SELECT host, SUM(pv) AS pv, SUM(bytes_sent) AS bytes_sent,
			       SUM(s_2xx) AS s2xx, SUM(s_3xx) AS s3xx, SUM(s_4xx) AS s4xx, SUM(s_5xx) AS s5xx,
			       CASE WHEN SUM(short_pv)>0 THEN ROUND((SUM(short_req_sum)/SUM(short_pv))*1000, 1)
			            WHEN SUM(pv)>0 THEN ROUND((SUM(req_time_sum)/SUM(pv))*1000, 1) ELSE 0 END AS avg_ms
			FROM %s WHERE bucket >= ? AND bucket <= ? GROUP BY host
		) a ON d.host = a.host
		LEFT JOIN (
			SELECT host, COUNT(DISTINCT real_ip) AS uv
			FROM %s WHERE bucket >= ? AND bucket <= ? GROUP BY host
		) v ON d.host = v.host
		ORDER BY d.auto_discovered ASC, COALESCE(a.pv, 0) DESC, d.host ASC
	`, table, win.hourly(ipHour))

	rows, err := s.store.DB.QueryContext(r.Context(), q, win.From, win.To, win.From, win.To)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer rows.Close()

	items := make([]domainItem, 0, 16)
	for rows.Next() {
		var d domainItem
		var en, ad, ssl, h2, ws int
		if rows.Scan(
			&d.ID, &d.Host, &d.Alias, &d.GroupTag, &en, &ad,
			&d.Source, &d.NPMID, &d.ForwardTarget, &ssl, &h2, &ws, &d.LastSeenAt,
			&d.PV, &d.UV, &d.BytesSent, &d.S2xx, &d.S3xx, &d.S4xx, &d.S5xx, &d.AvgMs,
		) == nil {
			d.Enabled = en != 0
			d.AutoDiscovered = ad != 0
			d.SSLForced = ssl != 0
			d.HTTP2Support = h2 != 0
			d.Websocket = ws != 0
			items = append(items, d)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"domains":     items,
		"npm_db_path": s.store.GetSetting("npm_db_path", ""),
		"log_paths":   s.tailer.Paths(),
	})
}

// The global selector only needs configured names, without a traffic aggregation.
func (s *Server) handleDomainOptions(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.DB.QueryContext(r.Context(),
		"SELECT host, alias FROM domains WHERE auto_discovered = 0 ORDER BY host")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "域名列表读取失败")
		return
	}
	defer rows.Close()
	type option struct {
		Host  string `json:"host"`
		Alias string `json:"alias"`
	}
	items := make([]option, 0, 16)
	for rows.Next() {
		var item option
		if err := rows.Scan(&item.Host, &item.Alias); err != nil {
			writeErr(w, http.StatusInternalServerError, "域名列表读取失败")
			return
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		writeErr(w, http.StatusInternalServerError, "域名列表读取失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"domains": items})
}

func (s *Server) handleCreateDomain(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Host     string `json:"host"`
		Alias    string `json:"alias"`
		GroupTag string `json:"group_tag"`
		Enabled  bool   `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	host := strings.ToLower(strings.TrimSpace(body.Host))
	if host == "" {
		writeErr(w, http.StatusBadRequest, "域名不能为空")
		return
	}
	en := 0
	if body.Enabled {
		en = 1
	}
	now := time.Now().Unix()
	_, err := s.store.DB.Exec(`
		INSERT INTO domains(host, alias, group_tag, enabled, auto_discovered, source, first_seen_at, last_seen_at)
		VALUES(?, ?, ?, ?, 0, 'manual', ?, ?)
		ON CONFLICT(host) DO UPDATE SET
			alias=excluded.alias, group_tag=excluded.group_tag, enabled=excluded.enabled, auto_discovered=0
	`, host, strings.TrimSpace(body.Alias), strings.TrimSpace(body.GroupTag), en, now, now)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleUpdateDomain(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "无效 ID")
		return
	}
	var body struct {
		Alias    string `json:"alias"`
		GroupTag string `json:"group_tag"`
		Enabled  bool   `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	en := 0
	if body.Enabled {
		en = 1
	}
	_, err = s.store.DB.Exec(
		`UPDATE domains SET alias = ?, group_tag = ?, enabled = ?, auto_discovered = 0 WHERE id = ?`,
		strings.TrimSpace(body.Alias), strings.TrimSpace(body.GroupTag), en, id,
	)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleDeleteDomain(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "无效 ID")
		return
	}
	_, err = s.store.DB.Exec(`DELETE FROM domains WHERE id = ?`, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleAdoptDomain(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "无效 ID")
		return
	}
	_, err = s.store.DB.Exec(`UPDATE domains SET auto_discovered = 0, enabled = 1 WHERE id = ?`, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleSyncNPM(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NPMDBPath string `json:"npm_db_path"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	npmPath := strings.TrimSpace(body.NPMDBPath)
	if npmPath != "" {
		_ = s.store.SetSetting("npm_db_path", npmPath)
	} else {
		npmPath = s.store.GetSetting("npm_db_path", "")
	}
	res, err := npm.SyncFromDB(r.Context(), s.store, npmPath)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDomainDetail(w http.ResponseWriter, r *http.Request) {
	host := chi.URLParam(r, "host")
	win := parseWindow(r)
	win.Host = host

	wl := s.loadWhitelist()

	// Top IPs
	type ipRow struct {
		IP          string `json:"ip"`
		Location    string `json:"location"`
		ISP         string `json:"isp"`
		PV          int64  `json:"pv"`
		BytesSent   int64  `json:"bytes_sent"`
		Suspicious  int64  `json:"suspicious"`
		Whitelisted bool   `json:"whitelisted"`
	}
	topIPs := make([]ipRow, 0, 15)
	rows, err := s.store.DB.QueryContext(r.Context(), `
		SELECT real_ip, MAX(country), MAX(province), MAX(city), MAX(isp),
		       SUM(pv), SUM(bytes_sent), SUM(suspicious)
		FROM `+win.hourly(ipHour)+` WHERE bucket >= ? AND bucket <= ? AND host = ?
		GROUP BY real_ip ORDER BY SUM(pv) DESC LIMIT 15`, win.From, win.To, host)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var it ipRow
			var c, p, ci string
			if rows.Scan(&it.IP, &c, &p, &ci, &it.ISP, &it.PV, &it.BytesSent, &it.Suspicious) == nil {
				it.Location = formatLoc(c, p, ci)
				it.Whitelisted = wl.Match(it.IP)
				topIPs = append(topIPs, it)
			}
		}
	}

	// Top URIs
	type uriRow struct {
		URI       string  `json:"uri"`
		PV        int64   `json:"pv"`
		BytesSent int64   `json:"bytes_sent"`
		ErrCount  int64   `json:"err_count"`
		AvgMs     float64 `json:"avg_ms"`
		MaxMs     float64 `json:"max_ms"`
	}
	topURIs := make([]uriRow, 0, 15)
	uRows, err := s.store.DB.QueryContext(r.Context(), `
		SELECT uri, SUM(pv), SUM(bytes_sent), SUM(err_count),
		       CASE WHEN SUM(pv)>0 THEN ROUND((SUM(req_time_sum)/SUM(pv))*1000,1) ELSE 0 END,
		       ROUND(MAX(req_time_max)*1000,1)
		FROM `+win.hourly(uriHour)+` WHERE bucket >= ? AND bucket <= ? AND host = ?
		GROUP BY uri ORDER BY SUM(pv) DESC LIMIT 15`, win.From, win.To, host)
	if err == nil {
		defer uRows.Close()
		for uRows.Next() {
			var u uriRow
			if uRows.Scan(&u.URI, &u.PV, &u.BytesSent, &u.ErrCount, &u.AvgMs, &u.MaxMs) == nil {
				topURIs = append(topURIs, u)
			}
		}
	}

	// Slow & error logs
	type logRow struct {
		Ts           int64   `json:"ts"`
		Method       string  `json:"method"`
		URI          string  `json:"uri"`
		Status       int     `json:"status"`
		RealIP       string  `json:"real_ip"`
		Location     string  `json:"location"`
		RequestMs    float64 `json:"request_ms"`
		UpstreamMs   float64 `json:"upstream_ms"`
		UpstreamAddr string  `json:"upstream_addr"`
	}
	slowLogs := make([]logRow, 0, 15)
	sRows, err := s.store.DB.QueryContext(r.Context(), `
		SELECT ts, method, uri, status, real_ip, country, province, city, request_time, upstream_time, upstream_addr
		FROM access_logs WHERE ts BETWEEN ? AND ? AND host = ?
		ORDER BY request_time DESC LIMIT 15`, win.From, win.To, host)
	if err == nil {
		defer sRows.Close()
		for sRows.Next() {
			var lr logRow
			var c, p, ci string
			var rt, ut float64
			if sRows.Scan(&lr.Ts, &lr.Method, &lr.URI, &lr.Status, &lr.RealIP, &c, &p, &ci, &rt, &ut, &lr.UpstreamAddr) == nil {
				lr.Location = formatLoc(c, p, ci)
				lr.RequestMs = math.Round(rt*10000) / 10
				if ut >= 0 {
					lr.UpstreamMs = math.Round(ut*10000) / 10
				}
				slowLogs = append(slowLogs, lr)
			}
		}
	}

	errLogs := make([]logRow, 0, 15)
	eWhere := "WHERE ts BETWEEN ? AND ? AND host = ? AND status >= 400"
	eArgs := []any{win.From, win.To, host}
	if notInSQL, notInArgs := wl.NotInClause("real_ip"); notInSQL != "" {
		eWhere += notInSQL
		eArgs = append(eArgs, notInArgs...)
	}
	errLimit := 15
	if wl.HasCIDR() {
		errLimit = 100
	}
	eRows, err := s.store.DB.QueryContext(r.Context(), fmt.Sprintf(`
		SELECT ts, method, uri, status, real_ip, country, province, city, request_time, upstream_time, upstream_addr
		FROM access_logs %s
		ORDER BY ts DESC LIMIT %d`, eWhere, errLimit), eArgs...)
	if err == nil {
		defer eRows.Close()
		for eRows.Next() {
			var lr logRow
			var c, p, ci string
			var rt, ut float64
			if eRows.Scan(&lr.Ts, &lr.Method, &lr.URI, &lr.Status, &lr.RealIP, &c, &p, &ci, &rt, &ut, &lr.UpstreamAddr) == nil {
				if wl.Match(lr.RealIP) {
					continue
				}
				lr.Location = formatLoc(c, p, ci)
				lr.RequestMs = math.Round(rt*10000) / 10
				if ut >= 0 {
					lr.UpstreamMs = math.Round(ut*10000) / 10
				}
				errLogs = append(errLogs, lr)
				if len(errLogs) >= 15 {
					break
				}
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"host":      host,
		"top_ips":   topIPs,
		"top_uris":  topURIs,
		"slow_logs": slowLogs,
		"err_logs":  errLogs,
	})
}
