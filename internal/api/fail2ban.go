package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"nginx-pulse/internal/fail2ban"
)

func (s *Server) handleFail2banStatus(w http.ResponseWriter, r *http.Request) {
	ov := s.f2b.Status(r.Context())
	for i := range ov.Jails {
		if custom := s.store.GetSetting("f2b_desc:"+ov.Jails[i].Name, ""); custom != "" {
			ov.Jails[i].Description = custom
		}
	}
	writeJSON(w, http.StatusOK, ov)
}

func (s *Server) handleFail2banFilter(w http.ResponseWriter, r *http.Request) {
	jail := chi.URLParam(r, "jail")
	txt, err := s.f2b.ReadFilterConfig(jail)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"jail": jail, "config": txt})
}

func (s *Server) handleFail2banEvents(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"items": s.f2b.RecentEvents(200)})
}

// handleFail2banCandidates surfaces suspicious IPs directly from NginxPulse logs + current ban state
// so operators can inspect attack traffic and ban in 1 click inside the Fail2ban page.
func (s *Server) handleFail2banCandidates(w http.ResponseWriter, r *http.Request) {
	ov := s.f2b.Status(r.Context())
	bannedMap := make(map[string]string)
	for _, j := range ov.Jails {
		for _, ip := range j.BannedIPs {
			bannedMap[ip] = j.Name
		}
	}

	wl := s.loadWhitelist()
	since := time.Now().Unix() - 7*86400
	type cand struct {
		IP         string `json:"ip"`
		Location   string `json:"location"`
		ISP        string `json:"isp"`
		PV         int64  `json:"pv"`
		Err4xx     int64  `json:"err_4xx"`
		Err5xx     int64  `json:"err_5xx"`
		Suspicious int64  `json:"suspicious"`
		SampleURIs string `json:"sample_uris"`
		BannedIn   string `json:"banned_in"`
	}
	items := make([]cand, 0, 80)
	cWhere := `WHERE bucket >= ? AND (suspicious > 0 OR err_4xx >= 3 OR err_5xx >= 2)`
	cArgs := []any{since}
	if notInSQL, notInArgs := wl.NotInClause("real_ip"); notInSQL != "" {
		cWhere += notInSQL
		cArgs = append(cArgs, notInArgs...)
	}
	candLimit := 120
	if wl.HasCIDR() {
		candLimit = 600
	}
	rows, err := s.store.DB.Query(fmt.Sprintf(`
		SELECT real_ip, MAX(country), MAX(province), MAX(city), MAX(isp),
		       SUM(pv), SUM(err_4xx), SUM(err_5xx), SUM(suspicious)
		FROM agg_ip_hour
		%s
		GROUP BY real_ip
		ORDER BY SUM(suspicious) DESC, SUM(err_4xx) DESC
		LIMIT %d
	`, cWhere, candLimit), cArgs...)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var it cand
			var c, p, ci string
			if rows.Scan(&it.IP, &c, &p, &ci, &it.ISP, &it.PV, &it.Err4xx, &it.Err5xx, &it.Suspicious) == nil {
				if wl.Match(it.IP) {
					continue
				}
				it.Location = formatLoc(c, p, ci)
				it.BannedIn = bannedMap[it.IP]
				items = append(items, it)
				if len(items) >= 120 {
					break
				}
			}
		}
	}

	// Batch-fetch top triggered URI samples in a single query instead of N+1
	if len(items) > 0 {
		placeholders := make([]string, len(items))
		qArgs := make([]any, 0, len(items)+1)
		qArgs = append(qArgs, since)
		for i, it := range items {
			placeholders[i] = "?"
			qArgs = append(qArgs, it.IP)
		}
		sampleMap := make(map[string][]string, len(items))
		sampleSeen := make(map[string]map[string]struct{}, len(items))
		sRows, sErr := s.store.DB.Query(`
			SELECT real_ip, host, uri, status
			FROM access_logs
			WHERE ts >= ? AND status >= 400 AND real_ip IN (`+strings.Join(placeholders, ",")+`)
			ORDER BY ts DESC
			LIMIT 800
		`, qArgs...)
		if sErr == nil {
			defer sRows.Close()
			for sRows.Next() {
				var ip, host, uri string
				var status int
				if sRows.Scan(&ip, &host, &uri, &status) == nil {
					if len(sampleMap[ip]) >= 3 {
						continue
					}
					entry := fmt.Sprintf("%s%s (%d)", host, uri, status)
					seen := sampleSeen[ip]
					if seen == nil {
						seen = make(map[string]struct{}, 3)
						sampleSeen[ip] = seen
					}
					if _, dup := seen[entry]; !dup {
						seen[entry] = struct{}{}
						sampleMap[ip] = append(sampleMap[ip], entry)
					}
				}
			}
		}
		for i := range items {
			if list := sampleMap[items[i].IP]; len(list) > 0 {
				items[i].SampleURIs = strings.Join(list, " | ")
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleFail2banBan(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Jail        string `json:"jail"`
		IP          string `json:"ip"`
		BanType     string `json:"ban_type"`     // optional: "temp" | "perm"
		DurationSec int64  `json:"duration_sec"` // optional
		Reason      string `json:"reason"`       // optional
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	if body.Jail == "" {
		body.Jail = "npm-auth"
	}
	if body.BanType != "perm" {
		body.BanType = "temp"
		if body.DurationSec <= 0 {
			body.DurationSec = 3600
		}
	}
	reason := strings.TrimSpace(body.Reason)
	if reason == "" {
		if body.BanType == "perm" {
			reason = fmt.Sprintf("Fail2ban / 永久封禁 (%s)", body.Jail)
		} else {
			reason = fmt.Sprintf("Fail2ban 临时封禁 (%s)", body.Jail)
		}
	}
	if err := s.applyBan(r.Context(), body.IP, body.BanType, "fail2ban", reason, body.Jail, 0, 0, body.DurationSec); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleFail2banUnban(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Jail string `json:"jail"`
		IP   string `json:"ip"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	if err := s.f2b.UnbanIP(r.Context(), body.Jail, body.IP); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// Unban only the selected jail. Independent Nginx bans remain in place.
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleFail2banSaveJail(w http.ResponseWriter, r *http.Request) {
	var body struct {
		fail2ban.JailConfig
		Description string `json:"description"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	if strings.TrimSpace(body.Description) != "" {
		_ = s.store.SetSetting("f2b_desc:"+body.Name, strings.TrimSpace(body.Description))
	}
	if err := s.f2b.UpdateJailParams(r.Context(), body.JailConfig); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleFail2banReload(w http.ResponseWriter, r *http.Request) {
	out, err := s.f2b.Reload(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
}
