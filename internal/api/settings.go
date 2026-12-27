package api

import (
	"encoding/json"
	"math"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"nginx-pulse/internal/auth"
)

func (s *Server) getIntSetting(key string, fallback int) int {
	v, err := strconv.Atoi(s.store.GetSetting(key, ""))
	if err != nil || v <= 0 {
		return fallback
	}
	return v
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	var detailRows int64
	_ = s.store.DB.QueryRow(`SELECT COUNT(*) FROM access_logs`).Scan(&detailRows)

	var dbBytes int64
	if s.store.DBPath != "" {
		if fi, err := os.Stat(s.store.DBPath); err == nil {
			dbBytes += fi.Size()
		}
		if fi, err := os.Stat(s.store.DBPath + "-wal"); err == nil {
			dbBytes += fi.Size()
		}
	}
	dbSizeMB := math.Round(float64(dbBytes)/1024/1024*100) / 100

	detailDays := s.getIntSetting("detail_retention_days", 3)
	maxDetail := s.getIntSetting("detail_max_rows", 200000)
	aggDays := s.getIntSetting("agg_retention_days", 90)
	slowLocal := s.getIntSetting("slow_threshold_local_ms", 800)
	slowFRP := s.getIntSetting("slow_threshold_frp_ms", 2000)
	wl := s.loadWhitelist()

	writeJSON(w, http.StatusOK, map[string]any{
		"log_paths":               s.tailer.Paths(),
		"npm_db_path":             s.store.GetSetting("npm_db_path", ""),
		"detail_retention_days":   detailDays,
		"detail_max_rows":         maxDetail,
		"agg_retention_days":      aggDays,
		"slow_threshold_local_ms": slowLocal,
		"slow_threshold_frp_ms":   slowFRP,
		"ip_whitelist":            wl.Items(),
		"resolved_domains":        s.snapshotDDNS(),
		"current_ip":              auth.ClientIP(r),
		"runtime": map[string]any{
			"heap_alloc_mb": math.Round(float64(ms.HeapAlloc)/1024/1024*10) / 10,
			"sys_mb":        math.Round(float64(ms.Sys)/1024/1024*10) / 10,
			"db_size_mb":    dbSizeMB,
			"goroutines":    runtime.NumGoroutine(),
			"uptime_sec":    int64(time.Since(s.startTime).Seconds()),
			"detail_rows":   detailRows,
			"mock_mode":     s.mockMode,
		},
	})
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		LogPaths             []string  `json:"log_paths"`
		NPMDBPath            string    `json:"npm_db_path"`
		DetailRetentionDays  int       `json:"detail_retention_days"`
		DetailMaxRows        int       `json:"detail_max_rows"`
		AggRetentionDays     int       `json:"agg_retention_days"`
		SlowThresholdLocalMs int       `json:"slow_threshold_local_ms"`
		SlowThresholdFRPMs   int       `json:"slow_threshold_frp_ms"`
		IPWhitelist          *[]string `json:"ip_whitelist"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}

	if body.IPWhitelist != nil {
		if _, err := s.saveWhitelist(*body.IPWhitelist); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	cleaned := make([]string, 0, len(body.LogPaths))
	for _, p := range body.LogPaths {
		p = strings.TrimSpace(p)
		if p != "" {
			cleaned = append(cleaned, p)
		}
	}
	_ = s.store.SetSetting("log_paths", strings.Join(cleaned, ","))
	_ = s.store.SetSetting("npm_db_path", strings.TrimSpace(body.NPMDBPath))
	if body.DetailRetentionDays > 0 {
		_ = s.store.SetSetting("detail_retention_days", strconv.Itoa(body.DetailRetentionDays))
	}
	if body.DetailMaxRows >= 10000 {
		_ = s.store.SetSetting("detail_max_rows", strconv.Itoa(body.DetailMaxRows))
	}
	if body.AggRetentionDays > 0 {
		_ = s.store.SetSetting("agg_retention_days", strconv.Itoa(body.AggRetentionDays))
	}
	if body.SlowThresholdLocalMs >= 100 {
		_ = s.store.SetSetting("slow_threshold_local_ms", strconv.Itoa(body.SlowThresholdLocalMs))
	}
	if body.SlowThresholdFRPMs >= 200 {
		_ = s.store.SetSetting("slow_threshold_frp_ms", strconv.Itoa(body.SlowThresholdFRPMs))
	}

	// Hot reload tailers immediately
	if !s.mockMode {
		s.tailer.Reload(s.parentCtx, cleaned)
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "log_paths": s.tailer.Paths()})
}

func (s *Server) handleManualCleanup(w http.ResponseWriter, r *http.Request) {
	dDays := s.getIntSetting("detail_retention_days", 3)
	dMax := s.getIntSetting("detail_max_rows", 200000)
	aDays := s.getIntSetting("agg_retention_days", 90)
	if err := s.store.Cleanup(r.Context(), dDays, dMax, aDays); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "过期数据清理与增量空间回收已完成"})
}

func (s *Server) handleLoginAudit(w http.ResponseWriter, r *http.Request) {
	type auditItem struct {
		ID        int64  `json:"id"`
		IP        string `json:"ip"`
		Username  string `json:"username"`
		Success   int    `json:"success"`
		UserAgent string `json:"user_agent"`
		CreatedAt int64  `json:"created_at"`
	}
	items := make([]auditItem, 0, 30)
	rows, err := s.store.DB.Query(`SELECT id, ip, username, success, user_agent, created_at FROM login_audit ORDER BY id DESC LIMIT 50`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var it auditItem
			if rows.Scan(&it.ID, &it.IP, &it.Username, &it.Success, &it.UserAgent, &it.CreatedAt) == nil {
				items = append(items, it)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}
