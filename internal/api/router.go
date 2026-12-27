package api

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"nginx-pulse/internal/auth"
	"nginx-pulse/internal/db"
	"nginx-pulse/internal/fail2ban"
	"nginx-pulse/internal/geoip"
	"nginx-pulse/internal/ingest"
	"nginx-pulse/internal/proxy"
)

type geoLocator interface {
	Lookup(string) geoip.Location
}

type Server struct {
	store     *db.Store
	auth      *auth.Manager
	tailer    *ingest.MultiTailer
	proxyMgr  *proxy.Manager
	f2b       *fail2ban.Manager
	geo       geoLocator
	parentCtx context.Context
	mockMode  bool
	startTime time.Time

	ruleMu  sync.Mutex
	blockMu sync.Mutex
	ddnsMu  sync.RWMutex
	ddnsIPs map[string][]string
	ddnsVer uint64

	wlMu       sync.RWMutex
	wlCacheRaw string
	wlCacheVer uint64
	wlCache    *ipWhitelist
}

func NewServer(parentCtx context.Context, store *db.Store, authMgr *auth.Manager, tailer *ingest.MultiTailer, proxyMgr *proxy.Manager, f2b *fail2ban.Manager, geo geoLocator, mockMode bool) *Server {
	return &Server{
		store:     store,
		auth:      authMgr,
		tailer:    tailer,
		proxyMgr:  proxyMgr,
		f2b:       f2b,
		geo:       geo,
		parentCtx: parentCtx,
		mockMode:  mockMode,
		startTime: time.Now(),
		ddnsIPs:   make(map[string][]string),
	}
}

func (s *Server) Router(staticFS fs.FS) http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Use(securityHeadersMiddleware)
	// auth.ClientIP validates the peer before trusting proxy headers.
	r.Use(middleware.Compress(5))
	r.Use(maxBodySizeMiddleware(2 << 20)) // 2 MiB cap to protect low-memory VPS

	// Public auth endpoints
	r.Route("/api/auth", func(r chi.Router) {
		r.Get("/status", s.handleAuthStatus)
		r.Post("/setup", s.handleAuthSetup)
		r.Post("/login", s.handleAuthLogin)
		r.Post("/logout", s.handleAuthLogout)
	})

	// Protected API routes
	r.Route("/api", func(r chi.Router) {
		r.Use(s.auth.Middleware)

		r.Get("/auth/me", s.handleAuthMe)
		r.Put("/auth/credentials", s.handleUpdateCredentials)

		r.Get("/overview", s.handleOverview)

		r.Get("/domains", s.handleListDomains)
		r.Post("/domains", s.handleCreateDomain)
		r.Put("/domains/{id}", s.handleUpdateDomain)
		r.Delete("/domains/{id}", s.handleDeleteDomain)
		r.Post("/domains/{id}/adopt", s.handleAdoptDomain)
		r.Post("/domains/sync-npm", s.handleSyncNPM)
		r.Post("/domains/migrate-npm", s.handleFullMigrateNPM)
		r.Get("/domains/{host}/detail", s.handleDomainDetail)

		// Full Reverse Proxy / SSL / Redirects / Dead Hosts / Streams / Access Lists
		r.Get("/proxy/hosts", s.handleListProxyHosts)
		r.Post("/proxy/hosts", s.handleSaveProxyHost)
		r.Put("/proxy/hosts/{id}", s.handleSaveProxyHost)
		r.Delete("/proxy/hosts/{id}", s.handleDeleteProxyHost)
		r.Get("/proxy/hosts/{id}/preview", s.handlePreviewProxyHost)
		r.Post("/proxy/reload", s.handleNginxReload)

		r.Get("/proxy/certs", s.handleListCerts)
		r.Post("/proxy/certs/custom", s.handleCreateCustomCert)
		r.Post("/proxy/certs/letsencrypt", s.handleRequestLetsEncrypt)
		r.Post("/proxy/certs/renew", s.handleRenewCerts)
		r.Delete("/proxy/certs/{id}", s.handleDeleteCert)

		r.Get("/proxy/redirs", s.handleListRedirs)
		r.Post("/proxy/redirs", s.handleCreateRedir)
		r.Delete("/proxy/redirs/{id}", s.handleDeleteRedir)

		r.Get("/proxy/dead-hosts", s.handleListDeadHosts)
		r.Post("/proxy/dead-hosts", s.handleCreateDeadHost)
		r.Delete("/proxy/dead-hosts/{id}", s.handleDeleteDeadHost)

		r.Get("/proxy/streams", s.handleListStreams)
		r.Post("/proxy/streams", s.handleCreateStream)
		r.Delete("/proxy/streams/{id}", s.handleDeleteStream)

		r.Get("/proxy/access-lists", s.handleListAccessLists)
		r.Post("/proxy/access-lists", s.handleCreateAccessList)
		r.Delete("/proxy/access-lists/{id}", s.handleDeleteAccessList)

		r.Get("/geoip", s.handleGeoIP)
		r.Get("/ip/{ip}", s.handleIPDetail)

		r.Get("/status", s.handleStatusAnalytics)
		r.Get("/clients", s.handleClientsAnalytics)
		r.Get("/latency", s.handleLatencyAnalytics)
		r.Get("/traffic", s.handleTrafficAnalytics)
		r.Get("/logs/recent", s.handleRecentLogs)

		r.Get("/settings", s.handleGetSettings)
		r.Put("/settings", s.handleUpdateSettings)
		r.Post("/settings/cleanup", s.handleManualCleanup)
		r.Get("/settings/audit", s.handleLoginAudit)

		r.Get("/whitelist", s.handleGetWhitelist)
		r.Put("/whitelist", s.handleUpdateWhitelist)
		r.Post("/whitelist/add", s.handleAddWhitelist)
		r.Post("/whitelist/remove", s.handleRemoveWhitelist)

		// IP Ban Center (Temporary / Permanent Bans & Auto-Ban Rules)
		r.Get("/bans", s.handleListBans)
		r.Post("/bans", s.handleCreateBan)
		r.Post("/bans/unban", s.handleRemoveBan)
		r.Post("/bans/convert", s.handleConvertBan)
		r.Post("/bans/cleanup", s.handleCleanupBans)
		r.Put("/bans/rule", s.handleSaveBanRule)
		r.Get("/bans/preview", s.handlePreviewBanRule)
		r.Post("/bans/preview", s.handlePreviewBanRule)
		r.Post("/bans/evaluate", s.handleEvaluateBanRule)

		// Fail2ban Security Management
		r.Get("/fail2ban/status", s.handleFail2banStatus)
		r.Get("/fail2ban/jails/{jail}/filter", s.handleFail2banFilter)
		r.Get("/fail2ban/events", s.handleFail2banEvents)
		r.Get("/fail2ban/candidates", s.handleFail2banCandidates)
		r.Post("/fail2ban/ban", s.handleFail2banBan)
		r.Post("/fail2ban/unban", s.handleFail2banUnban)
		r.Post("/fail2ban/jails", s.handleFail2banSaveJail)
		r.Post("/fail2ban/reload", s.handleFail2banReload)
	})

	// Embedded SPA static files (support GET + HEAD for uptime probes)
	if staticFS != nil {
		fileServer := http.FileServer(http.FS(staticFS))
		spaHandler := func(w http.ResponseWriter, r *http.Request) {
			path := strings.TrimPrefix(r.URL.Path, "/")
			if path == "" {
				path = "index.html"
			}
			if _, err := fs.Stat(staticFS, path); err != nil {
				r.URL.Path = "/"
				w.Header().Set("Cache-Control", "no-cache")
			} else if strings.HasPrefix(path, "assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			} else if path == "index.html" {
				w.Header().Set("Cache-Control", "no-cache")
			}
			fileServer.ServeHTTP(w, r)
		}
		r.Get("/*", spaHandler)
		r.Head("/*", spaHandler)
	}

	return r
}

func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		next.ServeHTTP(w, r)
	})
}

func maxBodySizeMiddleware(limit int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, limit)
			}
			next.ServeHTTP(w, r)
		})
	}
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

type queryWindow struct {
	From     int64
	To       int64
	PrevFrom int64
	PrevTo   int64
	UseMin   bool // true => agg_minute, false => agg_hour
	Host     string
	Duration int64
}

func parseWindow(r *http.Request) queryWindow {
	return windowAt(r, time.Now().Unix())
}

func windowAt(r *http.Request, now int64) queryWindow {
	rng := r.URL.Query().Get("range")
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	if host == "all" {
		host = ""
	}

	var dur int64
	useMin := false
	switch rng {
	case "1h":
		dur = 3600
		useMin = true
	case "6h":
		dur = 6 * 3600
		useMin = true
	case "24h", "":
		dur = 24 * 3600
		useMin = true
	case "7d":
		dur = 7 * 86400
	case "30d":
		dur = 30 * 86400
	case "90d":
		dur = 90 * 86400
	default:
		dur = 24 * 3600
		useMin = true
	}

	// Include the live bucket and exactly the requested number of buckets.
	// Keep the comparison period disjoint even at a minute/hour boundary.
	step := int64(3600)
	if useMin {
		step = 60
	}
	from := now - now%step + step - dur
	return queryWindow{
		From:     from,
		To:       now,
		PrevFrom: from - dur,
		PrevTo:   from - 1,
		UseMin:   useMin,
		Host:     host,
		Duration: dur,
	}
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	initialized := s.auth.HasAdmin()
	user, err := s.auth.VerifyRequest(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"initialized":   initialized,
		"authenticated": err == nil && user != nil,
		"user":          user,
		"mock_mode":     s.mockMode,
	})
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数无效")
		return
	}
	if err := s.auth.CreateAdmin(body.Username, body.Password); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ip := auth.ClientIP(r)
	tok, u, ttl, err := s.auth.Authenticate(ip, r.UserAgent(), body.Username, body.Password, true)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "初始化成功但登录失败")
		return
	}
	s.auth.SetSessionCookie(w, tok, ttl)
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Remember bool   `json:"remember"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数无效")
		return
	}
	ip := auth.ClientIP(r)
	tok, u, ttl, err := s.auth.Authenticate(ip, r.UserAgent(), body.Username, body.Password, body.Remember)
	if err != nil {
		code := http.StatusUnauthorized
		if ttl > 0 {
			code = http.StatusTooManyRequests
		}
		writeJSON(w, code, map[string]any{
			"error":         err.Error(),
			"retry_after_s": int(ttl.Seconds()),
		})
		return
	}
	s.auth.SetSessionCookie(w, tok, ttl)
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	s.auth.ClearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"user":      auth.UserFromContext(r.Context()),
		"mock_mode": s.mockMode,
	})
}

func (s *Server) handleUpdateCredentials(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFromContext(r.Context())
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewUsername     string `json:"new_username"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数无效")
		return
	}
	if err := s.auth.UpdateCredentials(u.ID, body.CurrentPassword, body.NewUsername, body.NewPassword); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.auth.ClearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "账号凭证已更新，请重新登录"})
}
