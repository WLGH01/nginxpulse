package config

import (
	"flag"
	"os"
	"strings"
)

type Config struct {
	ListenAddr   string
	DataDir      string
	DBPath       string
	NginxDir     string
	LogPaths     []string
	GeoIPPath    string
	NPMDBPath    string
	JWTSecret    string
	AdminUser    string
	AdminPass    string
	MockMode     bool
	CookieSecure bool
}

func Load() *Config {
	cfg := &Config{}

	defaultListen := envOr("LISTEN_ADDR", ":8090")
	defaultDataDir := envOr("DATA_DIR", "./data")
	defaultNginxDir := envOr("NGINX_DIR", "/etc/nginx/pulse")
	defaultLogPaths := envOr("NGINX_LOG_PATHS", "")
	defaultGeoIP := envOr("GEOIP_DB_PATH", "./data/ip2region.xdb")
	defaultNPMDB := envOr("NPM_DB_PATH", "")
	defaultJWTSecret := envOr("JWT_SECRET", "")
	defaultAdminUser := envOr("ADMIN_USER", "")
	defaultAdminPass := envOr("ADMIN_PASS", "")
	defaultMock := envOr("MOCK_MODE", "") == "true" || envOr("MOCK_MODE", "") == "1"
	defaultCookieSecure := envOr("COOKIE_SECURE", "") == "true"

	var logPathsStr string
	flag.StringVar(&cfg.ListenAddr, "listen", defaultListen, "HTTP listen address")
	flag.StringVar(&cfg.DataDir, "data-dir", defaultDataDir, "Data directory for SQLite and assets")
	flag.StringVar(&cfg.NginxDir, "nginx-dir", defaultNginxDir, "Directory for managed Nginx proxy configs")
	flag.StringVar(&logPathsStr, "log-paths", defaultLogPaths, "Comma-separated Nginx JSON access log file paths")
	flag.StringVar(&cfg.GeoIPPath, "geoip", defaultGeoIP, "Path to ip2region.xdb file")
	flag.StringVar(&cfg.NPMDBPath, "npm-db", defaultNPMDB, "Path to Nginx Proxy Manager database.sqlite (read-only sync)")
	flag.StringVar(&cfg.JWTSecret, "jwt-secret", defaultJWTSecret, "JWT signing secret (auto-generated if empty)")
	flag.BoolVar(&cfg.MockMode, "mock", defaultMock, "Enable mock data generator mode")
	flag.BoolVar(&cfg.CookieSecure, "cookie-secure", defaultCookieSecure, "Set Secure flag on auth cookie")
	flag.Parse()

	cfg.AdminUser = defaultAdminUser
	cfg.AdminPass = defaultAdminPass
	cfg.DBPath = strings.TrimRight(cfg.DataDir, "/\\") + "/nginx-pulse.db"

	if logPathsStr != "" {
		for _, p := range strings.Split(logPathsStr, ",") {
			p = strings.TrimSpace(p)
			if p != "" {
				cfg.LogPaths = append(cfg.LogPaths, p)
			}
		}
	}

	return cfg
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
