package ingest

import (
	"encoding/json"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"nginx-pulse/internal/geoip"
)

type RawLog struct {
	Time          string  `json:"time"`
	RemoteAddr    string  `json:"remote_addr"`
	XForwardedFor string  `json:"x_forwarded_for"`
	CFIP          string  `json:"cf_ip"`
	Host          string  `json:"host"`
	Method        string  `json:"method"`
	URI           string  `json:"uri"`
	Status        int     `json:"status"`
	BytesSent     int64   `json:"bytes_sent"`
	RequestLength int64   `json:"request_length"`
	RequestTime   float64 `json:"request_time"`
	UpstreamTime  any     `json:"upstream_time"`
	UpstreamAddr  string  `json:"upstream_addr"`
	Protocol      string  `json:"protocol"`
	Referer       string  `json:"referer"`
	UserAgent     string  `json:"user_agent"`
}

type ParsedLog struct {
	// Set only for records read from a file, never for synthetic traffic.
	checkpoint tailCheckpoint

	Ts            int64
	Host          string
	RealIP        string
	ProxyChain    string
	Country       string
	Province      string
	City          string
	ISP           string
	Method        string
	URI           string
	Status        int
	BytesSent     int64
	RequestLength int64
	RequestTime   float64
	UpstreamTime  float64 // -1 if no upstream
	UpstreamAddr  string
	Protocol      string
	RefererHost   string
	Referer       string
	OS            string
	Browser       string
	DeviceType    string
	IsBot         int
	BotName       string
	IsStream      int
	UserAgent     string
}

func ParseLine(line []byte, geo *geoip.Resolver) (*ParsedLog, error) {
	var raw RawLog
	if err := json.Unmarshal(line, &raw); err != nil {
		return nil, err
	}

	ts := time.Now().Unix()
	if raw.Time != "" {
		if t, err := time.Parse(time.RFC3339, raw.Time); err == nil {
			ts = t.Unix()
		} else if t, err := time.Parse("2006-01-02T15:04:05-07:00", raw.Time); err == nil {
			ts = t.Unix()
		}
	}

	host := strings.ToLower(strings.TrimSpace(raw.Host))
	if idx := strings.IndexByte(host, ':'); idx > 0 {
		host = host[:idx]
	}
	if host == "" {
		host = "unknown"
	}

	realIP, proxyChain := ExtractRealIP(raw.CFIP, raw.XForwardedFor, raw.RemoteAddr)
	loc := geo.Lookup(realIP)

	uri := raw.URI
	if idx := strings.IndexByte(uri, '?'); idx > 0 {
		uri = uri[:idx]
	}
	if uri == "" {
		uri = "/"
	}
	uri = NormalizeURI(uri)
	if len(uri) > 256 {
		uri = uri[:256]
	}

	isStream := DetectStream(raw.Status, uri, raw.BytesSent, raw.RequestTime)

	upTime := ParseUpstreamTime(raw.UpstreamTime)
	upAddr := strings.TrimSpace(raw.UpstreamAddr)
	if upAddr == "-" {
		upAddr = ""
	}

	ref := strings.TrimSpace(raw.Referer)
	if ref == "-" {
		ref = ""
	}
	refHost := ExtractRefererHost(ref)

	ua := strings.TrimSpace(raw.UserAgent)
	if ua == "-" {
		ua = ""
	}
	osName, browser, deviceType, isBot, botName := ParseUA(ua)

	return &ParsedLog{
		Ts:            ts,
		Host:          host,
		RealIP:        realIP,
		ProxyChain:    proxyChain,
		Country:       loc.Country,
		Province:      loc.Province,
		City:          loc.City,
		ISP:           loc.ISP,
		Method:        strings.ToUpper(strings.TrimSpace(raw.Method)),
		URI:           uri,
		Status:        raw.Status,
		BytesSent:     max(0, raw.BytesSent),
		RequestLength: max(0, raw.RequestLength),
		RequestTime:   max(0, raw.RequestTime),
		UpstreamTime:  upTime,
		UpstreamAddr:  upAddr,
		Protocol:      strings.TrimSpace(raw.Protocol),
		RefererHost:   refHost,
		Referer:       truncate(ref, 256),
		OS:            osName,
		Browser:       browser,
		DeviceType:    deviceType,
		IsBot:         isBot,
		BotName:       botName,
		IsStream:      isStream,
		UserAgent:     truncate(ua, 320),
	}, nil
}

// Use the same address as Nginx geo. Forwarding headers are diagnostic only.
func ExtractRealIP(cfIP, xff, remoteAddr string) (realIP string, proxyChain string) {
	cfIP = cleanIP(cfIP)
	remoteAddr = cleanIP(remoteAddr)

	var chain []string
	if cfIP != "" {
		chain = append(chain, "cf:"+cfIP)
	}
	var xffIPs []string
	if strings.TrimSpace(xff) != "" && xff != "-" {
		for _, part := range strings.Split(xff, ",") {
			p := cleanIP(part)
			if p != "" {
				xffIPs = append(xffIPs, p)
			}
		}
		if len(xffIPs) > 0 {
			chain = append(chain, "xff:"+strings.Join(xffIPs, ","))
		}
	}
	if remoteAddr != "" {
		chain = append(chain, "remote:"+remoteAddr)
	}
	proxyChain = strings.Join(chain, " | ")

	if ip := net.ParseIP(remoteAddr); ip != nil {
		return ip.String(), proxyChain
	}
	return "0.0.0.0", proxyChain
}

func cleanIP(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || s == "-" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		return host
	}
	return s
}

// ParseUpstreamTime handles "-", "", float, or comma-separated multi values like "0.012, 0.034".
func ParseUpstreamTime(v any) float64 {
	if v == nil {
		return -1
	}
	switch val := v.(type) {
	case float64:
		if val < 0 {
			return -1
		}
		return val
	case string:
		s := strings.TrimSpace(val)
		if s == "" || s == "-" {
			return -1
		}
		var sum float64
		var found bool
		for _, part := range strings.Split(s, ",") {
			part = strings.TrimSpace(part)
			if part == "" || part == "-" {
				continue
			}
			if f, err := strconv.ParseFloat(part, 64); err == nil && f >= 0 {
				sum += f
				found = true
			}
		}
		if !found {
			return -1
		}
		return sum
	default:
		return -1
	}
}

func ExtractRefererHost(ref string) string {
	if ref == "" {
		return ""
	}
	u, err := url.Parse(ref)
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

type botPattern struct {
	substr string
	name   string
	kind   string
}

var uaBotPatterns = []botPattern{
	{"googlebot", "Googlebot", "爬虫"},
	{"bingbot", "Bingbot", "爬虫"},
	{"baiduspider", "Baiduspider", "爬虫"},
	{"yandexbot", "YandexBot", "爬虫"},
	{"bytespider", "Bytespider", "爬虫"},
	{"gptbot", "GPTBot", "爬虫"},
	{"claudebot", "ClaudeBot", "爬虫"},
	{"ahrefsbot", "AhrefsBot", "爬虫"},
	{"semrushbot", "SemrushBot", "爬虫"},
	{"censysinspect", "Censys", "扫描器"},
	{"zgrab", "ZGrab", "扫描器"},
	{"masscan", "Masscan", "扫描器"},
	{"nuclei", "Nuclei", "扫描器"},
	{"sqlmap", "SQLMap", "扫描器"},
	{"nikto", "Nikto", "扫描器"},
	{"curl/", "curl", "脚本工具"},
	{"wget/", "Wget", "脚本工具"},
	{"python-requests", "python-requests", "脚本工具"},
	{"python-urllib", "python-urllib", "脚本工具"},
	{"aiohttp", "aiohttp", "脚本工具"},
	{"go-http-client", "Go-http-client", "脚本工具"},
	{"okhttp", "OkHttp", "App/脚本"},
	{"axios/", "Axios", "脚本工具"},
	{"postmanruntime", "Postman", "脚本工具"},
	{"uptimerobot", "UptimeRobot", "监控探针"},
	{"komari", "Komari", "监控探针"},
	{"bot", "Other Bot", "爬虫"},
	{"spider", "Other Spider", "爬虫"},
	{"crawler", "Other Crawler", "爬虫"},
}

var streamURIHints = []string{
	"/ws", "/websocket", "/socket.io", "/notifications/hub", "/hub",
	"/stream", "/videos/", "/audio/", "/playback", "/hls/",
	"/events", "/sse", "/download/", "/live/", "/embywebsocket",
	"/api/clients/v2/rpc",
}

func ParseUA(ua string) (osName, browser, deviceType string, isBot int, botName string) {
	if ua == "" {
		return "未知", "空 UA", "脚本/空UA", 1, "Empty-UA"
	}
	low := strings.ToLower(ua)

	// 1. Bots & CLI scripts
	for _, bp := range uaBotPatterns {
		if strings.Contains(low, bp.substr) {
			return "Bot/Script", bp.name, bp.kind, 1, bp.name
		}
	}

	// 2. OS
	switch {
	case strings.Contains(low, "iphone") || strings.Contains(low, "ipad") || strings.Contains(low, "ios"):
		osName = "iOS"
	case strings.Contains(low, "android"):
		osName = "Android"
	case strings.Contains(low, "windows"):
		osName = "Windows"
	case strings.Contains(low, "mac os x") || strings.Contains(low, "macintosh"):
		osName = "macOS"
	case strings.Contains(low, "linux"):
		osName = "Linux"
	default:
		osName = "其他"
	}

	// 3. Browser / App
	switch {
	case strings.Contains(low, "micromessenger"):
		browser = "微信内置"
	case strings.Contains(low, "infuse") || strings.Contains(low, "emby") || strings.Contains(low, "hills") || strings.Contains(low, "senplayer") || strings.Contains(low, "vidhub") || strings.Contains(low, "jellyfin"):
		browser = "媒体客户端"
	case strings.Contains(low, "bitwarden") || strings.Contains(low, "vaultwarden"):
		browser = "Bitwarden"
	case strings.Contains(low, "fnos") || strings.Contains(low, "trim"):
		browser = "飞牛 App"
	case strings.Contains(low, "edg/") || strings.Contains(low, "edge/"):
		browser = "Edge"
	case strings.Contains(low, "opr/") || strings.Contains(low, "opera"):
		browser = "Opera"
	case strings.Contains(low, "firefox/"):
		browser = "Firefox"
	case strings.Contains(low, "chrome/") || strings.Contains(low, "crios/"):
		browser = "Chrome"
	case strings.Contains(low, "safari/"):
		browser = "Safari"
	default:
		browser = "其他"
	}

	// 4. Device type
	switch {
	case browser == "媒体客户端" || browser == "微信内置" || browser == "Bitwarden" || browser == "飞牛 App":
		deviceType = "App"
	case strings.Contains(low, "ipad") || strings.Contains(low, "tablet"):
		deviceType = "平板"
	case strings.Contains(low, "mobile") || strings.Contains(low, "iphone") || (strings.Contains(low, "android") && !strings.Contains(low, "tv")):
		deviceType = "移动端"
	default:
		deviceType = "PC"
	}

	return osName, browser, deviceType, 0, ""
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

// DetectStream identifies WebSocket upgrades, SSE, media streams, or large file transfers
// so they don't skew short-request latency metrics or trigger false slow/error alerts.
func DetectStream(status int, uri string, bytesSent int64, reqTime float64) int {
	if status == 101 || status == 206 {
		return 1
	}
	if bytesSent >= 5*1024*1024 {
		return 1
	}
	low := strings.ToLower(uri)
	for _, h := range streamURIHints {
		if strings.Contains(low, h) {
			return 1
		}
	}
	if reqTime >= 15.0 && (status == 200 || status == 499) {
		return 1
	}
	return 0
}

// NormalizeURI collapses dynamic numeric IDs, UUIDs, and long hex hashes into {id}
// so URI rankings stay concise and semantically meaningful (e.g. /emby/Items/{id}/Images/Primary).
func NormalizeURI(uri string) string {
	if uri == "/" {
		return uri
	}
	parts := strings.Split(uri, "/")
	for i, seg := range parts {
		if seg == "" {
			continue
		}
		if isNumeric(seg) || isHexOrUUID(seg) {
			parts[i] = "{id}"
		}
	}
	return strings.Join(parts, "/")
}

func isNumeric(s string) bool {
	if len(s) < 2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isHexOrUUID(s string) bool {
	if len(s) < 16 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '-' || c == '_'
		if !isHex {
			return false
		}
	}
	return true
}
