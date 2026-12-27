package mockgen

import (
	"context"
	"log"
	"math/rand"
	"time"

	"nginx-pulse/internal/db"
	"nginx-pulse/internal/ingest"
)

type mockDomain struct {
	host   string
	alias  string
	group  string
	target string
	uris   []string
}

var mockDomains = []mockDomain{
	{host: "media.example", alias: "媒体中心", group: "Demo", target: "http://127.0.0.1:8001", uris: []string{"/video/stream.mkv", "/library/latest", "/images/cover", "/player"}},
	{host: "studio.example", alias: "工作区", group: "Demo", target: "http://127.0.0.1:8002", uris: []string{"/projects", "/preview", "/history", "/ws"}},
	{host: "status.example", alias: "服务监控", group: "Demo", target: "http://127.0.0.1:8003", uris: []string{"/api/health", "/api/ping", "/assets/app.js", "/"}},
	{host: "api.example", alias: "开放接口", group: "Demo", target: "http://127.0.0.1:8004", uris: []string{"/api/sync", "/v1/catalog", "/notifications", "/"}},
	{host: "docs.example", alias: "文档中心", group: "Demo", target: "http://127.0.0.1:8005", uris: []string{"/guide/start", "/reference", "/assets/main.css"}},
	{host: "files.example", alias: "文件服务", group: "Demo", target: "http://127.0.0.1:8006", uris: []string{"/v1/files", "/v1/preview", "/login"}},
}

type mockGeo struct {
	ip, country, province, city, isp string
}

// All visitor addresses belong to documentation networks. Locations are illustrative.
var mockGeos = []mockGeo{
	{"192.0.2.11", "中国", "广东", "深圳市", "电信"},
	{"192.0.2.12", "中国", "广东", "广州市", "联通"},
	{"192.0.2.13", "中国", "北京", "北京市", "移动"},
	{"192.0.2.14", "中国", "浙江", "杭州市", "电信"},
	{"192.0.2.15", "中国", "江苏", "南京市", "移动"},
	{"192.0.2.16", "中国", "四川", "成都市", "电信"},
	{"192.0.2.17", "中国", "湖北", "武汉市", "联通"},
	{"198.51.100.18", "日本", "东京都", "东京", "Demo CDN"},
	{"198.51.100.19", "新加坡", "新加坡", "新加坡", "Demo Cloud"},
	{"203.0.113.20", "德国", "黑森", "法兰克福", "Demo Cloud"},
	{"203.0.113.21", "加拿大", "安大略", "多伦多", "Demo CDN"},
}

var mockUAs = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 Version/18.0 Safari/605.1.15",
	"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1",
	"Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Edg/131.0.0.0",
	"MediaPlayer/1.0 (iOS)",
	"curl/8.7.1",
	"python-requests/2.32.3",
	"Go-http-client/2.0",
	"Mozilla/5.0 (compatible; Googlebot/2.1)",
	"",
}

var mockReferers = []string{
	"", "", "", "",
	"https://docs.example/",
	"https://studio.example/",
	"https://media.example/",
	"https://status.example/",
}

func Start(ctx context.Context, store *db.Store, pipeline *ingest.Pipeline) <-chan struct{} {
	now := time.Now().Unix()
	for i, d := range mockDomains {
		_, _ = store.DB.Exec(`
			INSERT INTO domains(host, alias, group_tag, enabled, auto_discovered, source, npm_id, forward_target, ssl_forced, http2_support, websocket, first_seen_at, last_seen_at)
			VALUES(?, ?, ?, 1, 0, 'npm', ?, ?, 1, 1, 1, ?, ?)
			ON CONFLICT(host) DO NOTHING
		`, d.host, d.alias, d.group, i+1, d.target, now-86400, now)
	}

	var existing int
	_ = store.DB.QueryRow(`SELECT COUNT(*) FROM access_logs`).Scan(&existing)
	if existing == 0 {
		log.Printf("[mock] seeding 24h realistic sample data...")
		rng := rand.New(rand.NewSource(time.Now().UnixNano()))
		batch := make([]*ingest.ParsedLog, 0, 200)
		for i := 0; i < 1800; i++ {
			offset := int64(rng.Intn(24 * 3600))
			batch = append(batch, makeEntry(rng, now-offset))
			if len(batch) >= 200 {
				_ = pipeline.FlushBatch(batch)
				batch = batch[:0]
			}
		}
		if len(batch) > 0 {
			_ = pipeline.FlushBatch(batch)
		}
		log.Printf("[mock] seeded 1800 sample requests")
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		rng := rand.New(rand.NewSource(time.Now().UnixNano() + 42))
		ticker := time.NewTicker(1500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				n := 1 + rng.Intn(4)
				for i := 0; i < n; i++ {
					if !pipeline.Enqueue(ctx, makeEntry(rng, time.Now().Unix())) {
						return
					}
				}
			}
		}
	}()
	return done
}

func makeEntry(rng *rand.Rand, ts int64) *ingest.ParsedLog {
	d := mockDomains[rng.Intn(len(mockDomains))]
	g := mockGeos[rng.Intn(len(mockGeos))]
	uri := d.uris[rng.Intn(len(d.uris))]
	ua := mockUAs[rng.Intn(len(mockUAs))]
	ref := mockReferers[rng.Intn(len(mockReferers))]

	osName, browser, deviceType, isBot, botName := ingest.ParseUA(ua)
	refHost := ingest.ExtractRefererHost(ref)

	status := 200
	p := rng.Float64()
	switch {
	case p < 0.78:
		status = 200
	case p < 0.86:
		status = 304
	case p < 0.90:
		status = 404
	case p < 0.93:
		status = 403
	case p < 0.96:
		status = 499
	case p < 0.985:
		status = 502
	default:
		status = 500
	}

	reqTime := 0.015 + rng.Float64()*0.18
	if rng.Float64() < 0.12 {
		reqTime = 0.55 + rng.Float64()*1.8
	}
	upTime := reqTime * (0.45 + rng.Float64()*0.4)

	bytesSent := int64(1200 + rng.Intn(95000))
	if d.host == "media.example" {
		bytesSent = int64(150000 + rng.Intn(4500000))
	}

	return &ingest.ParsedLog{
		Ts:            ts,
		Host:          d.host,
		RealIP:        g.ip,
		ProxyChain:    "cf:" + g.ip + " | remote:192.0.2.1",
		Country:       g.country,
		Province:      g.province,
		City:          g.city,
		ISP:           g.isp,
		Method:        "GET",
		URI:           uri,
		Status:        status,
		BytesSent:     bytesSent,
		RequestLength: int64(220 + rng.Intn(1800)),
		RequestTime:   reqTime,
		UpstreamTime:  upTime,
		UpstreamAddr:  d.target[7:],
		Protocol:      "HTTP/2.0",
		RefererHost:   refHost,
		Referer:       ref,
		OS:            osName,
		Browser:       browser,
		DeviceType:    deviceType,
		IsBot:         isBot,
		BotName:       botName,
		UserAgent:     ua,
	}
}
