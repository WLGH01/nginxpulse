package geoip

import (
	"log"
	"net"
	"os"
	"strings"
	"sync"

	"github.com/lionsoul2014/ip2region/binding/golang/xdb"
)

type Location struct {
	Country  string
	Province string
	City     string
	ISP      string
}

const maxGeoCacheEntries = 4096

type Resolver struct {
	mu       sync.Mutex
	searcher *xdb.Searcher

	cacheMu sync.RWMutex
	cache   map[string]Location
}

// New opens ip2region.xdb in VectorIndex cache mode (~512KB RAM).
func New(xdbPath string) *Resolver {
	r := &Resolver{
		cache: make(map[string]Location, 256),
	}
	if xdbPath == "" {
		return r
	}
	if _, err := os.Stat(xdbPath); err != nil {
		log.Printf("[geoip] xdb file not found at %s (will fallback to unknown): %v", xdbPath, err)
		return r
	}
	vIndex, err := xdb.LoadVectorIndexFromFile(xdbPath)
	if err != nil {
		log.Printf("[geoip] failed to load VectorIndex from %s: %v", xdbPath, err)
		return r
	}
	searcher, err := xdb.NewWithVectorIndex(xdbPath, vIndex)
	if err != nil {
		log.Printf("[geoip] failed to create searcher: %v", err)
		return r
	}
	log.Printf("[geoip] loaded ip2region VectorIndex (~512KB) from %s", xdbPath)
	r.searcher = searcher
	return r
}

func (r *Resolver) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.searcher != nil {
		r.searcher.Close()
		r.searcher = nil
	}
}

func (r *Resolver) Lookup(ipStr string) Location {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return Location{Country: "未知", Province: "未知", City: "未知", ISP: "未知"}
	}
	if IsPrivateIP(ip) {
		return Location{Country: "内网", Province: "局域网", City: "内网IP", ISP: "内网"}
	}
	ip4 := ip.To4()
	if ip4 == nil {
		// ip2region v2 xdb is IPv4-only
		return Location{Country: "IPv6", Province: "未知", City: "未知", ISP: "IPv6"}
	}
	key := ip4.String()

	r.cacheMu.RLock()
	if loc, ok := r.cache[key]; ok {
		r.cacheMu.RUnlock()
		return loc
	}
	r.cacheMu.RUnlock()

	r.mu.Lock()
	searcher := r.searcher
	if searcher == nil {
		r.mu.Unlock()
		return Location{Country: "未知", Province: "未知", City: "未知", ISP: "未知"}
	}
	region, err := searcher.SearchByStr(key)
	r.mu.Unlock()

	if err != nil || region == "" {
		return Location{Country: "未知", Province: "未知", City: "未知", ISP: "未知"}
	}
	// Format: Country|Region|Province|City|ISP
	parts := strings.Split(region, "|")
	if len(parts) < 5 {
		return Location{Country: "未知", Province: "未知", City: "未知", ISP: "未知"}
	}
	clean := func(s string) string {
		s = strings.TrimSpace(s)
		if s == "" || s == "0" {
			return "未知"
		}
		return s
	}
	country := clean(parts[0])
	province := clean(parts[2])
	city := clean(parts[3])
	isp := clean(parts[4])

	if country == "中国" {
		province = strings.TrimSuffix(province, "省")
		province = strings.TrimSuffix(province, "市")
		province = strings.TrimSuffix(province, "壮族自治区")
		province = strings.TrimSuffix(province, "回族自治区")
		province = strings.TrimSuffix(province, "维吾尔自治区")
		province = strings.TrimSuffix(province, "自治区")
		province = strings.TrimSuffix(province, "特别行政区")
	}

	loc := Location{
		Country:  country,
		Province: province,
		City:     city,
		ISP:      isp,
	}

	r.cacheMu.Lock()
	if len(r.cache) >= maxGeoCacheEntries {
		clear(r.cache)
	}
	r.cache[key] = loc
	r.cacheMu.Unlock()

	return loc
}

func IsPrivateIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}
