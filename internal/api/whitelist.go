package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"nginx-pulse/internal/auth"
)

const whitelistSettingKey = "ip_whitelist"

var reWhitelistDomain = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)

type geoWhitelistRule struct {
	Province string
	ISP      string
}

type ipWhitelist struct {
	raw      []string
	exactSet map[string]struct{}
	exacts   []string
	nets     []*net.IPNet
	domains  []string
	geoRules []geoWhitelistRule
	geo      geoLocator
}

func isValidDomainEntry(tok string) bool {
	if len(tok) > 253 || !reWhitelistDomain.MatchString(tok) {
		return false
	}
	// Require at least one ASCII letter in the last label (TLD) so malformed IPv4 like 999.999.999.999 is rejected.
	idx := strings.LastIndexByte(tok, '.')
	if idx < 0 || idx >= len(tok)-1 {
		return false
	}
	tld := tok[idx+1:]
	for i := 0; i < len(tld); i++ {
		c := tld[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return true
		}
	}
	return false
}

func normalizeGeoToken(tok string) (string, bool) {
	low := strings.ToLower(tok)
	if !strings.HasPrefix(low, "geo:") {
		return "", false
	}
	body := strings.TrimSpace(tok[4:])
	if body == "" {
		return "", false
	}
	parts := strings.SplitN(body, "/", 2)
	prov := strings.TrimSpace(parts[0])
	prov = strings.TrimSuffix(prov, "省")
	prov = strings.TrimSuffix(prov, "市")
	if prov == "" {
		return "", false
	}
	if len(parts) == 2 {
		isp := strings.TrimSpace(parts[1])
		if isp != "" {
			return "geo:" + prov + "/" + isp, true
		}
	}
	return "geo:" + prov, true
}

func parseGeoRule(entry string) (geoWhitelistRule, bool) {
	if !strings.HasPrefix(strings.ToLower(entry), "geo:") {
		return geoWhitelistRule{}, false
	}
	body := strings.TrimSpace(entry[4:])
	parts := strings.SplitN(body, "/", 2)
	prov := strings.TrimSpace(parts[0])
	if prov == "" {
		return geoWhitelistRule{}, false
	}
	var isp string
	if len(parts) == 2 {
		isp = strings.TrimSpace(parts[1])
	}
	return geoWhitelistRule{Province: prov, ISP: isp}, true
}

// parseWhitelistEntries splits raw IP/CIDR/domain/geo entries on commas, semicolons, or whitespace,
// validates each token, normalizes it, and returns a deduplicated slice.
func parseWhitelistEntries(inputs []string) ([]string, error) {
	seen := make(map[string]struct{}, len(inputs))
	out := make([]string, 0, len(inputs))

	for _, chunk := range inputs {
		tokens := strings.FieldsFunc(chunk, func(r rune) bool {
			return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
		})
		for _, tok := range tokens {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			var normalized string
			if ip := net.ParseIP(tok); ip != nil {
				normalized = ip.String()
			} else if _, ipNet, err := net.ParseCIDR(tok); err == nil {
				normalized = ipNet.String()
			} else if geoNorm, ok := normalizeGeoToken(tok); ok {
				normalized = geoNorm
			} else if isValidDomainEntry(tok) {
				normalized = strings.ToLower(tok)
			} else {
				return nil, fmt.Errorf("无效的 IP、CIDR、域名或地区规则: %s", tok)
			}
			if _, exists := seen[normalized]; !exists {
				seen[normalized] = struct{}{}
				out = append(out, normalized)
			}
		}
	}
	return out, nil
}

func buildIPWhitelist(entries []string) *ipWhitelist {
	return buildIPWhitelistWithContext(entries, nil, nil)
}

func buildIPWhitelistWithContext(entries []string, ddnsIPs map[string][]string, geo geoLocator) *ipWhitelist {
	wl := &ipWhitelist{
		raw:      make([]string, 0, len(entries)),
		exactSet: make(map[string]struct{}, len(entries)),
		exacts:   make([]string, 0, len(entries)),
		nets:     make([]*net.IPNet, 0),
		domains:  make([]string, 0),
		geoRules: make([]geoWhitelistRule, 0),
		geo:      geo,
	}
	addExact := func(norm string) {
		if _, ok := wl.exactSet[norm]; !ok {
			wl.exactSet[norm] = struct{}{}
			wl.exacts = append(wl.exacts, norm)
		}
	}
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if ip := net.ParseIP(entry); ip != nil {
			norm := ip.String()
			wl.raw = append(wl.raw, norm)
			addExact(norm)
			continue
		}
		if _, ipNet, err := net.ParseCIDR(entry); err == nil {
			norm := ipNet.String()
			wl.raw = append(wl.raw, norm)
			wl.nets = append(wl.nets, ipNet)
			continue
		}
		if rule, ok := parseGeoRule(entry); ok {
			wl.raw = append(wl.raw, entry)
			wl.geoRules = append(wl.geoRules, rule)
			continue
		}
		if isValidDomainEntry(entry) {
			dom := strings.ToLower(entry)
			wl.raw = append(wl.raw, dom)
			wl.domains = append(wl.domains, dom)
			for _, resolvedIP := range ddnsIPs[dom] {
				addExact(resolvedIP)
			}
		}
	}
	return wl
}

func (w *ipWhitelist) Empty() bool {
	return w == nil || len(w.raw) == 0
}

func (w *ipWhitelist) HasCIDR() bool {
	return w != nil && (len(w.nets) > 0 || len(w.geoRules) > 0)
}

func (w *ipWhitelist) Items() []string {
	if w == nil || len(w.raw) == 0 {
		return []string{}
	}
	out := make([]string, len(w.raw))
	copy(out, w.raw)
	return out
}

func (w *ipWhitelist) Match(ipStr string) bool {
	if w.Empty() {
		return false
	}
	ipStr = strings.TrimSpace(ipStr)
	if ipStr == "" {
		return false
	}
	if _, ok := w.exactSet[ipStr]; ok {
		return true
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	if _, ok := w.exactSet[ip.String()]; ok {
		return true
	}
	for _, n := range w.nets {
		if n.Contains(ip) {
			return true
		}
	}
	if len(w.geoRules) > 0 && w.geo != nil {
		loc := w.geo.Lookup(ip.String())
		for _, r := range w.geoRules {
			if (r.Province == "*" || loc.Province == r.Province) && (r.ISP == "" || loc.ISP == r.ISP || loc.City == r.ISP) {
				return true
			}
		}
	}
	return false
}

// NotInClause returns SQL predicates excluding exact IPs (including resolved DDNS IPs)
// and geo:Province/ISP rules on tables that carry real_ip, province, and isp columns.
func (w *ipWhitelist) NotInClause(col string) (string, []any) {
	if w == nil {
		return "", nil
	}
	var sqlParts strings.Builder
	var args []any

	if len(w.exacts) > 0 {
		placeholders := make([]string, len(w.exacts))
		for i, ip := range w.exacts {
			placeholders[i] = "?"
			args = append(args, ip)
		}
		sqlParts.WriteString(fmt.Sprintf(" AND %s NOT IN (%s)", col, strings.Join(placeholders, ",")))
	}
	for _, r := range w.geoRules {
		if r.Province == "*" && r.ISP != "" {
			sqlParts.WriteString(" AND (isp != ? AND city != ?)")
			args = append(args, r.ISP, r.ISP)
		} else if r.ISP != "" {
			sqlParts.WriteString(" AND NOT (province = ? AND (isp = ? OR city = ?))")
			args = append(args, r.Province, r.ISP, r.ISP)
		} else {
			sqlParts.WriteString(" AND province != ?")
			args = append(args, r.Province)
		}
	}
	return sqlParts.String(), args
}

func (s *Server) snapshotDDNS() map[string][]string {
	s.ddnsMu.RLock()
	defer s.ddnsMu.RUnlock()
	cp := make(map[string][]string, len(s.ddnsIPs))
	for k, v := range s.ddnsIPs {
		cp[k] = append([]string(nil), v...)
	}
	return cp
}

func (s *Server) resolveWhitelistDomains(ctx context.Context) map[string][]string {
	raw := s.store.GetSetting(whitelistSettingKey, "")
	if strings.TrimSpace(raw) == "" {
		return map[string][]string{}
	}
	entries, err := parseWhitelistEntries([]string{raw})
	if err != nil {
		return s.snapshotDDNS()
	}

	var domains []string
	for _, e := range entries {
		if net.ParseIP(e) == nil {
			if _, _, cErr := net.ParseCIDR(e); cErr != nil {
				if _, ok := parseGeoRule(e); !ok && isValidDomainEntry(e) {
					domains = append(domains, e)
				}
			}
		}
	}
	if len(domains) == 0 {
		return map[string][]string{}
	}

	for _, dom := range domains {
		lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		ips, err := net.DefaultResolver.LookupIP(lookupCtx, "ip", dom)
		cancel()
		if err != nil || len(ips) == 0 {
			continue // keep cached IPs on transient DNS failure
		}
		seen := make(map[string]struct{}, len(ips))
		resolved := make([]string, 0, len(ips))
		for _, ip := range ips {
			norm := ip.String()
			if _, ok := seen[norm]; !ok {
				seen[norm] = struct{}{}
				resolved = append(resolved, norm)
			}
		}
		s.ddnsMu.Lock()
		s.ddnsIPs[dom] = resolved
		s.ddnsVer++
		s.ddnsMu.Unlock()
	}

	out := make(map[string][]string, len(domains))
	s.ddnsMu.RLock()
	for _, dom := range domains {
		if list := s.ddnsIPs[dom]; len(list) > 0 {
			out[dom] = append([]string(nil), list...)
		}
	}
	s.ddnsMu.RUnlock()
	return out
}

func (s *Server) loadWhitelist() *ipWhitelist {
	raw := s.store.GetSetting(whitelistSettingKey, "")
	s.ddnsMu.RLock()
	ver := s.ddnsVer
	s.ddnsMu.RUnlock()

	s.wlMu.RLock()
	if s.wlCache != nil && s.wlCacheRaw == raw && s.wlCacheVer == ver {
		cached := s.wlCache
		s.wlMu.RUnlock()
		return cached
	}
	s.wlMu.RUnlock()

	var compiled *ipWhitelist
	if strings.TrimSpace(raw) == "" {
		compiled = buildIPWhitelistWithContext(nil, nil, s.geo)
	} else if entries, err := parseWhitelistEntries([]string{raw}); err != nil {
		compiled = buildIPWhitelistWithContext(nil, nil, s.geo)
	} else {
		compiled = buildIPWhitelistWithContext(entries, s.snapshotDDNS(), s.geo)
	}

	s.wlMu.Lock()
	s.wlCache = compiled
	s.wlCacheRaw = raw
	s.wlCacheVer = ver
	s.wlMu.Unlock()
	return compiled
}

func (s *Server) saveWhitelist(inputs []string) ([]string, error) {
	normalized, err := parseWhitelistEntries(inputs)
	if err != nil {
		return nil, err
	}
	if err := s.store.SetSetting(whitelistSettingKey, strings.Join(normalized, ",")); err != nil {
		return nil, err
	}
	if s.parentCtx != nil {
		s.resolveWhitelistDomains(s.parentCtx)
	} else {
		s.resolveWhitelistDomains(context.Background())
	}
	return normalized, s.syncNginxBlockedIPs(context.Background())
}

func (s *Server) handleGetWhitelist(w http.ResponseWriter, r *http.Request) {
	wl := s.loadWhitelist()
	writeJSON(w, http.StatusOK, map[string]any{
		"items":            wl.Items(),
		"current_ip":       auth.ClientIP(r),
		"resolved_domains": s.snapshotDDNS(),
	})
}

func (s *Server) handleUpdateWhitelist(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Items []string `json:"items"`
		Text  string   `json:"text"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	inputs := body.Items
	if len(inputs) == 0 && strings.TrimSpace(body.Text) != "" {
		inputs = []string{body.Text}
	}
	normalized, err := s.saveWhitelist(inputs)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"items":            normalized,
		"resolved_domains": s.snapshotDDNS(),
	})
}

func (s *Server) handleAddWhitelist(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IP string `json:"ip"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	toAdd, err := parseWhitelistEntries([]string{body.IP})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(toAdd) == 0 {
		writeErr(w, http.StatusBadRequest, "请输入有效的 IP、CIDR 网段、域名或地区规则")
		return
	}
	cur := s.loadWhitelist().Items()
	merged := append(cur, toAdd...)
	normalized, err := s.saveWhitelist(merged)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"items":            normalized,
		"resolved_domains": s.snapshotDDNS(),
	})
}

func (s *Server) handleRemoveWhitelist(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IP string `json:"ip"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	target := strings.TrimSpace(body.IP)
	if target == "" {
		writeErr(w, http.StatusBadRequest, "内容不能为空")
		return
	}
	if norm, err := parseWhitelistEntries([]string{target}); err == nil && len(norm) == 1 {
		target = norm[0]
	}

	cur := s.loadWhitelist().Items()
	next := make([]string, 0, len(cur))
	for _, item := range cur {
		if item != target {
			next = append(next, item)
		}
	}
	normalized, err := s.saveWhitelist(next)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"items":            normalized,
		"resolved_domains": s.snapshotDDNS(),
	})
}
