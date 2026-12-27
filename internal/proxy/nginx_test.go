package proxy

import (
	"strings"
	"testing"
)

func TestValidateProxyHost(t *testing.T) {
	valid := ProxyHost{
		DomainNames:   []string{"app.example.test", "*.sub.example.test"},
		ForwardScheme: "http",
		ForwardHost:   "127.0.0.1",
		ForwardPort:   8080,
		ClientMaxBody: "100m",
	}
	if err := ValidateProxyHost(valid); err != nil {
		t.Fatalf("expected valid host, got err: %v", err)
	}

	badDomain := valid
	badDomain.DomainNames = []string{"bad.example;\nreturn 200;"}
	if err := ValidateProxyHost(badDomain); err == nil {
		t.Fatal("expected error for directive injection in domain")
	}

	badScheme := valid
	badScheme.ForwardScheme = "ftp"
	if err := ValidateProxyHost(badScheme); err == nil {
		t.Fatal("expected error for invalid scheme")
	}

	badBody := valid
	badBody.ClientMaxBody = "100m; server_tokens on"
	if err := ValidateProxyHost(badBody); err == nil {
		t.Fatal("expected error for invalid client_max_body_size")
	}

	badLoc := valid
	badLoc.CustomLocations = []CustomLocation{{Path: "/api; return 200;"}}
	if err := ValidateProxyHost(badLoc); err == nil {
		t.Fatal("expected error for directive injection in custom location path")
	}

	if err := ValidateRedirectionHost(RedirectionHost{
		DomainNames:   []string{"old.example.test"},
		ForwardScheme: "https",
		ForwardDomain: "new.example.test",
		HTTPCode:      301,
	}); err != nil {
		t.Fatalf("expected valid redirection host, got %v", err)
	}
	if err := ValidateRedirectionHost(RedirectionHost{
		DomainNames:   []string{"old.example.test"},
		ForwardScheme: "https",
		ForwardDomain: "new.example.test;\nreturn 200;",
		HTTPCode:      301,
	}); err == nil {
		t.Fatal("expected error for redirection target injection")
	}

	if err := ValidateDeadHost(DeadHost{DomainNames: []string{"dead.example.test;"}}); err == nil {
		t.Fatal("expected error for dead host domain injection")
	}

	if err := ValidateStreamHost(StreamHost{IncomingPort: 3306, ForwardingHost: "127.0.0.1; bad", ForwardingPort: 3306}); err == nil {
		t.Fatal("expected error for stream forwarding host injection")
	}

	if err := ValidateAccessList(AccessList{Name: "ops", AllowIPs: "10.0.0.1\n192.168.1.0/24", DenyIPs: "all"}); err != nil {
		t.Fatalf("expected valid access list, got %v", err)
	}
	if err := ValidateAccessList(AccessList{Name: "ops", AllowIPs: "10.0.0.1; return 200;"}); err == nil {
		t.Fatal("expected error for access list allow_ips injection")
	}
}

func TestRenderProxyHost(t *testing.T) {
	m := NewManager(nil, "/etc/nginx/pulse", "/tmp/data", "/var/log/nginx/pulse_access.log", true)
	conf := m.renderProxyHost(ProxyHost{
		ID:            1,
		DomainNames:   []string{"demo.example.test"},
		ForwardScheme: "http",
		ForwardHost:   "127.0.0.1",
		ForwardPort:   3000,
		Websocket:     true,
		ProxyTimeout:  60,
		ClientMaxBody: "50m",
	}, map[int64]Certificate{}, map[int64]AccessList{})

	for _, want := range []string{
		"server_name demo.example.test;",
		"proxy_pass http://127.0.0.1:3000;",
		"client_max_body_size 50m;",
		"proxy_set_header Upgrade $http_upgrade;",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("rendered config missing %q:\n%s", want, conf)
		}
	}
}

func TestHTTPChallengeIsLimitedToTokenFiles(t *testing.T) {
	m := NewManager(nil, "/etc/nginx/pulse", "/tmp/data", "/tmp/log", true)
	conf := m.renderProxyHost(ProxyHost{
		ID: 1, DomainNames: []string{"demo.example.test"}, AccessListID: 1,
		ForwardScheme: "http", ForwardHost: "127.0.0.1", ForwardPort: 8080,
	}, nil, map[int64]AccessList{1: {Name: "private", BasicAuthUsers: []BasicAuthUser{{Username: "user", Hash: "hash"}}}})
	_, rest, found := strings.Cut(conf, "location ^~ /.well-known/acme-challenge/ {")
	challenge, business, closed := strings.Cut(rest, "\n  }")
	if !found || !closed || strings.Contains(challenge, "proxy_pass") || !strings.Contains(challenge, "root /var/www/acme;") ||
		!strings.Contains(challenge, "[A-Za-z0-9_-]+$") || !strings.Contains(challenge, "try_files $uri =404;") ||
		!strings.Contains(challenge, "auth_basic off;") || strings.Contains(business, "auth_basic off;") ||
		!strings.Contains(business, `auth_basic "private";`) {
		t.Fatalf("unexpected ACME or access rules:\n%s", conf)
	}
}
