package foxauth_test

import (
	"net/http/httptest"
	"net/netip"
	"testing"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
)

func TestClientIP(t *testing.T) {
	env := newTestAuth(t, func(c *foxauth.Config) {
		c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
		c.ClientIPHeader = "CF-Connecting-IP"
	})
	for _, tc := range []struct {
		name, peer string
		headers    map[string]string
		want       string
	}{
		{"direct untrusted peer", "198.51.100.7:4000", map[string]string{"X-Forwarded-For": "203.0.113.9", "CF-Connecting-IP": "203.0.113.9"}, "198.51.100.7"},
		{"trusted peer, forwarded for", "10.0.0.1:4000", map[string]string{"X-Forwarded-For": "203.0.113.9"}, "203.0.113.9"},
		{"trusted peer, client IP header", "10.0.0.1:4000", map[string]string{"CF-Connecting-IP": "203.0.113.9"}, "203.0.113.9"},
		{"untrusted hop then trusted hops", "10.0.0.1:4000", map[string]string{"X-Forwarded-For": "203.0.113.9, 10.1.1.1, 10.2.2.2"}, "203.0.113.9"},
		{"header ignored beside an untrusted hop", "10.0.0.1:4000", map[string]string{"X-Forwarded-For": "203.0.113.9", "CF-Connecting-IP": "192.0.2.66"}, "203.0.113.9"},
		{"header ignored beside untrusted then trusted hop", "10.0.0.1:4000", map[string]string{"X-Forwarded-For": "203.0.113.9, 10.1.1.1", "CF-Connecting-IP": "192.0.2.66"}, "203.0.113.9"},
		{"chain trusted throughout uses the header", "10.0.0.1:4000", map[string]string{"X-Forwarded-For": "10.1.1.1, 10.2.2.2", "CF-Connecting-IP": "192.0.2.66"}, "192.0.2.66"},
		{"malformed hop ends the walk, header unused", "10.0.0.1:4000", map[string]string{"X-Forwarded-For": "garbage, 10.2.2.2", "CF-Connecting-IP": "192.0.2.66"}, "10.2.2.2"},
		{"malformed last hop gives the peer", "10.0.0.1:4000", map[string]string{"X-Forwarded-For": "garbage", "CF-Connecting-IP": "192.0.2.66"}, "10.0.0.1"},
		{"trusted hops only, no header", "10.0.0.1:4000", map[string]string{"X-Forwarded-For": "10.1.1.1, 10.2.2.2"}, "10.1.1.1"},
		{"untrusted address in the chain", "10.0.0.1:4000", map[string]string{"X-Forwarded-For": "192.0.2.1, 203.0.113.9, 10.2.2.2"}, "203.0.113.9"},
		{"malformed forwarded for", "10.0.0.1:4000", map[string]string{"X-Forwarded-For": "not-an-address"}, "10.0.0.1"},
		{"malformed client IP header", "10.0.0.1:4000", map[string]string{"CF-Connecting-IP": "nope"}, "10.0.0.1"},
		{"no headers", "10.0.0.1:4000", nil, "10.0.0.1"},
		{"IPv4-mapped peer is unmapped", "[::ffff:10.0.0.1]:4000", map[string]string{"X-Forwarded-For": "203.0.113.9"}, "203.0.113.9"},
		{"IPv6 client", "10.0.0.1:4000", map[string]string{"X-Forwarded-For": "2001:db8::1"}, "2001:db8::1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			req.RemoteAddr = tc.peer
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			if got := env.Auth.ClientIP(req); got != netip.MustParseAddr(tc.want) {
				t.Fatalf("got %v, want %s", got, tc.want)
			}
		})
	}
}

func TestClientIPWithoutTrustedProxiesIsThePeer(t *testing.T) {
	env := newTestAuth(t, nil)
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "198.51.100.7:4000"
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	if got := env.Auth.ClientIP(req); got != netip.MustParseAddr("198.51.100.7") {
		t.Fatalf("got %v", got)
	}
}
