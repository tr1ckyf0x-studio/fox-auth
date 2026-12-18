package foxauth

import (
	"net/http"
	"net/netip"
	"strings"
)

// clientIP is the visitor's address. The peer's own address is believed unless it is one
// of TrustedProxies; only then are the headers a proxy sets believed, and X-Forwarded-For
// is read from the right, because each proxy appends the address it saw and anything to
// the left of the first untrusted one may have been written by the visitor.
// An invalid Addr means the peer's address could not be read.
func (a *Auth) clientIP(r *http.Request) netip.Addr {
	peer := parsePeer(r.RemoteAddr)
	if !a.trusted(peer) {
		return peer
	}

	if name := a.cfg.ClientIPHeader; name != "" {
		if v := strings.TrimSpace(r.Header.Get(name)); v != "" {
			if ip, err := netip.ParseAddr(v); err == nil {
				return ip.Unmap()
			}
			return peer // a proxy wrote something unreadable: do not guess
		}
	}

	values := r.Header.Values("X-Forwarded-For")
	if len(values) == 0 {
		return peer
	}
	hops := strings.Split(strings.Join(values, ","), ",")
	client := peer
	for i := len(hops) - 1; i >= 0; i-- {
		ip, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			return peer
		}
		client = ip.Unmap()
		if !a.trusted(client) {
			break
		}
	}
	return client
}

func (a *Auth) trusted(ip netip.Addr) bool {
	for _, p := range a.cfg.TrustedProxies {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// parsePeer reads RemoteAddr ("host:port"). IPv4-mapped IPv6 addresses are unmapped,
// or 10.0.0.1 would not match 10.0.0.0/8.
func parsePeer(remoteAddr string) netip.Addr {
	if ap, err := netip.ParseAddrPort(remoteAddr); err == nil {
		return ap.Addr().Unmap()
	}
	if ip, err := netip.ParseAddr(remoteAddr); err == nil {
		return ip.Unmap()
	}
	return netip.Addr{}
}
