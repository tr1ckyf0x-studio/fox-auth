package foxauth

import (
	"net/http"
	"net/netip"
	"strings"
)

// clientIP is the visitor's address.
//  1. A peer that is not in TrustedProxies is believed as it is; no header counts.
//  2. Otherwise X-Forwarded-For is read from the right while the hops are trusted: each proxy
//     appends the address it saw, so the first untrusted hop is the visitor, and whatever stands
//     left of it may have been written by the visitor. ClientIPHeader is ignored then, because
//     a visitor who reaches the inner proxy directly can send that header with any value.
//  3. Only when every hop was trusted, or there is no X-Forwarded-For, is ClientIPHeader
//     believed (if it is set and parses).
//  4. Otherwise the leftmost trusted hop, or the peer. A malformed hop ends the walk at the last
//     address read, and the header is not used.
//
// An invalid Addr means the peer's address could not be read.
func (a *Auth) clientIP(r *http.Request) netip.Addr {
	peer := parsePeer(r.RemoteAddr)
	if !a.trusted(peer) {
		return peer
	}

	client := peer
	if values := r.Header.Values("X-Forwarded-For"); len(values) > 0 {
		hops := strings.Split(strings.Join(values, ","), ",")
		for i := len(hops) - 1; i >= 0; i-- {
			ip, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
			if err != nil {
				return client
			}
			client = ip.Unmap()
			if !a.trusted(client) {
				return client
			}
		}
	}

	if name := a.cfg.ClientIPHeader; name != "" {
		if ip, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get(name))); err == nil {
			return ip.Unmap()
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
