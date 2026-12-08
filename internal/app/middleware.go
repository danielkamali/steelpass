package app

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"steelpass/internal/cfaccess"
)

// 'wasm-unsafe-eval' lets libsodium compile its WebAssembly; it does not
// allow JavaScript eval or inline scripts (decision D20).
const csp = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; font-src 'self'; " +
	"connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

func (a *App) headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), clipboard-read=()")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

type ctxKey int

const (
	keyClaims ctxKey = iota
	keyIP
	keyRequest
)

// cloudflare rejects any public request without a valid Access token.
func (a *App) cloudflare(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, err := a.Access.Verify(r.Header.Get(cfaccess.Header), a.Now())
		if err != nil {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return
		}
		// Cf-Connecting-IP is trustworthy only because this listener is
		// loopback-only and the request carried a valid Access token.
		ip, _ := netip.ParseAddr(r.Header.Get("Cf-Connecting-IP"))
		ctx := context.WithValue(r.Context(), keyClaims, claims)
		ctx = context.WithValue(ctx, keyIP, ip)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// allowlist admits management requests only from configured networks.
func (a *App) allowlist(next http.Handler) http.Handler {
	var prefixes []netip.Prefix
	for _, s := range a.Cfg.MgmtAllow {
		if p, err := netip.ParsePrefix(s); err == nil {
			prefixes = append(prefixes, p)
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		ip, perr := netip.ParseAddr(host)
		if err != nil || perr != nil || !containsAny(prefixes, ip.Unmap()) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), keyIP, ip.Unmap())))
	})
}

func containsAny(ps []netip.Prefix, ip netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// csrf: state-changing requests must come from our own origin and carry a
// header a cross-site form can't set. SameSite=Strict cookies are the first line.
func (a *App) csrf(listener string, next http.Handler) http.Handler {
	origin := a.Cfg.PublicOrigin()
	if listener == ListenerMgmt {
		origin = a.Cfg.MgmtOrigin()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if r.Header.Get("Origin") != origin || r.Header.Get("X-SteelPass") != "1" {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func clientIP(r *http.Request) netip.Addr {
	ip, _ := r.Context().Value(keyIP).(netip.Addr)
	return ip
}

func accessClaims(r *http.Request) *cfaccess.Claims {
	c, _ := r.Context().Value(keyClaims).(*cfaccess.Claims)
	return c
}

func (a *App) network(r *http.Request) string {
	return a.Cfg.NetworkLabel(clientIP(r))
}

func clientLabel(r *http.Request) string {
	ua := r.UserAgent()
	browser := "Browser"
	for _, b := range []string{"Edg", "Firefox", "Chrome", "Safari"} {
		if strings.Contains(ua, b+"/") {
			browser = map[string]string{"Edg": "Edge"}[b]
			if browser == "" {
				browser = b
			}
			break
		}
	}
	osName := ""
	for _, o := range []struct{ k, v string }{{"Windows", "Windows"}, {"Mac OS X", "macOS"}, {"Android", "Android"},
		{"iPhone", "iOS"}, {"iPad", "iPadOS"}, {"Linux", "Linux"}} {
		if strings.Contains(ua, o.k) {
			osName = o.v
			break
		}
	}
	if osName == "" {
		return browser
	}
	return browser + " · " + osName
}
