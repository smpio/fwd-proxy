package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

const (
	defaultPort     = 8080
	maxRequestBody  = 10 << 20 // 10 MiB
	upstreamTimeout = 30 * time.Second
)

var hopByHopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func main() {
	logger := log.New(os.Stderr, "[proxy] ", log.LstdFlags|log.Lmicroseconds)
	errLogger := log.New(os.Stderr, "", 0)
	port := flag.Int("port", defaultPort, "port to listen on")
	envAuthToken := os.Getenv("FWD_PROXY_AUTH_TOKEN")
	authToken := flag.String("auth-token", envAuthToken, "required value for X-Fwd-Authorization header (overrides env var)")
	flag.Parse()

	if *port < 1 || *port > 65535 {
		logger.Fatalf("invalid -port %d: must be in range 1..65535", *port)
	}

	listenAddr := fmt.Sprintf(":%d", *port)

	resolver := &net.Resolver{}

	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, fmt.Errorf("split host/port: %w", err)
			}

			ips, err := resolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, fmt.Errorf("dns lookup failed for %q: %w", host, err)
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("no IPs for host %q", host)
			}

			dialer := &net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}

			var errs []string
			for _, ip := range ips {
				if blockedNetip(ip) {
					errs = append(errs, fmt.Sprintf("%s blocked", ip.String()))
					continue
				}

				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				errs = append(errs, fmt.Sprintf("%s: %v", ip.String(), err))
			}

			return nil, fmt.Errorf("all resolved IPs rejected/failed for %q: %s", host, strings.Join(errs, "; "))
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   upstreamTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			return validateTargetURL(req.URL)
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		method := r.Method
		targetRaw := targetRawFromRequest(r)
		targetForLog := redactTargetURL(targetRaw)

		if *authToken != "" && r.Header.Get("X-Fwd-Authorization") != *authToken {
			logHTTPError(errLogger, method, targetForLog, http.StatusUnauthorized)
			http.Error(w, "fwd-proxy request unauthorized", http.StatusUnauthorized)
			return
		}

		if r.Method != http.MethodGet &&
			r.Method != http.MethodPost &&
			r.Method != http.MethodPut &&
			r.Method != http.MethodPatch &&
			r.Method != http.MethodDelete &&
			r.Method != http.MethodHead {
			logHTTPError(errLogger, method, targetForLog, http.StatusMethodNotAllowed)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)

		if targetRaw == "" {
			logHTTPError(errLogger, method, targetForLog, http.StatusBadRequest)
			http.Error(w, "missing target url", http.StatusBadRequest)
			return
		}

		targetURL, err := url.Parse(targetRaw)
		if err != nil {
			logHTTPError(errLogger, method, targetForLog, http.StatusBadRequest)
			http.Error(w, "invalid target url", http.StatusBadRequest)
			return
		}
		if err := validateTargetURL(targetURL); err != nil {
			logHTTPError(errLogger, method, targetForLog, http.StatusForbidden)
			http.Error(w, "blocked target: "+err.Error(), http.StatusForbidden)
			return
		}

		var body io.Reader
		if r.Body != nil {
			body = r.Body
		}

		upReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), body)
		if err != nil {
			logHTTPError(errLogger, method, targetForLog, http.StatusBadGateway)
			http.Error(w, "failed to build upstream request", http.StatusBadGateway)
			return
		}

		copyRequestHeaders(upReq.Header, r.Header)
		removeHopByHop(upReq.Header)

		upReq.Host = targetURL.Host
		upReq.Header.Set("Host", targetURL.Host)

		resp, err := client.Do(upReq)
		if err != nil {
			logHTTPError(errLogger, method, targetForLog, http.StatusBadGateway)
			http.Error(w, "upstream request failed", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()

		removeHopByHop(resp.Header)
		copyResponseHeaders(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)

		if _, err := io.Copy(w, resp.Body); err != nil {
			logger.Printf("response copy error method=%s target=%q status=%d dur=%s", method, targetForLog, resp.StatusCode, time.Since(start))
			return
		}

		logger.Printf("ok method=%s target=%q status=%d dur=%s", method, targetForLog, resp.StatusCode, time.Since(start))
	})

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           loggingMiddleware(errLogger, mux),
		ReadHeaderTimeout: 5 * time.Second,
	}

	logger.Printf("listening on %s", listenAddr)
	log.Fatal(srv.ListenAndServe())
}

func logHTTPError(errLogger *log.Logger, method, target string, status int) {
	now := time.Now().UTC()
	errLogger.Printf(
		"%s [proxy] ERR method=%s target=%q status=%d",
		now.Format(time.RFC3339Nano),
		method,
		target,
		status,
	)
}

func targetRawFromRequest(r *http.Request) string {
	targetRaw := strings.TrimSpace(r.URL.Query().Get("url"))
	if targetRaw == "" {
		targetRaw = strings.TrimSpace(r.Header.Get("X-Target-URL"))
	}
	return targetRaw
}

// Keep the destination origin. Path segments and query strings can carry credentials.
func redactTargetURL(raw string) string {
	if raw == "" {
		return "-"
	}

	const redacted = "REDACTED"
	target, err := url.Parse(raw)
	if err != nil || target.Hostname() == "" || (target.Scheme != "http" && target.Scheme != "https") {
		return redacted
	}

	safe := url.URL{Scheme: target.Scheme, Host: target.Host}
	if target.User != nil {
		safe.User = url.User(redacted)
	}
	if target.Path == "/" {
		safe.Path = "/"
	} else if target.Path != "" {
		safe.Path = "/" + redacted
	}
	if target.RawQuery != "" || target.ForceQuery {
		safe.RawQuery = redacted
	}
	if target.Fragment != "" {
		safe.Fragment = redacted
	}
	return safe.String()
}

func validateTargetURL(u *url.URL) error {
	if u == nil {
		return errors.New("empty url")
	}

	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("only http/https allowed")
	}

	if u.User != nil {
		return errors.New("userinfo not allowed")
	}

	host := u.Hostname()
	if host == "" {
		return errors.New("missing host")
	}

	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return errors.New("localhost is blocked")
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		if blockedNetip(ip) {
			return fmt.Errorf("ip %s is blocked", ip.String())
		}
	}

	return nil
}

func blockedNetip(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}

	if ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() {
		return true
	}

	blockedCIDRs := []string{
		"100.64.0.0/10", // CGNAT
		"192.0.0.0/24",
		"192.0.2.0/24",    // TEST-NET-1
		"198.18.0.0/15",   // benchmarking
		"198.51.100.0/24", // TEST-NET-2
		"203.0.113.0/24",  // TEST-NET-3
		"224.0.0.0/4",     // multicast/reserved
		"240.0.0.0/4",     // reserved
		"::1/128",
		"fc00::/7",      // ULA
		"fe80::/10",     // link-local
		"ff00::/8",      // multicast
		"2001:db8::/32", // docs
	}

	for _, cidr := range blockedCIDRs {
		prefix := netip.MustParsePrefix(cidr)
		if prefix.Contains(ip) {
			return true
		}
	}

	return false
}

func copyRequestHeaders(dst, src http.Header) {
	for k, vv := range src {
		if strings.EqualFold(k, "Host") {
			continue
		}
		if strings.EqualFold(k, "X-Fwd-Authorization") {
			continue
		}
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func copyResponseHeaders(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func removeHopByHop(h http.Header) {
	for _, k := range hopByHopHeaders {
		h.Del(k)
	}

	for _, v := range h.Values("Connection") {
		for _, token := range strings.Split(v, ",") {
			token = strings.TrimSpace(token)
			if token != "" {
				h.Del(token)
			}
		}
	}
}

func loggingMiddleware(logger *log.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if slices.Contains([]string{"CONNECT", "TRACE", "OPTIONS"}, r.Method) {
			logHTTPError(logger, r.Method, redactTargetURL(targetRawFromRequest(r)), http.StatusMethodNotAllowed)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		next.ServeHTTP(w, r)
	})
}
