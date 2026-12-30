package main

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestRejectedRequestDoesNotLogTargetURL(t *testing.T) {
	const target = "https://example.test/private/path?access_token=synthetic-secret"
	for _, source := range []string{"query", "header"} {
		t.Run(source, func(t *testing.T) {
			var logs bytes.Buffer
			handler := loggingMiddleware(log.New(&logs, "", 0), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("rejected method reached the proxy")
			}))
			request := httptest.NewRequest(http.MethodOptions, "/", nil)
			if source == "query" {
				request.URL.RawQuery = url.Values{"url": {target}}.Encode()
			} else {
				request.Header.Set("X-Target-URL", target)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)

			if response.Code != http.StatusMethodNotAllowed {
				t.Fatalf("status = %d, want %d", response.Code, http.StatusMethodNotAllowed)
			}
			message := logs.String()
			if !strings.Contains(message, "method=OPTIONS status=405") {
				t.Fatalf("unexpected log: %q", message)
			}
			for _, privateValue := range []string{"example.test", "private/path", "synthetic-secret"} {
				if strings.Contains(message, privateValue) {
					t.Fatal("proxy log contains a part of the target URL")
				}
			}
		})
	}
}
