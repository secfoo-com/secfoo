package secfooprobe

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInertWhenSensorDisabled(t *testing.T) {
	t.Setenv("SECFOO_SENSOR", "")
	p := Start()
	if p.Enabled() {
		t.Fatal("expected Probe to be inert when SECFOO_SENSOR is unset")
	}
	p.Hit(context.Background(), "golang.org/x/net/html.Parse")
	p.Shutdown()
}

func TestHitAndRoutePrivacy(t *testing.T) {
	out := filepath.Join(t.TempDir(), "events.ndjson")
	t.Setenv("SECFOO_SENSOR", "1")
	t.Setenv("SECFOO_EVENTS_OUT", out)
	t.Setenv("SECFOO_WATCH", "golang.org/x/net/html.Parse")
	t.Setenv("SECFOO_SERVICE", "go-unit-test")

	p := Start()
	if !p.Enabled() {
		t.Fatal("expected Probe to be enabled")
	}

	var capturedCtx context.Context
	h := HTTPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedCtx = r.Context()
		p.Hit(capturedCtx, "golang.org/x/net/html.Parse")
		p.Hit(capturedCtx, "golang.org/x/net/html.Unwatched")
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "http://example.local/users/12345?secret=abc#frag", nil)
	req.Header.Set("Authorization", "Bearer top-secret-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	p.Shutdown()

	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read events: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, "12345") || strings.Contains(text, "top-secret-token") || strings.Contains(text, "secret=abc") {
		t.Fatalf("privacy leak in events:\n%s", text)
	}

	var foundHit bool
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("invalid json line %q: %v", line, err)
		}
		if ev["type"] == "hit" {
			foundHit = true
			if ev["symbol"] != "golang.org/x/net/html.Parse" {
				t.Fatalf("unexpected symbol: %v", ev["symbol"])
			}
			if ev["route"] != "GET /users/{id}" {
				t.Fatalf("expected sanitized route GET /users/{id}, got %v", ev["route"])
			}
			if ev["authenticated"] != true {
				t.Fatalf("expected authenticated=true, got %v", ev["authenticated"])
			}
		}
	}
	if !foundHit {
		t.Fatal("expected at least one hit event")
	}
}
