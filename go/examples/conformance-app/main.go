package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"time"

	secfooprobe "github.com/secfoo-com/secfoo/go/secfoo-probe-go"
)

const watchedSymbol = "golang.org/x/net/html.Parse"

//go:noinline
func watchedTarget(ctx context.Context, probe *secfooprobe.Probe) int {
	probe.Hit(ctx, watchedSymbol)
	return 1
}

//go:noinline
func unwatchedHelper() int {
	return 2
}

func main() {
	probe := secfooprobe.Start()
	defer probe.Shutdown()

	cmd := os.Getenv("SECFOO_CONFORMANCE_STEP")
	if cmd == "" && len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	if cmd == "" {
		cmd = "call"
	}

	switch cmd {
	case "call":
		for i := 0; i < 3; i++ {
			_ = watchedTarget(context.Background(), probe)
		}
	case "nocall":
		_ = unwatchedHelper()
	case "request":
		sentinel := os.Getenv("SECFOO_CONFORMANCE_SENTINEL")
		if sentinel == "" {
			sentinel = "s3cr3t-SENTINEL-73"
		}
		handler := secfooprobe.HTTPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = watchedTarget(r.Context(), probe)
			w.WriteHeader(http.StatusOK)
		}))
		req := httptest.NewRequest(
			http.MethodGet,
			"http://127.0.0.1/users/8675309?token="+sentinel,
			nil,
		)
		req.Header.Set("Authorization", "Bearer "+sentinel)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
	case "slow":
		time.Sleep(150 * time.Millisecond)
		_ = watchedTarget(context.Background(), probe)
		fmt.Println("ok")
	case "loop":
		n := 200000
		if rawN := os.Getenv("SECFOO_CONFORMANCE_N"); rawN != "" {
			if parsed, err := strconv.Atoi(rawN); err == nil && parsed > 0 {
				n = parsed
			}
		} else if len(os.Args) > 2 {
			if parsed, err := strconv.Atoi(os.Args[2]); err == nil && parsed > 0 {
				n = parsed
			}
		}
		sum := 0
		for i := 0; i < n; i++ {
			sum += watchedTarget(context.Background(), probe)
		}
		fmt.Printf("ok %d\n", sum)
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		os.Exit(2)
	}
}
