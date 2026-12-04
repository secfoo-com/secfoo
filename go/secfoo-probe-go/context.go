package secfooprobe

import (
	"context"
	"net/http"
	"regexp"
	"strings"
)

type ctxKey struct{}

// RequestContext carries sanitized HTTP route and authentication metadata.
// It never stores concrete URLs, query parameters, user IDs, or tokens.
type RequestContext struct {
	Method        string
	Route         string
	Authenticated bool
}

var (
	numericSegmentRe = regexp.MustCompile(`^[0-9]+$`)
	uuidSegmentRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// WithRequestContext attaches sanitized RequestContext metadata to ctx.
func WithRequestContext(ctx context.Context, rc RequestContext) context.Context {
	rc.Method = strings.ToUpper(strings.TrimSpace(rc.Method))
	rc.Route = SanitizeRoute(rc.Route)
	return context.WithValue(ctx, ctxKey{}, rc)
}

// GetRequestContext retrieves sanitized RequestContext metadata from ctx.
func GetRequestContext(ctx context.Context) (RequestContext, bool) {
	if ctx == nil {
		return RequestContext{}, false
	}
	rc, ok := ctx.Value(ctxKey{}).(RequestContext)
	return rc, ok
}

// SanitizeRoute strips scheme/host/query/fragment and normalizes numeric or UUID
// path segments to "{id}" so concrete URLs or PII never leave the process.
func SanitizeRoute(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if idx := strings.IndexAny(s, "?#"); idx >= 0 {
		s = s[:idx]
	}
	if strings.Contains(s, "://") {
		if parts := strings.SplitN(s, "://", 2); len(parts) == 2 {
			if slash := strings.Index(parts[1], "/"); slash >= 0 {
				s = parts[1][slash:]
			} else {
				s = "/"
			}
		}
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	parts := strings.Split(s, "/")
	for i := 1; i < len(parts); i++ {
		seg := parts[i]
		if seg == "" {
			continue
		}
		if numericSegmentRe.MatchString(seg) || uuidSegmentRe.MatchString(seg) {
			parts[i] = "{id}"
		}
	}
	return strings.Join(parts, "/")
}

// HTTPMiddleware wraps standard net/http handlers (including Go 1.22+ ServeMux
// patterns and chi routers) to attach sanitized route and auth context.
func HTTPMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pattern := r.Pattern
		if pattern == "" {
			pattern = r.URL.Path
		} else if fields := strings.Fields(pattern); len(fields) == 2 {
			pattern = fields[1]
		}
		auth := r.Header.Get("Authorization") != "" || r.Header.Get("X-Authenticated") == "true"
		ctx := WithRequestContext(r.Context(), RequestContext{
			Method:        r.Method,
			Route:         pattern,
			Authenticated: auth,
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// ChiRouteExtractor matches chi's RouteContext().RoutePattern() without importing chi.
type ChiRouteExtractor interface {
	RoutePattern() string
}

// ChiMiddleware wraps a chi-compatible router handler using a route pattern extractor.
func ChiMiddleware(extract func(context.Context) string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			route := ""
			if extract != nil {
				route = extract(r.Context())
			}
			if route == "" {
				route = r.URL.Path
			}
			auth := r.Header.Get("Authorization") != "" || r.Header.Get("X-Authenticated") == "true"
			ctx := WithRequestContext(r.Context(), RequestContext{
				Method:        r.Method,
				Route:         route,
				Authenticated: auth,
			})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// GinContextMinimal defines the subset of gin.Context needed by GinAdapter.
type GinContextMinimal interface {
	FullPath() string
	Request() *http.Request
	SetRequest(*http.Request)
	Next()
}

// WrapGinContext attaches sanitized RequestContext to a Gin-style request context.
func WrapGinContext(method, fullPath string, req *http.Request) *http.Request {
	auth := req.Header.Get("Authorization") != "" || req.Header.Get("X-Authenticated") == "true"
	ctx := WithRequestContext(req.Context(), RequestContext{
		Method:        method,
		Route:         fullPath,
		Authenticated: auth,
	})
	return req.WithContext(ctx)
}

// WrapEchoContext attaches sanitized RequestContext to an Echo-style request context.
func WrapEchoContext(method, pathPattern string, req *http.Request) *http.Request {
	return WrapGinContext(method, pathPattern, req)
}
