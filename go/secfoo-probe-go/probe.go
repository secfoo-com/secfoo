package secfooprobe

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
)

// Probe is the in-process Go runtime sensor implementing the #73 wire protocol.
// When SECFOO_SENSOR != "1", all methods are lock-free no-ops.
type Probe struct {
	cfg       Config
	sessionID string
	enabled   bool
	watchlist *Watchlist
	transport transport
	queue     chan []byte
	stopCh    chan struct{}
	flushCh   chan chan struct{}
	wg        sync.WaitGroup
	dropped   atomic.Int64
	closeOnce sync.Once
}

var (
	defaultMu    sync.RWMutex
	defaultProbe *Probe
)

// Start initializes and starts the global Probe from environment configuration.
// If SECFOO_SENSOR != "1", Start returns a disabled no-op Probe immediately.
func Start() *Probe {
	p := New(ConfigFromEnv())
	defaultMu.Lock()
	defaultProbe = p
	defaultMu.Unlock()
	return p
}

// Default returns the global Probe initialized by Start, or nil if never started.
func Default() *Probe {
	defaultMu.RLock()
	defer defaultMu.RUnlock()
	return defaultProbe
}

// New creates and starts a Probe with explicit Config.
func New(cfg Config) *Probe {
	if !cfg.Enabled {
		return &Probe{cfg: cfg, enabled: false}
	}
	tr, err := newTransport(cfg)
	if err != nil {
		// Fail-open: never break the host application if sink cannot be opened.
		return &Probe{cfg: cfg, enabled: false}
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 1024
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = 500 * time.Millisecond
	}

	p := &Probe{
		cfg:       cfg,
		sessionID: newSessionID(),
		enabled:   true,
		watchlist: NewWatchlist(cfg.WatchTargets),
		transport: tr,
		queue:     make(chan []byte, cfg.QueueSize),
		stopCh:    make(chan struct{}),
		flushCh:   make(chan chan struct{}),
	}

	p.wg.Add(1)
	go p.runWriter()

	p.emitHello()
	p.emitSession()
	p.emitBuildInfoInventory()
	return p
}

// Enabled reports whether the sensor is active (SECFOO_SENSOR=1 and transport ready).
func (p *Probe) Enabled() bool {
	return p != nil && p.enabled
}

// Watch adds a symbol to the active runtime watchlist.
func (p *Probe) Watch(symbol string) {
	if !p.Enabled() {
		return
	}
	p.watchlist.Add(symbol)
}

// Hit records a call to a watched Go symbol and emits a #53/#73 hit event.
// Uses lock-free atomic counters; safe to call on hot paths.
func (p *Probe) Hit(ctx context.Context, symbol string) {
	if !p.Enabled() {
		return
	}
	now := time.Now().UTC()
	total, pkg, fp, ok := p.watchlist.Increment(symbol, now.UnixMilli())
	if !ok {
		return
	}

	ev := map[string]any{
		"type":                "hit",
		"session":             p.sessionID,
		"finding_fingerprint": fp,
		"language":            "go",
		"ecosystem":           "Go",
		"package":             pkg,
		"symbol":              symbol,
		"count":               total,
		"ts":                  now.Format("2006-01-02T15:04:05.000000Z"),
	}
	if frame := captureCallerFrame(); frame != "" {
		ev["frame"] = frame
		ev["entry_frame"] = frame
	}
	authStr := "unknown"
	if rc, hasRC := GetRequestContext(ctx); hasRC {
		if rc.Route != "" {
			if rc.Method != "" {
				ev["route"] = rc.Method + " " + rc.Route
			} else {
				ev["route"] = rc.Route
			}
		}
		if rc.Authenticated {
			authStr = "authenticated"
		} else {
			authStr = "anonymous"
		}
		ev["authenticated"] = rc.Authenticated
	}
	ev["auth"] = authStr
	p.enqueue(ev)
}

// Flush waits until all currently queued events are written to the transport.
func (p *Probe) Flush() {
	if !p.Enabled() {
		return
	}
	done := make(chan struct{})
	select {
	case p.flushCh <- done:
		<-done
	case <-p.stopCh:
	}
}

// Shutdown flushes pending events and closes the transport cleanly.
func (p *Probe) Shutdown() {
	if !p.Enabled() {
		return
	}
	p.closeOnce.Do(func() {
		p.Flush()
		close(p.stopCh)
		p.wg.Wait()
		_ = p.transport.Close()
	})
}

func (p *Probe) emitHello() {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "localhost"
	}
	p.enqueue(map[string]any{
		"type":            "hello",
		"protocol":        1,
		"runtime":         "go",
		"runtime_version": runtime.Version(),
		"probe_version":   "0.1.0",
		"pid":             os.Getpid(),
		"host":            host,
	})
}

func (p *Probe) emitSession() {
	p.enqueue(map[string]any{
		"type":       "session",
		"id":         p.sessionID,
		"source":     "sensor",
		"app":        p.cfg.Service,
		"service":    p.cfg.Service,
		"env":        p.cfg.Env,
		"language":   "go",
		"runtime":    runtime.Version(),
		"pid":        os.Getpid(),
		"started_at": time.Now().UTC().Format("2006-01-02T15:04:05.000000Z"),
	})
}

func (p *Probe) emitBuildInfoInventory() {
	info, ok := debug.ReadBuildInfo()
	if !ok || info == nil {
		return
	}
	exePath, _ := os.Executable()
	if exePath != "" {
		exePath = filepath.ToSlash(exePath)
	}
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	if info.Main.Path != "" {
		ver := info.Main.Version
		if ver == "" || ver == "(devel)" {
			ver = "0.0.0-devel"
		}
		p.enqueue(map[string]any{
			"type":       "load",
			"session":    p.sessionID,
			"language":   "go",
			"ecosystem":  "Go",
			"package":    info.Main.Path,
			"version":    ver,
			"path":       exePath,
			"first_seen": now,
		})
	}
	for _, dep := range info.Deps {
		if dep == nil || dep.Path == "" {
			continue
		}
		ver := dep.Version
		if dep.Replace != nil && dep.Replace.Version != "" {
			ver = dep.Replace.Version
		}
		p.enqueue(map[string]any{
			"type":       "load",
			"session":    p.sessionID,
			"language":   "go",
			"ecosystem":  "Go",
			"package":    dep.Path,
			"version":    ver,
			"path":       exePath,
			"first_seen": now,
		})
	}
}

func newSessionID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("go-%d-%d", os.Getpid(), time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

func (p *Probe) enqueue(ev map[string]any) {
	raw, err := json.Marshal(ev)
	if err != nil {
		return
	}
	select {
	case p.queue <- raw:
	default:
		p.dropped.Add(1)
	}
}

func (p *Probe) runWriter() {
	defer p.wg.Done()
	ticker := time.NewTicker(p.cfg.FlushInterval)
	defer ticker.Stop()

	batch := make([][]byte, 0, 64)
	flushBatch := func() {
		if len(batch) == 0 {
			return
		}
		_ = p.transport.WriteLines(batch)
		batch = batch[:0]
	}

	for {
		select {
		case line := <-p.queue:
			batch = append(batch, line)
			if len(batch) >= 64 {
				flushBatch()
			}
		case <-ticker.C:
			flushBatch()
			p.pollControl()
		case done := <-p.flushCh:
			for draining := true; draining; {
				select {
				case line := <-p.queue:
					batch = append(batch, line)
				default:
					flushBatch()
					close(done)
					draining = false
				}
			}
		case <-p.stopCh:
			for {
				select {
				case line := <-p.queue:
					batch = append(batch, line)
				default:
					flushBatch()
					return
				}
			}
		}
	}
}

func (p *Probe) pollControl() {
	msgs, err := p.transport.ReadControl()
	if err != nil || len(msgs) == 0 {
		return
	}
	for _, m := range msgs {
		if len(m.Watch) > 0 {
			p.watchlist.Replace(m.Watch)
		}
	}
}

func captureCallerFrame() string {
	var pcs [6]uintptr
	n := runtime.Callers(3, pcs[:])
	if n == 0 {
		return ""
	}
	frames := runtime.CallersFrames(pcs[:n])
	for {
		fr, more := frames.Next()
		if fr.File != "" && fr.Line > 0 {
			return fmt.Sprintf("%s:%d", filepath.ToSlash(fr.File), fr.Line)
		}
		if !more {
			break
		}
	}
	return ""
}
