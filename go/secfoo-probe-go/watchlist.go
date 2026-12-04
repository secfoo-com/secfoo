package secfooprobe

import (
	"strings"
	"sync"
	"sync/atomic"
)

type watchEntry struct {
	symbol      string
	fingerprint string
	pkg         string
	name        string
	hits        atomic.Int64
	lastTS      atomic.Int64
}

// Watchlist tracks watched Go symbols with lock-free atomic hit counters.
type Watchlist struct {
	mu      sync.RWMutex
	entries map[string]*watchEntry
}

// NewWatchlist initializes a Watchlist with the given WatchTarget list.
func NewWatchlist(targets []WatchTarget) *Watchlist {
	w := &Watchlist{
		entries: make(map[string]*watchEntry, len(targets)),
	}
	for _, t := range targets {
		w.AddTarget(t.Symbol, t.Fingerprint)
	}
	return w
}

// Add registers a watched symbol (e.g. "golang.org/x/net/html.Parse").
func (w *Watchlist) Add(symbol string) {
	w.AddTarget(symbol, symbol)
}

// AddTarget registers a watched symbol with an explicit finding fingerprint.
func (w *Watchlist) AddTarget(symbol, fingerprint string) {
	sym := strings.TrimSpace(symbol)
	if sym == "" {
		return
	}
	fp := strings.TrimSpace(fingerprint)
	if fp == "" {
		fp = sym
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if existing, exists := w.entries[sym]; exists {
		if existing.fingerprint == sym && fp != sym {
			existing.fingerprint = fp
		}
		return
	}
	pkg, name := splitGoSymbol(sym)
	w.entries[sym] = &watchEntry{
		symbol:      sym,
		fingerprint: fp,
		pkg:         pkg,
		name:        name,
	}
}

// Replace swaps the active watchlist symbols (used on welcome control updates).
func (w *Watchlist) Replace(symbols []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	next := make(map[string]*watchEntry, len(symbols))
	for _, sym := range symbols {
		s := strings.TrimSpace(sym)
		if s == "" {
			continue
		}
		if existing, ok := w.entries[s]; ok {
			next[s] = existing
			continue
		}
		pkg, name := splitGoSymbol(s)
		next[s] = &watchEntry{symbol: s, fingerprint: s, pkg: pkg, name: name}
	}
	w.entries = next
}

// Increment atomically records a hit for a watched symbol and returns
// (running_total, package, finding_fingerprint, watched).
func (w *Watchlist) Increment(symbol string, nowMillis int64) (int64, string, string, bool) {
	w.mu.RLock()
	entry, ok := w.entries[symbol]
	w.mu.RUnlock()
	if !ok {
		return 0, "", "", false
	}
	total := entry.hits.Add(1)
	entry.lastTS.Store(nowMillis)
	return total, entry.pkg, entry.fingerprint, true
}

func splitGoSymbol(sym string) (string, string) {
	lastSlash := strings.LastIndex(sym, "/")
	dotIdx := strings.Index(sym[lastSlash+1:], ".")
	if dotIdx < 0 {
		return sym, ""
	}
	splitAt := lastSlash + 1 + dotIdx
	return sym[:splitAt], sym[splitAt+1:]
}
