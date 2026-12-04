package secfooprobe

import (
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"time"
)

// WatchTarget pairs a watched Go symbol with its optional finding fingerprint.
type WatchTarget struct {
	Symbol      string
	Fingerprint string
}

// Config holds runtime configuration for the secfoo Go sensor.
type Config struct {
	Enabled       bool
	Endpoint      string
	EventsOut     string
	Token         string
	Service       string
	Env           string
	WatchTargets  []WatchTarget
	FlushInterval time.Duration
	SampleRate    int
	QueueSize     int
}

// ConfigFromEnv loads probe configuration from environment variables.
// Rule 0: Enabled is true only when SECFOO_SENSOR == "1".
func ConfigFromEnv() Config {
	enabled := strings.TrimSpace(os.Getenv("SECFOO_SENSOR")) == "1"
	service := strings.TrimSpace(os.Getenv("SECFOO_SERVICE"))
	if service == "" {
		service = "go-app"
	}
	env := strings.TrimSpace(os.Getenv("SECFOO_ENV"))
	if env == "" {
		env = "dev"
	}

	flushInterval := 500 * time.Millisecond
	if rawSec := strings.TrimSpace(os.Getenv("SECFOO_FLUSH_INTERVAL")); rawSec != "" {
		if secs, err := strconv.ParseFloat(rawSec, 64); err == nil && secs > 0 {
			flushInterval = time.Duration(secs * float64(time.Second))
		}
	} else if rawMs := strings.TrimSpace(os.Getenv("SECFOO_FLUSH_MS")); rawMs != "" {
		flushInterval = time.Duration(parsePositiveInt(rawMs, 500)) * time.Millisecond
	}

	endpoint := strings.TrimSpace(os.Getenv("SECFOO_SENSOR_ADDR"))
	if endpoint == "" {
		endpoint = strings.TrimSpace(os.Getenv("SECFOO_ENDPOINT"))
	}
	eventsOut := strings.TrimSpace(os.Getenv("SECFOO_EVENTS_OUT"))
	token := strings.TrimSpace(os.Getenv("SECFOO_SENSOR_KEY"))
	if token == "" {
		token = strings.TrimSpace(os.Getenv("SECFOO_TOKEN"))
	}

	var targets []WatchTarget
	if wlPath := strings.TrimSpace(os.Getenv("SECFOO_WATCHLIST")); wlPath != "" {
		targets = append(targets, loadWatchlistFile(wlPath)...)
	}
	if raw := strings.TrimSpace(os.Getenv("SECFOO_WATCH")); raw != "" {
		for _, part := range strings.Split(raw, ",") {
			if s := strings.TrimSpace(part); s != "" {
				targets = append(targets, WatchTarget{Symbol: s, Fingerprint: s})
			}
		}
	}

	return Config{
		Enabled:       enabled,
		Endpoint:      endpoint,
		EventsOut:     eventsOut,
		Token:         token,
		Service:       service,
		Env:           env,
		WatchTargets:  targets,
		FlushInterval: flushInterval,
		SampleRate:    parsePositiveInt(os.Getenv("SECFOO_SAMPLE_RATE"), 1),
		QueueSize:     parsePositiveInt(os.Getenv("SECFOO_QUEUE_SIZE"), 1024),
	}
}

func loadWatchlistFile(path string) []WatchTarget {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var doc struct {
		Entries []struct {
			Fingerprint string   `json:"finding_fingerprint"`
			Symbols     []string `json:"symbols"`
		} `json:"entries"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	var out []WatchTarget
	for _, entry := range doc.Entries {
		fp := strings.TrimSpace(entry.Fingerprint)
		for _, sym := range entry.Symbols {
			s := strings.TrimSpace(sym)
			if s == "" {
				continue
			}
			if fp == "" {
				fp = s
			}
			out = append(out, WatchTarget{Symbol: s, Fingerprint: fp})
		}
	}
	return out
}

func parsePositiveInt(raw string, fallback int) int {
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || v <= 0 {
		return fallback
	}
	return v
}
