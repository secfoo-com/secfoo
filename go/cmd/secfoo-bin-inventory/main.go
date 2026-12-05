package main

import (
	"debug/buildinfo"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

func main() {
	service := flag.String("service", "", "service name (defaults to binary basename)")
	env := flag.String("env", "prod", "environment name")
	pid := flag.Int("pid", 0, "optional target pid")
	flag.Parse()

	if flag.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: secfoo-bin-inventory [--service NAME] [--env ENV] [--pid PID] <binary-path>")
		os.Exit(2)
	}

	binPath := flag.Arg(0)
	info, err := buildinfo.ReadFile(binPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to read Go buildinfo from %s: %v\n", binPath, err)
		os.Exit(1)
	}

	svc := *service
	if svc == "" {
		svc = filepath.Base(binPath)
	}
	targetPID := *pid
	if targetPID <= 0 {
		targetPID = os.Getpid()
	}

	now := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	sessionID := fmt.Sprintf("go-bin-%d-%d", targetPID, time.Now().UnixNano())
	slashPath := filepath.ToSlash(binPath)
	enc := json.NewEncoder(os.Stdout)

	_ = enc.Encode(map[string]any{
		"type":       "session",
		"id":         sessionID,
		"source":     "sensor",
		"app":        svc,
		"service":    svc,
		"env":        *env,
		"language":   "go",
		"runtime":    info.GoVersion,
		"pid":        targetPID,
		"started_at": now,
	})

	if info.Main.Path != "" {
		ver := info.Main.Version
		if ver == "" || ver == "(devel)" {
			ver = "0.0.0-devel"
		}
		_ = enc.Encode(map[string]any{
			"type":       "load",
			"session":    sessionID,
			"language":   "go",
			"ecosystem":  "Go",
			"package":    info.Main.Path,
			"version":    ver,
			"path":       slashPath,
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
		_ = enc.Encode(map[string]any{
			"type":       "load",
			"session":    sessionID,
			"language":   "go",
			"ecosystem":  "Go",
			"package":    dep.Path,
			"version":    ver,
			"path":       slashPath,
			"first_seen": now,
		})
	}
}
