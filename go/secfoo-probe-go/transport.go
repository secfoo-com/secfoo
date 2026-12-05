package secfooprobe

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type transport interface {
	WriteLines(lines [][]byte) error
	ReadControl() ([]controlMsg, error)
	Close() error
}

type controlMsg struct {
	Type     string   `json:"type"`
	Watch    []string `json:"watch,omitempty"`
	Interval int      `json:"interval_ms,omitempty"`
}

func newTransport(cfg Config) (transport, error) {
	target := cfg.EventsOut
	if target == "" {
		target = cfg.Endpoint
	}
	if target == "" {
		return nil, errors.New("no secfoo transport configured")
	}

	switch {
	case strings.HasPrefix(target, "file://"):
		return newFileTransport(strings.TrimPrefix(target, "file://"))
	case strings.HasPrefix(target, "tcp://"):
		return newNetTransport("tcp", strings.TrimPrefix(target, "tcp://"), cfg.Token)
	case strings.HasPrefix(target, "unix://"):
		return newNetTransport("unix", strings.TrimPrefix(target, "unix://"), cfg.Token)
	case strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://"):
		return newHTTPTransport(target, cfg.Token), nil
	default:
		// Treat bare path as a file sink (matches SECFOO_EVENTS_OUT=/path/to/events.ndjson).
		return newFileTransport(target)
	}
}

type fileTransport struct {
	mu   sync.Mutex
	file *os.File
}

func newFileTransport(path string) (*fileTransport, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	return &fileTransport{file: f}, nil
}

func (t *fileTransport) WriteLines(lines [][]byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, line := range lines {
		if _, err := t.file.Write(append(line, '\n')); err != nil {
			return err
		}
	}
	return nil
}

func (t *fileTransport) ReadControl() ([]controlMsg, error) { return nil, nil }

func (t *fileTransport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.file.Close()
}

type netTransport struct {
	mu     sync.Mutex
	conn   net.Conn
	reader *bufio.Reader
}

func newNetTransport(network, addr, token string) (*netTransport, error) {
	conn, err := net.DialTimeout(network, addr, 2*time.Second)
	if err != nil {
		return nil, err
	}
	nt := &netTransport{
		conn:   conn,
		reader: bufio.NewReader(conn),
	}
	if token != "" {
		authPayload, _ := json.Marshal(map[string]string{
			"type":  "auth",
			"token": token,
		})
		_ = nt.WriteLines([][]byte{authPayload})
	}
	return nt, nil
}

func (t *netTransport) WriteLines(lines [][]byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	_ = t.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	for _, line := range lines {
		if _, err := t.conn.Write(append(line, '\n')); err != nil {
			return err
		}
	}
	return nil
}

func (t *netTransport) ReadControl() ([]controlMsg, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	_ = t.conn.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	var msgs []controlMsg
	for {
		line, err := t.reader.ReadBytes('\n')
		if len(line) > 0 {
			var m controlMsg
			if json.Unmarshal(bytes.TrimSpace(line), &m) == nil && m.Type != "" {
				msgs = append(msgs, m)
			}
		}
		if err != nil {
			break
		}
	}
	return msgs, nil
}

func (t *netTransport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.conn.Close()
}

type httpTransport struct {
	url    string
	token  string
	client *http.Client
}

func newHTTPTransport(url, token string) *httpTransport {
	return &httpTransport{
		url:    url,
		token:  token,
		client: &http.Client{Timeout: 3 * time.Second},
	}
}

func (t *httpTransport) WriteLines(lines [][]byte) error {
	var buf bytes.Buffer
	for _, line := range lines {
		buf.Write(line)
		buf.WriteByte('\n')
	}
	req, err := http.NewRequest(http.MethodPost, t.url, &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	if t.token != "" {
		req.Header.Set("Authorization", "Bearer "+t.token)
	}
	resp, err := t.client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.Body.Close()
}

func (t *httpTransport) ReadControl() ([]controlMsg, error) { return nil, nil }
func (t *httpTransport) Close() error                       { return nil }
