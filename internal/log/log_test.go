package log

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLogLifecycle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	const limit = 96
	if err := Init(dir, "custom.log", limit); err != nil {
		t.Fatal(err)
	}

	Write("%s", strings.Repeat("x", 2*limit))
	Write("last message")
	Close()

	data, err := os.ReadFile(filepath.Join(dir, "custom.log"))
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != limit {
		t.Errorf("log size = %d, want %d", len(data), limit)
	}
	if !strings.Contains(string(data), "last message") || !strings.HasSuffix(string(data), "=== LOGEND ===\n") {
		t.Errorf("unexpected log tail: %q", data)
	}
}

func TestLogStartupKeepsTailBeforeAppending(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "old.log")
	if err := os.WriteFile(path, []byte("old contents"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Init(dir, "old.log", len("contents")); err != nil {
		t.Fatal(err)
	}
	defer Close()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(data), "contents\n") || !strings.HasSuffix(string(data), "=== LOGINIT ===\n") {
		t.Errorf("unexpected initial log: %q", data)
	}
}
