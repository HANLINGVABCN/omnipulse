package agent

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestTailLogFileFollowsLogrotateInodeReplacement(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")
	if err := os.WriteFile(logPath, []byte("old-line-before-start\n"), 0644); err != nil {
		t.Fatalf("seed log: %v", err)
	}

	var mu sync.Mutex
	var got []string
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	a := &Agent{}
	go a.tailLogFile(ctx, logPath, func(line string) {
		mu.Lock()
		got = append(got, line)
		mu.Unlock()
	})

	// Allow initial stat to record offset at EOF
	time.Sleep(150 * time.Millisecond)

	// Append a line to the original inode
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatalf("open append: %v", err)
	}
	_, _ = f.WriteString("line-1-before-rotate\n")
	_ = f.Close()

	waitFor := func(want int) bool {
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			n := len(got)
			mu.Unlock()
			if n >= want {
				return true
			}
			time.Sleep(100 * time.Millisecond)
		}
		return false
	}

	if !waitFor(1) {
		t.Fatalf("did not receive line-1-before-rotate")
	}

	// Simulate logrotate create mode: rename old file and create brand-new inode with LARGER content
	// (st.Size() > previous offset so size-only check would have missed lines from the start!)
	if err := os.Rename(logPath, logPath+".1"); err != nil {
		t.Fatalf("rename log: %v", err)
	}
	newContent := "line-2-after-inode-rotate-with-extra-padding-so-size-exceeds-old-offset-0123456789\nline-3-after-rotate\n"
	if err := os.WriteFile(logPath, []byte(newContent), 0644); err != nil {
		t.Fatalf("recreate log: %v", err)
	}

	if !waitFor(3) {
		mu.Lock()
		defer mu.Unlock()
		t.Fatalf("expected 3 lines across logrotate inode swap, got %d: %v", len(got), got)
	}
}
