package tailer

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"agent/internal/config"
)

// A waiting tailer must pick up a file created after it starts and deliver
// the line that created it (the netsec hook scripts create the file on the
// first event, so that first line must not be lost).
func TestWaitingTailerReadsNewFileFromStart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "netsec.jsonl")

	got := make(chan string, 4)
	tl := NewWaiting(&config.Config{}, path, "netsec")
	go tl.Start(func(line string) { got <- line })

	time.Sleep(300 * time.Millisecond)
	if err := os.WriteFile(path, []byte(`{"event_type":"attack_start"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	select {
	case line := <-got:
		if line != `{"event_type":"attack_start"}` {
			t.Fatalf("unexpected line %q", line)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("waiting tailer did not deliver the first line of a new file")
	}
}
