package tailer

import (
	"agent/internal/config"
	"fmt"
	"github.com/hpcloud/tail"
	"io"
	"log"
	"os"
	"time"
)

type Tailer struct {
	cfg     *config.Config
	path    string
	logType string
	// waitMissing makes the tailer wait quietly for a missing file instead
	// of erroring and restarting every 5s.
	waitMissing bool
}

func New(cfg *config.Config, path string, logType string) *Tailer {
	return &Tailer{
		cfg:     cfg,
		path:    path,
		logType: logType,
	}
}

// NewWaiting returns a tailer that waits for path to appear if it is missing.
func NewWaiting(cfg *config.Config, path string, logType string) *Tailer {
	t := New(cfg, path, logType)
	t.waitMissing = true
	return t
}

// Start runs the tailer loop. It is intended to be run in a goroutine.
func (t *Tailer) Start(handler func(string)) {
	for {
		err := t.tailLoop(handler)
		if err != nil {
			log.Printf("[%s] Tailer error: %v", t.logType, err)
		}
		log.Printf("[%s] Tailer stopped for %s. Restarting in 5s...", t.logType, t.path)
		time.Sleep(5 * time.Second)
	}
}

// waitForFile blocks until path exists, logging once. Used for files that
// appear only after another tool first writes them (e.g. the netsec JSONL).
// Returns true if the file was missing and had to be waited for.
func (t *Tailer) waitForFile() bool {
	if _, err := os.Stat(t.path); err == nil {
		return false
	}
	log.Printf("[%s] Waiting for %s to be created...", t.logType, t.path)
	for {
		time.Sleep(fileWaitInterval)
		if _, err := os.Stat(t.path); err == nil {
			return true
		}
	}
}

const fileWaitInterval = 2 * time.Second

func (t *Tailer) tailLoop(handler func(string)) error {
	// 1. Setup SeekInfo - from end to avoid massive backlogs. A file that did
	// not exist when we started is new, so read it from the start instead:
	// its first lines are written by the same event that created it.
	seek := &tail.SeekInfo{Offset: 0, Whence: io.SeekEnd}
	if t.waitMissing && t.waitForFile() {
		seek = &tail.SeekInfo{Offset: 0, Whence: io.SeekStart}
	}

	tailConfig := tail.Config{
		ReOpen:    true,
		Follow:    true,
		MustExist: true,
		Poll:      true,
		Location:  seek,
	}

	// Verify file existence before starting
	if _, err := os.Stat(t.path); os.IsNotExist(err) {
		return fmt.Errorf("file %s does not exist", t.path)
	}

	tf, err := tail.TailFile(t.path, tailConfig)
	if err != nil {
		return err
	}

	// 2. Heartbeat Ticker
	heartbeat := time.NewTicker(5 * time.Minute) // Reduced logging frequency
	defer heartbeat.Stop()

	// 3. Line processing loop
	log.Printf("[%s] Tailer active: %s", t.logType, t.path)

	for {
		select {
		case line, ok := <-tf.Lines:
			if !ok {
				return fmt.Errorf("line channel closed")
			}
			if line.Err != nil {
				return line.Err
			}
			handler(line.Text)

		case <-heartbeat.C:
			log.Printf("[%s] tailer alive: %s", t.logType, t.path)
		}
	}
}
