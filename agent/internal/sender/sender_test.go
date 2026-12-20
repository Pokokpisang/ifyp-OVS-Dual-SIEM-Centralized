package sender

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"agent/internal/config"
	"agent/internal/model"
	"agent/internal/queue"
)

func newTestSender(t *testing.T, url string) (*Sender, *queue.LocalQueue) {
	t.Helper()
	q := queue.New(filepath.Join(t.TempDir(), "q.jsonl"))
	return New(&config.Config{ServerURL: url}, q), q
}

// A 5xx or unreachable server must queue the event; a later DrainQueue
// against a healthy server delivers it and empties the queue.
func TestSendOrQueueQueuesOn5xxAndDrains(t *testing.T) {
	status := int32(http.StatusServiceUnavailable)
	var delivered int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code := int(atomic.LoadInt32(&status))
		if code == http.StatusOK {
			atomic.AddInt32(&delivered, 1)
		}
		w.WriteHeader(code)
	}))
	defer srv.Close()

	s, q := newTestSender(t, srv.URL)
	ev := model.LogEvent{LogType: "netsec", Message: `{"detector":"fastnetmon"}`}

	if err := s.SendOrQueue(ev); err == nil {
		t.Fatal("expected error from 503")
	}
	atomic.StoreInt32(&status, http.StatusOK)
	s.DrainQueue()

	if atomic.LoadInt32(&delivered) != 1 {
		t.Fatalf("expected 1 delivered event after drain, got %d", atomic.LoadInt32(&delivered))
	}
	left, _ := q.Drain()
	if len(left) != 0 {
		t.Fatalf("queue should be empty, has %d", len(left))
	}
}

// A 4xx means the server rejected the event; retrying cannot help.
func TestSendOrQueueDoesNotQueueOn4xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	s, q := newTestSender(t, srv.URL)
	_ = s.SendOrQueue(model.LogEvent{LogType: "netsec", Message: "{}"})
	left, _ := q.Drain()
	if len(left) != 0 {
		t.Fatalf("4xx must not be queued, queue has %d", len(left))
	}
}

func TestSendOrQueueQueuesWhenUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close() // nothing listening any more

	s, q := newTestSender(t, url)
	_ = s.SendOrQueue(model.LogEvent{LogType: "netsec", Message: "{}"})
	left, _ := q.Drain()
	if len(left) != 1 {
		t.Fatalf("expected 1 queued event, got %d", len(left))
	}
}
