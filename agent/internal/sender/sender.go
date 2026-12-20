package sender

import (
	"agent/internal/collector"
	"agent/internal/config"
	"agent/internal/model"
	"agent/internal/queue"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"
)

type Sender struct {
	cfg    *config.Config
	client *http.Client
	queue  *queue.LocalQueue

	draining sync.Mutex
}

func New(cfg *config.Config, q *queue.LocalQueue) *Sender {
	return &Sender{
		cfg:   cfg,
		queue: q,
		client: &http.Client{
			Timeout: 5 * time.Second,
		},
	}
}

func (s *Sender) Send(event model.LogEvent) error {
	return s.post("/ingest/log", event)
}

// SendOrQueue sends event and, if the server is unreachable or returns a
// 5xx, appends it to the local offline queue so it is resent later by
// DrainQueue. Used for netsec events, which must survive a SIEM outage or a
// saturated uplink during an attack. 4xx responses are not queued: retrying
// a rejected event would never succeed.
func (s *Sender) SendOrQueue(event model.LogEvent) error {
	err := s.Send(event)
	if err == nil {
		return nil
	}
	var se *statusError
	if errors.As(err, &se) && se.code < 500 {
		return err
	}
	if qerr := s.queue.Enqueue(event); qerr != nil {
		return fmt.Errorf("send failed (%v) and queue failed: %w", err, qerr)
	}
	return err
}

func (s *Sender) SendMetric(metric collector.Metrics) error {
	return s.post("/api/metrics", metric)
}

func (s *Sender) SendHeartbeat() error {
	return s.post("/api/agents/heartbeat", nil)
}

func (s *Sender) post(endpoint string, data interface{}) error {
	var payload []byte
	var err error
	if data != nil {
		payload, err = json.Marshal(data)
		if err != nil {
			return err
		}
	}

	req, err := http.NewRequest("POST", s.cfg.ServerURL+endpoint, bytes.NewBuffer(payload))
	if err != nil {
		return err
	}

	req.Header.Set("Content-Type", "application/json")
	if s.cfg.AgentKey != "" {
		req.Header.Set("X-Agent-Key", s.cfg.AgentKey)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		fmt.Printf("Failed to send to %s: %v\n", endpoint, err)
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		// fmt.Printf("[sender] Successfully sent to %s\n", endpoint)
		return nil
	}
	return &statusError{code: resp.StatusCode}
}

type statusError struct{ code int }

func (e *statusError) Error() string { return fmt.Sprintf("server returned %d", e.code) }

func (s *Sender) DrainQueue() {
	// One drain at a time; a concurrent caller simply skips.
	if !s.draining.TryLock() {
		return
	}
	defer s.draining.Unlock()
	// Simple drain implementation for Logs only for now to keep it simple
	// In production, we'd queue metrics too, but logs are more critical.
	events, err := s.queue.Drain()
	if err != nil {
		fmt.Printf("Failed to drain queue: %v\n", err)
		return
	}
	if len(events) > 0 {
		fmt.Printf("Resending %d queued events...\n", len(events))
		for i, event := range events {
			if err := s.SendOrQueue(event); err != nil {
				// Server went away mid-drain: SendOrQueue re-queued this
				// event; put the rest back too and stop.
				for _, rest := range events[i+1:] {
					_ = s.queue.Enqueue(rest)
				}
				return
			}
		}
	}
}
