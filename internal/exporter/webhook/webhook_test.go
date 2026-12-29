package webhook

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	"flowsentry/internal/pipeline"
)

func testAlert() pipeline.Alert {
	now := time.Unix(1700000000, 0).UTC()
	return pipeline.Alert{
		Kind:      "Interactive Shell",
		Severity:  65,
		Tactic:    "Execution",
		Technique: "T1059",
		Flow: pipeline.Flow{
			SrcIP:   netip.MustParseAddr("10.0.0.1"),
			DstIP:   netip.MustParseAddr("203.0.113.5"),
			SrcPort: 50000,
			DstPort: 4444,
			Proto:   6,
			Start:   now,
			End:     now.Add(time.Minute),
		},
		CreatedAt: now,
	}
}

func TestSendRetriesOn5xxWithBackoff(t *testing.T) {
	var mu sync.Mutex
	var times []time.Time
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		body, _ := io.ReadAll(r.Body)
		if len(body) == 0 || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("unexpected request body/header")
		}
		times = append(times, time.Now())
		attempts++
		if attempts <= 2 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	exp, err := New(Config{URL: srv.URL, MaxRetries: 3, BaseDelay: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := exp.Send(context.Background(), testAlert()); err != nil {
		t.Fatalf("Send() error = %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(times) != 3 {
		t.Fatalf("attempts = %d, want 3", len(times))
	}
	firstGap := times[1].Sub(times[0])
	secondGap := times[2].Sub(times[1])
	if firstGap < 15*time.Millisecond || secondGap < 35*time.Millisecond || secondGap <= firstGap {
		t.Fatalf("backoff gaps not increasing: first=%v second=%v", firstGap, secondGap)
	}
}

func TestSendErrorsAndExport(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	exp, err := New(Config{URL: srv.URL, MaxRetries: 2, BaseDelay: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := exp.Send(context.Background(), testAlert()); err == nil {
		t.Fatal("permanent 500 should return error")
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3 (1 + 2 retries)", attempts)
	}

	badStatus := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer badStatus.Close()
	exp4xx, err := New(Config{URL: badStatus.URL, MaxRetries: 3, BaseDelay: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := exp4xx.Send(context.Background(), testAlert()); err == nil {
		t.Fatal("400 should return error")
	}

	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer okSrv.Close()
	expOK, err := New(Config{URL: okSrv.URL, BaseDelay: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	alerts := make(chan pipeline.Alert, 1)
	alerts <- testAlert()
	close(alerts)
	if err := expOK.Export(context.Background(), alerts); err != nil {
		t.Fatalf("Export() error = %v", err)
	}
	if _, err := New(Config{}); err == nil {
		t.Fatal("empty URL should fail")
	}
}
