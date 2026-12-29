package webhook

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"flowsentry/internal/alert"
	"flowsentry/internal/pipeline"
)

type Config struct {
	URL        string
	MaxRetries int
	BaseDelay  time.Duration
	Client     *http.Client
}

type Exporter struct {
	url        string
	maxRetries int
	baseDelay  time.Duration
	client     *http.Client
}

func New(cfg Config) (*Exporter, error) {
	if cfg.URL == "" {
		return nil, errors.New("webhook: URL is required")
	}
	if cfg.MaxRetries <= 0 {
		cfg.MaxRetries = 3
	}
	if cfg.BaseDelay <= 0 {
		cfg.BaseDelay = 500 * time.Millisecond
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: 5 * time.Second}
	}
	return &Exporter{
		url:        cfg.URL,
		maxRetries: cfg.MaxRetries,
		baseDelay:  cfg.BaseDelay,
		client:     cfg.Client,
	}, nil
}

func (e *Exporter) Send(ctx context.Context, a pipeline.Alert) error {
	body, err := alert.Format(a)
	if err != nil {
		return err
	}
	delay := e.baseDelay
	var lastErr error
	for attempt := 0; attempt <= e.maxRetries; attempt++ {
		if attempt > 0 {
			if err := wait(ctx, delay); err != nil {
				return err
			}
			delay *= 2
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.url, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := e.client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		if resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("webhook: server returned %d", resp.StatusCode)
			continue
		}
		return fmt.Errorf("webhook: server returned %d", resp.StatusCode)
	}
	return lastErr
}

func (e *Exporter) Export(ctx context.Context, alerts <-chan pipeline.Alert) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case a, ok := <-alerts:
			if !ok {
				return nil
			}
			if err := e.Send(ctx, a); err != nil {
				return err
			}
		}
	}
}

func wait(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
