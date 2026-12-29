package pipeline

import (
	"context"
	"errors"
	"testing"
	"time"
)

type sliceReader struct {
	flows []Flow
	err   error
}

func (r sliceReader) Read(ctx context.Context) (<-chan Flow, error) {
	if r.err != nil {
		return nil, r.err
	}
	ch := make(chan Flow)
	go func() {
		defer close(ch)
		for _, f := range r.flows {
			select {
			case ch <- f:
			case <-ctx.Done():
				return
			}
		}
	}()
	return ch, nil
}

type multiplyStage struct{ factor uint64 }

func (s multiplyStage) Process(ctx context.Context, in <-chan Flow) <-chan Flow {
	out := make(chan Flow)
	go func() {
		defer close(out)
		for f := range in {
			f.BytesSent *= s.factor
			select {
			case out <- f:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out
}

func TestPipelinePassesMockFlows(t *testing.T) {
	now := time.Unix(1000, 0)
	reader := sliceReader{flows: []Flow{
		{BytesSent: 10, Start: now, End: now},
		{BytesSent: 20, Start: now, End: now},
	}}
	var got []Flow
	pipe := &Pipeline{
		Reader: reader,
		Stages: []Processor{multiplyStage{2}, multiplyStage{3}},
		Sink: func(_ context.Context, in <-chan Flow) error {
			for f := range in {
				got = append(got, f)
			}
			return nil
		},
	}
	if err := pipe.Run(context.Background()); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if len(got) != 2 || got[0].BytesSent != 60 || got[1].BytesSent != 120 {
		t.Fatalf("unexpected flows: %+v", got)
	}
}

func TestPipelineErrors(t *testing.T) {
	wantErr := errors.New("boom")
	if err := (&Pipeline{}).Run(context.Background()); err == nil {
		t.Fatal("nil reader should fail")
	}
	if err := (&Pipeline{Reader: sliceReader{err: wantErr}}).Run(context.Background()); !errors.Is(err, wantErr) {
		t.Fatalf("reader error = %v, want %v", err, wantErr)
	}
	if err := (&Pipeline{Reader: sliceReader{}, Stages: []Processor{nil}}).Run(context.Background()); err == nil {
		t.Fatal("nil stage should fail")
	}
}

func TestPipelineDrainsWithoutSinkAndStopsOnCancel(t *testing.T) {
	reader := sliceReader{flows: []Flow{{BytesSent: 1}, {BytesSent: 2}}}
	if err := (&Pipeline{Reader: reader}).Run(context.Background()); err != nil {
		t.Fatalf("Run() with drain error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := (&Pipeline{Reader: sliceReader{flows: []Flow{{BytesSent: 1}}}}).Run(ctx); err == nil {
		t.Fatal("cancelled context should return error")
	}
}
