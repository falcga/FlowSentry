package dummy

import (
	"context"
	"testing"

	"flowsentry/internal/pipeline"
)

func TestReaderEmitsFlows(t *testing.T) {
	r := New([]pipeline.Flow{{BytesSent: 1}, {BytesSent: 2}})
	ch, err := r.Read(context.Background())
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	var got []pipeline.Flow
	for f := range ch {
		got = append(got, f)
	}
	if len(got) != 2 || got[0].BytesSent != 1 || got[1].BytesSent != 2 {
		t.Fatalf("unexpected flows: %+v", got)
	}
}

func TestReaderStopsOnCancelledContext(t *testing.T) {
	r := New([]pipeline.Flow{{BytesSent: 1}})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ch, err := r.Read(ctx)
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	for range ch {
		t.Fatal("cancelled reader emitted a flow")
	}
}
