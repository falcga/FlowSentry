package aggregate

import (
	"net/netip"
	"testing"
	"time"

	"flowsentry/internal/pipeline"
)

func testFlow(srcPort uint16, bytes uint64, ts time.Time) pipeline.Flow {
	return pipeline.Flow{
		SrcIP:         netip.MustParseAddr("10.0.0.1"),
		DstIP:         netip.MustParseAddr("203.0.113.5"),
		SrcPort:       srcPort,
		DstPort:       443,
		Proto:         6,
		BytesSent:     bytes,
		PacketsSent:   1,
		Start:         ts,
		End:           ts,
		EventTimes:    []time.Time{ts},
		IntervalSizes: []uint64{bytes},
	}
}

func TestBufferAggregatesHundredPackets(t *testing.T) {
	buf := New(5*time.Minute, 16)
	base := time.Unix(1700000000, 0)
	for i := 0; i < 100; i++ {
		flushed := buf.Add(testFlow(50000, 100, base.Add(time.Duration(i)*time.Second)), base.Add(time.Duration(i)*time.Second))
		if len(flushed) != 0 {
			t.Fatalf("unexpected flush at %d: %+v", i, flushed)
		}
	}
	if buf.Len() != 1 {
		t.Fatalf("Len() = %d, want 1", buf.Len())
	}
	flows := buf.Drain()
	if len(flows) != 1 {
		t.Fatalf("Drain() returned %d flows, want 1", len(flows))
	}
	f := flows[0]
	if f.BytesSent != 10000 || f.PacketsSent != 100 || len(f.IntervalSizes) != 100 {
		t.Fatalf("unexpected aggregate: bytes=%d packets=%d sizes=%d", f.BytesSent, f.PacketsSent, len(f.IntervalSizes))
	}
	if f.SrcPort != 50000 || f.DstPort != 443 {
		t.Fatalf("unexpected key: %+v", f)
	}
}

func TestBufferSeparatesKeysAndExpiresWindow(t *testing.T) {
	buf := New(5*time.Minute, 16)
	base := time.Unix(1700000000, 0)
	buf.Add(testFlow(50000, 10, base), base)
	buf.Add(testFlow(50001, 20, base), base)
	if buf.Len() != 2 {
		t.Fatalf("Len() = %d, want 2", buf.Len())
	}
	flushed := buf.Flush(base.Add(4 * time.Minute))
	if len(flushed) != 0 {
		t.Fatalf("early flush: %+v", flushed)
	}
	flushed = buf.Flush(base.Add(5 * time.Minute))
	if len(flushed) != 2 || buf.Len() != 0 {
		t.Fatalf("late flush got %d flows, len=%d", len(flushed), buf.Len())
	}
}

func TestBufferEvictsOldestWhenFull(t *testing.T) {
	buf := New(5*time.Minute, 2)
	base := time.Unix(1700000000, 0)
	buf.Add(testFlow(1, 1, base), base)
	buf.Add(testFlow(2, 2, base), base)
	evicted := buf.Add(testFlow(3, 3, base), base)
	if len(evicted) != 1 || evicted[0].BytesSent != 1 || buf.Len() != 2 {
		t.Fatalf("unexpected eviction: %+v len=%d", evicted, buf.Len())
	}
	if got := buf.Drain(); len(got) != 2 {
		t.Fatalf("Drain len = %d, want 2", len(got))
	}
}
