package detectors

import (
	"net/netip"
	"testing"
	"time"

	"flowsentry/internal/pipeline"
)

func flowWithIntervals(seconds []float64, sent, received uint64) pipeline.Flow {
	base := time.Unix(1700000000, 0)
	times := make([]time.Time, 0, len(seconds)+1)
	cur := base
	times = append(times, cur)
	for _, s := range seconds {
		cur = cur.Add(time.Duration(s * float64(time.Second)))
		times = append(times, cur)
	}
	return pipeline.Flow{
		SrcIP:         netip.MustParseAddr("10.0.0.5"),
		DstIP:         netip.MustParseAddr("198.51.100.7"),
		SrcPort:       51515,
		DstPort:       4444,
		Proto:         6,
		BytesSent:     sent,
		BytesReceived: received,
		Start:         times[0],
		End:           times[len(times)-1],
		EventTimes:    times,
		IntervalSizes: []uint64{sent},
	}
}

func TestDetectInteractiveShell(t *testing.T) {
	now := time.Unix(1700001000, 0)
	human := flowWithIntervals([]float64{2, 55, 4, 120, 3, 40, 8, 95, 1, 70}, 30000, 1200)
	alert := DetectInteractiveShell(human, now)
	if alert == nil {
		t.Fatal("expected interactive shell alert")
	}
	if alert.Kind != "Interactive Shell" || alert.Tactic != "Execution" || alert.Technique != "T1059" {
		t.Fatalf("unexpected alert fields: %+v", alert)
	}
	if alert.Metrics.Asymmetry <= 3.0 || alert.Metrics.Jitter <= 0.5 || !alert.CreatedAt.Equal(now) {
		t.Fatalf("unexpected metrics: %+v", alert.Metrics)
	}

	if got := DetectInteractiveShell(flowWithIntervals([]float64{2, 55, 4, 120, 3, 40}, 500, 10000), now); got != nil {
		t.Fatal("HTTP download must not trigger shell detector")
	}
	if got := DetectInteractiveShell(flowWithIntervals([]float64{30, 30, 30, 30}, 30000, 1000), now); got != nil {
		t.Fatal("low jitter must not trigger shell detector")
	}
	if got := DetectInteractiveShell(flowWithIntervals([]float64{2, 55, 4, 120}, 3000, 1000), now); got != nil {
		t.Fatal("asymmetry == 3.0 boundary must not trigger")
	}
}

func TestEventIntervals(t *testing.T) {
	if got := EventIntervals(pipeline.Flow{}); got != nil {
		t.Fatalf("empty EventTimes intervals = %v", got)
	}
	base := time.Unix(0, 0)
	f := pipeline.Flow{EventTimes: []time.Time{base, base.Add(2 * time.Second), base.Add(5 * time.Second)}}
	got := EventIntervals(f)
	if len(got) != 2 || got[0] != 2*time.Second || got[1] != 3*time.Second {
		t.Fatalf("EventIntervals() = %v", got)
	}
}
