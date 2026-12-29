package detectors

import (
	"math/rand"
	"testing"
	"time"
)

func TestDetectC2Beacon(t *testing.T) {
	now := time.Unix(1700001000, 0)
	rng := rand.New(rand.NewSource(7))
	seconds := make([]float64, 120)
	sizes := make([]uint64, 120)
	for i := range seconds {
		seconds[i] = 60 + (rng.Float64()*2-1)*5
		sizes[i] = uint64(240 + rng.Intn(21))
	}
	beacon := flowWithIntervals(seconds, 32000, 30000)
	beacon.IntervalSizes = sizes
	alert := DetectC2Beacon(beacon, now)
	if alert == nil {
		t.Fatal("expected C2 beacon alert")
	}
	if alert.Kind != "C2 Beacon" || alert.Tactic != "Command and Control" || alert.Technique != "T1071" {
		t.Fatalf("unexpected alert: %+v", alert)
	}
	if alert.Metrics.Jitter >= 0.25 || alert.Metrics.FFTPeak <= 3.0 || alert.Metrics.SigmaBytes == 0 {
		t.Fatalf("unexpected metrics: %+v", alert.Metrics)
	}

	chaotic := make([]float64, 120)
	for i := range chaotic {
		chaotic[i] = 5 + rng.ExpFloat64()*60
	}
	web := flowWithIntervals(chaotic, 500, 10000)
	if got := DetectC2Beacon(web, now); got != nil {
		t.Fatalf("chaotic web traffic triggered beacon detector: %+v", got)
	}
	sparse := flowWithIntervals([]float64{30, 142, 11, 205, 7, 88, 19, 160, 3, 120}, 1000, 1000)
	if got := DetectC2Beacon(sparse, now); got != nil {
		t.Fatalf("low FFT peak traffic triggered beacon detector: %+v", got)
	}
}
