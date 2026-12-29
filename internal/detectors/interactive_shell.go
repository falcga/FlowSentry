package detectors

import (
	"time"

	"flowsentry/internal/pipeline"
	privatemath "flowsentry/private-math"
)

const (
	InteractiveShellAsymmetryThreshold = 3.0
	InteractiveShellJitterThreshold    = 0.5
)

func EventIntervals(flow pipeline.Flow) []time.Duration {
	if len(flow.EventTimes) < 2 {
		return nil
	}
	out := make([]time.Duration, 0, len(flow.EventTimes)-1)
	for i := 1; i < len(flow.EventTimes); i++ {
		out = append(out, flow.EventTimes[i].Sub(flow.EventTimes[i-1]))
	}
	return out
}

func DetectInteractiveShell(flow pipeline.Flow, now time.Time) *pipeline.Alert {
	intervals := EventIntervals(flow)
	jitter := privatemath.CalcJitter(intervals)
	asymmetry := privatemath.CalcAsymmetry(flow.BytesSent, flow.BytesReceived)
	if asymmetry <= InteractiveShellAsymmetryThreshold || jitter <= InteractiveShellJitterThreshold {
		return nil
	}
	return &pipeline.Alert{
		Kind:      "Interactive Shell",
		Tactic:    "Execution",
		Technique: "T1059",
		Flow:      flow,
		Metrics: pipeline.Metrics{
			Jitter:     jitter,
			Asymmetry:  asymmetry,
			SigmaBytes: privatemath.CalcSigmaBytes(flow.IntervalSizes),
		},
		CreatedAt: now,
	}
}
