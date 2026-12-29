package detectors

import (
	"time"

	"flowsentry/internal/pipeline"
	privatemath "flowsentry/private-math"
)

const (
	C2BeaconJitterThreshold = 0.25
	C2BeaconFFTThreshold    = 3.0
)

func DetectC2Beacon(flow pipeline.Flow, now time.Time) *pipeline.Alert {
	intervals := EventIntervals(flow)
	jitter := privatemath.CalcJitter(intervals)
	if jitter >= C2BeaconJitterThreshold {
		return nil
	}
	fftPeak := privatemath.CalcFFTPeak(intervals)
	if fftPeak <= C2BeaconFFTThreshold {
		return nil
	}
	return &pipeline.Alert{
		Kind:      "C2 Beacon",
		Tactic:    "Command and Control",
		Technique: "T1071",
		Flow:      flow,
		Metrics: pipeline.Metrics{
			Jitter:     jitter,
			Asymmetry:  privatemath.CalcAsymmetry(flow.BytesSent, flow.BytesReceived),
			FFTPeak:    fftPeak,
			SigmaBytes: privatemath.CalcSigmaBytes(flow.IntervalSizes),
		},
		CreatedAt: now,
	}
}
