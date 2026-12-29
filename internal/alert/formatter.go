package alert

import (
	"encoding/json"
	"time"

	"flowsentry/internal/pipeline"
)

type FlowData struct {
	SrcIP           string    `json:"src_ip"`
	DstIP           string    `json:"dst_ip"`
	SrcPort         uint16    `json:"src_port"`
	DstPort         uint16    `json:"dst_port"`
	Proto           uint8     `json:"proto"`
	BytesSent       uint64    `json:"bytes_sent"`
	BytesReceived   uint64    `json:"bytes_received"`
	PacketsSent     uint64    `json:"packets_sent"`
	PacketsReceived uint64    `json:"packets_received"`
	Start           time.Time `json:"start"`
	End             time.Time `json:"end"`
	EventCount      int       `json:"event_count"`
}

type MetricsData struct {
	Jitter     float64 `json:"jitter"`
	Asymmetry  float64 `json:"asymmetry"`
	FFTPeak    float64 `json:"fft_peak"`
	SigmaBytes float64 `json:"sigma_bytes"`
}

type JSONAlert struct {
	Kind      string      `json:"kind"`
	Tactic    string      `json:"tactic"`
	Technique string      `json:"technique"`
	Severity  int         `json:"severity"`
	CreatedAt time.Time   `json:"created_at"`
	Metrics   MetricsData `json:"metrics"`
	FlowData  FlowData    `json:"flow_data"`
}

func Format(a pipeline.Alert) ([]byte, error) {
	severity := a.Severity
	if severity < 0 {
		severity = 0
	}
	if severity > 100 {
		severity = 100
	}
	out := JSONAlert{
		Kind:      a.Kind,
		Tactic:    a.Tactic,
		Technique: a.Technique,
		Severity:  severity,
		CreatedAt: a.CreatedAt.UTC(),
		Metrics: MetricsData{
			Jitter:     a.Metrics.Jitter,
			Asymmetry:  a.Metrics.Asymmetry,
			FFTPeak:    a.Metrics.FFTPeak,
			SigmaBytes: a.Metrics.SigmaBytes,
		},
		FlowData: FlowData{
			SrcIP:           a.Flow.SrcIP.String(),
			DstIP:           a.Flow.DstIP.String(),
			SrcPort:         a.Flow.SrcPort,
			DstPort:         a.Flow.DstPort,
			Proto:           a.Flow.Proto,
			BytesSent:       a.Flow.BytesSent,
			BytesReceived:   a.Flow.BytesReceived,
			PacketsSent:     a.Flow.PacketsSent,
			PacketsReceived: a.Flow.PacketsReceived,
			Start:           a.Flow.Start.UTC(),
			End:             a.Flow.End.UTC(),
			EventCount:      len(a.Flow.EventTimes),
		},
	}
	return json.Marshal(out)
}
