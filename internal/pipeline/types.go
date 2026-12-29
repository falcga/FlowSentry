package pipeline

import (
	"context"
	"net/netip"
	"time"
)

type Flow struct {
	SrcIP, DstIP     netip.Addr // 5-tuple
	SrcPort, DstPort uint16
	Proto            uint8

	BytesSent, BytesReceived     uint64
	PacketsSent, PacketsReceived uint64
	Start, End                   time.Time
	EventTimes                   []time.Time
	IntervalSizes                []uint64
}

type Metrics struct {
	Jitter     float64
	Asymmetry  float64
	FFTPeak    float64
	SigmaBytes float64
}

type Alert struct {
	Kind      string
	Severity  int
	Tactic    string
	Technique string
	Flow      Flow
	Metrics   Metrics
	CreatedAt time.Time
}

type FlowReader interface {
	Read(ctx context.Context) (<-chan Flow, error)
}

type Processor interface {
	Process(ctx context.Context, in <-chan Flow) <-chan Flow
}

type AlertExporter interface {
	Export(ctx context.Context, alerts <-chan Alert) error
}
