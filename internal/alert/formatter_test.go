package alert

import (
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"flowsentry/internal/pipeline"
)

// обязательные поля алерта.
var alertSchemaFields = []string{"kind", "tactic", "technique", "severity", "created_at", "metrics", "flow_data"}

func TestFormatAlertMatchesSchema(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	a := pipeline.Alert{
		Kind:      "C2 Beacon",
		Severity:  80,
		Tactic:    "Command and Control",
		Technique: "T1071",
		Flow: pipeline.Flow{
			SrcIP:           netip.MustParseAddr("10.0.0.1"),
			DstIP:           netip.MustParseAddr("203.0.113.5"),
			SrcPort:         50000,
			DstPort:         443,
			Proto:           6,
			BytesSent:       1000,
			BytesReceived:   900,
			PacketsSent:     10,
			PacketsReceived: 9,
			Start:           now,
			End:             now.Add(time.Hour),
			EventTimes:      []time.Time{now, now.Add(time.Minute)},
		},
		Metrics:   pipeline.Metrics{Jitter: 0.05, Asymmetry: 1.1, FFTPeak: 6.5, SigmaBytes: 12},
		CreatedAt: now,
	}
	raw, err := Format(a)
	if err != nil {
		t.Fatalf("Format() error = %v", err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	for _, field := range alertSchemaFields {
		if _, ok := m[field]; !ok {
			t.Fatalf("missing schema field %q in %s", field, raw)
		}
	}
	var out JSONAlert
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out.Tactic != a.Tactic || out.Technique != a.Technique || out.Severity != 80 {
		t.Fatalf("unexpected alert fields: %+v", out)
	}
	if out.FlowData.SrcIP != "10.0.0.1" || out.FlowData.DstPort != 443 || out.FlowData.EventCount != 2 {
		t.Fatalf("unexpected flow_data: %+v", out.FlowData)
	}
}

func TestFormatClampsSeverity(t *testing.T) {
	for _, tc := range []struct{ in, want int }{{-5, 0}, {0, 0}, {100, 100}, {150, 100}} {
		raw, err := Format(pipeline.Alert{Severity: tc.in, Flow: pipeline.Flow{Start: time.Unix(0, 0), End: time.Unix(0, 0)}, CreatedAt: time.Unix(0, 0)})
		if err != nil {
			t.Fatal(err)
		}
		var out JSONAlert
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		if out.Severity != tc.want {
			t.Fatalf("severity %d clamped to %d, want %d", tc.in, out.Severity, tc.want)
		}
	}
}
