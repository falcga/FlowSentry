package analysis

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestReadDatasetCSVAndExtract(t *testing.T) {
	input := "id,label,intervals_ms,sizes,bytes_sent,bytes_received\n" +
		"s1,shell,1000|2000|3000|4000,120|40|120|40,360,120\n"
	records, err := ReadDatasetCSV(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ReadDatasetCSV() error = %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("len(records) = %d, want 1", len(records))
	}
	if got := records[0].Intervals[1]; got != 2*time.Second {
		t.Fatalf("interval[1] = %v, want 2s", got)
	}
	if got := records[0].BytesSent; got != 360 {
		t.Fatalf("BytesSent = %d, want 360", got)
	}

	rows := Extract(records)
	if len(rows) != 1 {
		t.Fatalf("len(rows) = %d, want 1", len(rows))
	}
	if rows[0].ID != "s1" || rows[0].Label != "shell" {
		t.Fatalf("row = %+v", rows[0])
	}
	if rows[0].Jitter <= 0 || rows[0].Asymmetry != 3 || rows[0].FFTPeak < 0 || rows[0].SigmaBytes <= 0 {
		t.Fatalf("unexpected metrics: %+v", rows[0])
	}

	var buf bytes.Buffer
	if err := WriteFeaturesCSV(&buf, rows); err != nil {
		t.Fatalf("WriteFeaturesCSV() error = %v", err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 || lines[0] != "id,label,jitter,asymmetry,fft_peak,sigma_bytes" {
		t.Fatalf("unexpected CSV output: %q", buf.String())
	}
}

func TestReadDatasetCSVErrors(t *testing.T) {
	cases := []struct {
		name string
		data string
	}{
		{"empty", ""},
		{"bad header", "id,label\n"},
		{"bad interval", "id,label,intervals_ms,sizes,bytes_sent,bytes_received\n1,web,abc,,1,1\n"},
		{"bad size", "id,label,intervals_ms,sizes,bytes_sent,bytes_received\n1,web,1000|2000,x|1,1,1\n"},
		{"bad sent", "id,label,intervals_ms,sizes,bytes_sent,bytes_received\n1,web,1000|2000,1|2,x,1\n"},
		{"bad received", "id,label,intervals_ms,sizes,bytes_sent,bytes_received\n1,web,1000|2000,1|2,1,x\n"},
		{"short row", "id,label,intervals_ms,sizes,bytes_sent,bytes_received\n1,web\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ReadDatasetCSV(strings.NewReader(tc.data)); err == nil {
				t.Fatalf("expected error for %q", tc.data)
			}
		})
	}
}
