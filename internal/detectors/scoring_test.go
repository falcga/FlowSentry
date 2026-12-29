package detectors

import (
	"testing"

	"flowsentry/internal/pipeline"
)

func TestScoreBoundaries(t *testing.T) {
	if got := Normalize(-100); got != 0 {
		t.Fatalf("Normalize(-100) = %d, want 0", got)
	}
	if got := Normalize(0); got != 0 {
		t.Fatalf("Normalize(0) = %d, want 0", got)
	}
	if got := Normalize(100); got != 100 {
		t.Fatalf("Normalize(100) = %d, want 100", got)
	}
	if got := Normalize(1000); got != 100 {
		t.Fatalf("Normalize(1000) = %d, want 100", got)
	}
	if got := ScoreAlert(pipeline.Alert{Kind: "Interactive Shell"}); got != WeightInteractiveShell {
		t.Fatalf("shell alert score = %d, want %d", got, WeightInteractiveShell)
	}
	if got := ScoreAlert(pipeline.Alert{Kind: "C2 Beacon"}); got != WeightC2Beacon {
		t.Fatalf("beacon alert score = %d, want %d", got, WeightC2Beacon)
	}
}

func TestScoreAggregatesMultipleAlerts(t *testing.T) {
	if got := Score(nil); got != 0 {
		t.Fatalf("empty alerts score = %d, want 0", got)
	}
	single := []pipeline.Alert{{Kind: "Interactive Shell"}}
	dup := append(single, pipeline.Alert{Kind: "Interactive Shell"})
	if got := Score(dup); got != Score(single) {
		t.Fatalf("duplicate alert changed score: %d vs %d", got, Score(single))
	}
	both := []pipeline.Alert{{Kind: "Interactive Shell"}, {Kind: "C2 Beacon"}}
	if got := Score(both); got != 100 {
		t.Fatalf("combined score = %d, want 100 (clamped)", got)
	}
	many := []pipeline.Alert{{Kind: "C2 Beacon"}, {Kind: "C2 Beacon"}, {Kind: "Unknown"}}
	if got := Score(many); got < 0 || got > 100 || got != 90 {
		t.Fatalf("many alerts score = %d, want 90 within 0..100", got)
	}
}
