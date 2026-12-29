package detectors

import "flowsentry/internal/pipeline"

const (
	WeightInteractiveShell = 65
	WeightC2Beacon         = 80
	WeightUnknown          = 10
)

func Normalize(score int) int {
	if score < 0 {
		return 0
	}
	if score > 100 {
		return 100
	}
	return score
}

func weightForKind(kind string) int {
	switch kind {
	case "Interactive Shell":
		return WeightInteractiveShell
	case "C2 Beacon":
		return WeightC2Beacon
	default:
		return WeightUnknown
	}
}

func ScoreAlert(alert pipeline.Alert) int {
	return Normalize(weightForKind(alert.Kind))
}

func Score(alerts []pipeline.Alert) int {
	seen := make(map[string]bool, len(alerts))
	total := 0
	for _, alert := range alerts {
		if seen[alert.Kind] {
			continue
		}
		seen[alert.Kind] = true
		total += weightForKind(alert.Kind)
	}
	return Normalize(total)
}
