package analysis

import (
	"encoding/csv"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	privatemath "flowsentry/private-math"
)

type Record struct {
	ID            string
	Label         string
	Intervals     []time.Duration
	Sizes         []uint64
	BytesSent     uint64
	BytesReceived uint64
}

type FeatureRow struct {
	ID         string
	Label      string
	Jitter     float64
	Asymmetry  float64
	FFTPeak    float64
	SigmaBytes float64
}

var csvHeader = []string{"id", "label", "intervals_ms", "sizes", "bytes_sent", "bytes_received"}

// формат из generate_dataset.py
func ReadDatasetCSV(r io.Reader) ([]Record, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	header, err := cr.Read()
	if err != nil {
		return nil, fmt.Errorf("read header: %w", err)
	}
	if len(header) < len(csvHeader) {
		return nil, fmt.Errorf("unexpected header: %v", header)
	}
	for i, want := range csvHeader {
		if strings.TrimSpace(header[i]) != want {
			return nil, fmt.Errorf("header column %d = %q, want %q", i, header[i], want)
		}
	}
	var records []Record
	for line := 2; ; line++ {
		row, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		if len(row) < len(csvHeader) {
			return nil, fmt.Errorf("line %d: expected %d columns, got %d", line, len(csvHeader), len(row))
		}
		intervals, err := parseIntervals(row[2])
		if err != nil {
			return nil, fmt.Errorf("line %d intervals: %w", line, err)
		}
		sizes, err := parseSizes(row[3])
		if err != nil {
			return nil, fmt.Errorf("line %d sizes: %w", line, err)
		}
		sent, err := strconv.ParseUint(strings.TrimSpace(row[4]), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("line %d bytes_sent: %w", line, err)
		}
		received, err := strconv.ParseUint(strings.TrimSpace(row[5]), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("line %d bytes_received: %w", line, err)
		}
		records = append(records, Record{
			ID:            strings.TrimSpace(row[0]),
			Label:         strings.TrimSpace(row[1]),
			Intervals:     intervals,
			Sizes:         sizes,
			BytesSent:     sent,
			BytesReceived: received,
		})
	}
	return records, nil
}

func parseIntervals(field string) ([]time.Duration, error) {
	field = strings.TrimSpace(field)
	if field == "" {
		return nil, nil
	}
	parts := strings.Split(field, "|")
	out := make([]time.Duration, 0, len(parts))
	for _, part := range parts {
		ms, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64)
		if err != nil {
			return nil, err
		}
		out = append(out, time.Duration(ms)*time.Millisecond)
	}
	return out, nil
}

func parseSizes(field string) ([]uint64, error) {
	field = strings.TrimSpace(field)
	if field == "" {
		return nil, nil
	}
	parts := strings.Split(field, "|")
	out := make([]uint64, 0, len(parts))
	for _, part := range parts {
		v, err := strconv.ParseUint(strings.TrimSpace(part), 10, 64)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func Extract(records []Record) []FeatureRow {
	rows := make([]FeatureRow, 0, len(records))
	for _, rec := range records {
		m := privatemath.ComputeMetrics(rec.Intervals, rec.BytesSent, rec.BytesReceived, rec.Sizes)
		rows = append(rows, FeatureRow{
			ID:         rec.ID,
			Label:      rec.Label,
			Jitter:     m.Jitter,
			Asymmetry:  m.Asymmetry,
			FFTPeak:    m.FFTPeak,
			SigmaBytes: m.SigmaBytes,
		})
	}
	return rows
}

func WriteFeaturesCSV(w io.Writer, rows []FeatureRow) error {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"id", "label", "jitter", "asymmetry", "fft_peak", "sigma_bytes"}); err != nil {
		return err
	}
	for _, row := range rows {
		values := []string{
			row.ID,
			row.Label,
			formatFloat(row.Jitter),
			formatFloat(row.Asymmetry),
			formatFloat(row.FFTPeak),
			formatFloat(row.SigmaBytes),
		}
		if err := cw.Write(values); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

func formatFloat(v float64) string {
	return strconv.FormatFloat(v, 'g', -1, 64)
}
