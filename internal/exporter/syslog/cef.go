package syslog

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"flowsentry/internal/pipeline"
)

type Exporter struct {
	conn net.Conn
}

func New(network, addr string) (*Exporter, error) {
	if network != "udp" && network != "tcp" {
		return nil, fmt.Errorf("syslog: unsupported network %q", network)
	}
	conn, err := net.DialTimeout(network, addr, 2*time.Second)
	if err != nil {
		return nil, fmt.Errorf("syslog: dial %s %s: %w", network, addr, err)
	}
	return &Exporter{conn: conn}, nil
}

func (e *Exporter) Close() error {
	if e.conn == nil {
		return nil
	}
	return e.conn.Close()
}

func FormatCEF(a pipeline.Alert) string {
	severity := a.Severity / 10
	if severity < 0 {
		severity = 0
	}
	if severity > 10 {
		severity = 10
	}
	sigID := "1000"
	switch a.Kind {
	case "Interactive Shell":
		sigID = "1001"
	case "C2 Beacon":
		sigID = "1002"
	}
	header := fmt.Sprintf("CEF:0|FlowSentry|NDR|1.0.0|%s|%s|%d|",
		sigID, escapeHeader(a.Kind), severity)
	ext := []string{
		"src=" + escapeExt(a.Flow.SrcIP.String()),
		"dst=" + escapeExt(a.Flow.DstIP.String()),
		fmt.Sprintf("spt=%d", a.Flow.SrcPort),
		fmt.Sprintf("dpt=%d", a.Flow.DstPort),
		fmt.Sprintf("proto=%d", a.Flow.Proto),
		fmt.Sprintf("bytesOut=%d", a.Flow.BytesSent),
		fmt.Sprintf("bytesIn=%d", a.Flow.BytesReceived),
		"cat=" + escapeExt(a.Tactic),
		"cs1Label=technique",
		"cs1=" + escapeExt(a.Technique),
		"cs2Label=kind",
		"cs2=" + escapeExt(a.Kind),
		fmt.Sprintf("cn1Label=jitter"),
		fmt.Sprintf("cn1=%.4f", a.Metrics.Jitter),
		fmt.Sprintf("cn2Label=asymmetry"),
		fmt.Sprintf("cn2=%.4f", a.Metrics.Asymmetry),
		fmt.Sprintf("cn3Label=fftPeak"),
		fmt.Sprintf("cn3=%.4f", a.Metrics.FFTPeak),
		fmt.Sprintf("cn4Label=sigmaBytes"),
		fmt.Sprintf("cn4=%.4f", a.Metrics.SigmaBytes),
	}
	return header + strings.Join(ext, " ")
}

func (e *Exporter) Send(a pipeline.Alert) error {
	if e.conn == nil {
		return fmt.Errorf("syslog: exporter is not connected")
	}
	msg := FormatCEF(a) + "\n"
	_, err := e.conn.Write([]byte(msg))
	return err
}

func (e *Exporter) Export(ctx context.Context, alerts <-chan pipeline.Alert) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case a, ok := <-alerts:
			if !ok {
				return nil
			}
			if err := e.Send(a); err != nil {
				return err
			}
		}
	}
}

func escapeHeader(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, "|", `\|`)
}

func escapeExt(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "=", `\=`)
	return strings.ReplaceAll(s, "\n", `\n`)
}
