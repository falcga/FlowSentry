package syslog

import (
	"bufio"
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"flowsentry/internal/pipeline"
)

func sampleAlert() pipeline.Alert {
	now := time.Unix(1700000000, 0).UTC()
	return pipeline.Alert{
		Kind:      "C2 Beacon",
		Severity:  80,
		Tactic:    "Command and Control",
		Technique: "T1071",
		Flow: pipeline.Flow{
			SrcIP:         netip.MustParseAddr("10.0.0.1"),
			DstIP:         netip.MustParseAddr("203.0.113.5"),
			SrcPort:       50000,
			DstPort:       443,
			Proto:         6,
			BytesSent:     1000,
			BytesReceived: 900,
			Start:         now,
			End:           now.Add(time.Hour),
		},
		Metrics:   pipeline.Metrics{Jitter: 0.05, Asymmetry: 1.1, FFTPeak: 6.5, SigmaBytes: 12},
		CreatedAt: now,
	}
}

func TestFormatCEF(t *testing.T) {
	msg := FormatCEF(sampleAlert())
	if !strings.HasPrefix(msg, "CEF:0|FlowSentry|NDR|1.0.0|1002|C2 Beacon|8|") {
		t.Fatalf("unexpected CEF header: %s", msg)
	}
	for _, part := range []string{"src=10.0.0.1", "dst=203.0.113.5", "dpt=443", "cs1=T1071", "cn1=0.0500"} {
		if !strings.Contains(msg, part) {
			t.Fatalf("CEF message missing %q: %s", part, msg)
		}
	}
	header := strings.SplitN(msg, "|", 8)
	if len(header) != 8 {
		t.Fatalf("CEF must have 7 header pipes, got %d in %s", len(header)-1, msg)
	}
	if escaped := FormatCEF(pipeline.Alert{Kind: "A|B=C\\D"}); !strings.Contains(escaped, `A\|B`) {
		t.Fatalf("CEF header pipe not escaped: %s", escaped)
	}
}

func TestExportUDPAndTCP(t *testing.T) {
	t.Run("udp", func(t *testing.T) {
		server, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		exp, err := New("udp", server.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer exp.Close()
		if err := exp.Send(sampleAlert()); err != nil {
			t.Fatalf("Send() error = %v", err)
		}
		_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 4096)
		n, _, err := server.ReadFrom(buf)
		if err != nil {
			t.Fatalf("mock syslog read error = %v", err)
		}
		if !strings.HasPrefix(string(buf[:n]), "CEF:0|FlowSentry|NDR|") {
			t.Fatalf("unexpected syslog payload: %q", buf[:n])
		}
	})

	t.Run("tcp", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		received := make(chan string, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			line, _ := bufio.NewReader(conn).ReadString('\n')
			received <- line
		}()
		exp, err := New("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer exp.Close()
		if err := exp.Send(sampleAlert()); err != nil {
			t.Fatalf("Send() error = %v", err)
		}
		select {
		case line := <-received:
			if !strings.HasPrefix(line, "CEF:0|") || !strings.HasSuffix(line, "\n") {
				t.Fatalf("unexpected TCP syslog line: %q", line)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timeout waiting for TCP syslog message")
		}
	})
}

func TestExportInterface(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	exp, err := New("udp", server.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer exp.Close()
	alerts := make(chan pipeline.Alert, 1)
	alerts <- sampleAlert()
	close(alerts)
	if err := exp.Export(context.Background(), alerts); err != nil {
		t.Fatalf("Export() error = %v", err)
	}
	if _, err := New("sctp", "127.0.0.1:1"); err == nil {
		t.Fatal("unsupported network should fail")
	}
}
