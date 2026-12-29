package netflow

import (
	"encoding/binary"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestParseV5Fixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/v5.packet")
	if err != nil {
		t.Fatal(err)
	}
	flows, err := NewParser().ParsePacket(raw)
	if err != nil {
		t.Fatalf("ParsePacket() error = %v", err)
	}
	if len(flows) != 1 {
		t.Fatalf("got %d flows, want 1", len(flows))
	}
	f := flows[0]
	if f.SrcIP != netip.MustParseAddr("10.0.0.1") || f.DstIP != netip.MustParseAddr("198.51.100.5") {
		t.Fatalf("unexpected IPs: %v -> %v", f.SrcIP, f.DstIP)
	}
	if f.SrcPort != 50000 || f.DstPort != 4444 || f.Proto != 6 {
		t.Fatalf("unexpected tuple: %+v", f)
	}
	if f.BytesSent != 1500 || f.PacketsSent != 10 {
		t.Fatalf("unexpected counters: %d bytes, %d packets", f.BytesSent, f.PacketsSent)
	}
	if !f.Start.Equal(time.Unix(1700000090, 0)) || !f.End.Equal(time.Unix(1700000100, 0)) {
		t.Fatalf("unexpected times: start=%v end=%v", f.Start, f.End)
	}
	if len(f.IntervalSizes) != 1 || f.IntervalSizes[0] != 1500 {
		t.Fatalf("unexpected interval sizes: %v", f.IntervalSizes)
	}
}

func TestParseV9Fixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/v9.packet")
	if err != nil {
		t.Fatal(err)
	}
	flows, err := NewParser().ParsePacket(raw)
	if err != nil {
		t.Fatalf("ParsePacket() error = %v", err)
	}
	if len(flows) != 1 {
		t.Fatalf("got %d flows, want 1", len(flows))
	}
	f := flows[0]
	if f.SrcIP != netip.MustParseAddr("10.1.1.2") || f.DstIP != netip.MustParseAddr("203.0.113.9") {
		t.Fatalf("unexpected IPs: %v -> %v", f.SrcIP, f.DstIP)
	}
	if f.SrcPort != 51000 || f.DstPort != 443 || f.Proto != 6 {
		t.Fatalf("unexpected tuple: %+v", f)
	}
	if f.BytesSent != 2500 || f.PacketsSent != 25 {
		t.Fatalf("unexpected counters: %d bytes, %d packets", f.BytesSent, f.PacketsSent)
	}
	if !f.Start.Equal(time.Unix(1700000099, 0)) || !f.End.Equal(time.Unix(1700000100, 0)) {
		t.Fatalf("unexpected times: start=%v end=%v", f.Start, f.End)
	}
}

func TestParserErrorsAndTemplateState(t *testing.T) {
	p := NewParser()
	if _, err := p.ParsePacket([]byte{0, 5}); err == nil {
		t.Fatal("short packet should fail")
	}
	// v9 пакет с data flowset без предварительно полученного шаблона.
	raw := make([]byte, 28)
	binary.BigEndian.PutUint16(raw[0:2], 9)
	binary.BigEndian.PutUint16(raw[2:4], 1)
	binary.BigEndian.PutUint16(raw[20:22], 256)
	binary.BigEndian.PutUint16(raw[22:24], 8)
	if _, err := p.ParsePacket(raw); err == nil {
		t.Fatal("unknown template should fail")
	}
	// шаблон сохраняется между пакетами 
	// посылаем потом только data flowset
	fixture, err := os.ReadFile("testdata/v9.packet")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.ParsePacket(fixture); err != nil {
		t.Fatalf("ParsePacket(fixture) error = %v", err)
	}
	dataOnly := append([]byte(nil), fixture[:20]...)
	dataOnly = append(dataOnly, fixture[20+44:]...)
	flows, err := p.ParsePacket(dataOnly)
	if err != nil || len(flows) != 1 || flows[0].BytesSent != 2500 {
		t.Fatalf("stateful parse: flows=%+v err=%v", flows, err)
	}
}
