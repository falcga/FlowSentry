package netflow

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"testing"
	"time"
)

func v5Packet(records int) []byte {
	raw := make([]byte, 24+records*48)
	binary.BigEndian.PutUint16(raw[0:2], 5)
	binary.BigEndian.PutUint16(raw[2:4], uint16(records))
	return raw
}

func TestValidateHeader(t *testing.T) {
	if err := ValidateHeader(v5Packet(1)); err != nil {
		t.Fatalf("valid v5 rejected: %v", err)
	}
	v9 := make([]byte, 20)
	binary.BigEndian.PutUint16(v9[0:2], 9)
	binary.BigEndian.PutUint16(v9[2:4], 1)
	if err := ValidateHeader(v9); err != nil {
		t.Fatalf("valid v9 rejected: %v", err)
	}
	bad := [][]byte{
		{},
		{0, 5},
		make([]byte, 23),
		v5Packet(2)[:30],
		make([]byte, 20),
	}
	for i, raw := range bad {
		if err := ValidateHeader(raw); err == nil {
			t.Fatalf("case %d: expected error", i)
		}
	}
}

func TestListenerReceivesRawPackets(t *testing.T) {
	l, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	defer l.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	packets, err := l.Packets(ctx)
	if err != nil {
		t.Fatalf("Packets() error = %v", err)
	}
	client, err := net.Dial("udp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Write([]byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	want := v5Packet(1)
	if _, err := client.Write(want); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-packets:
		if len(got.Raw) != len(want) || got.Remote == nil {
			t.Fatalf("unexpected packet: %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for NetFlow packet")
	}
}

func TestListenerReadFlows(t *testing.T) {
	l, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	defer l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	flows, err := l.Read(ctx)
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	raw, err := os.ReadFile("testdata/v5.packet")
	if err != nil {
		t.Fatal(err)
	}
	client, err := net.Dial("udp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Write(raw); err != nil {
		t.Fatal(err)
	}
	select {
	case f, ok := <-flows:
		if !ok || f.BytesSent != 1500 || f.DstPort != 4444 {
			t.Fatalf("unexpected flow: %+v ok=%v", f, ok)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for parsed flow")
	}
}
