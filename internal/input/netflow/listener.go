package netflow

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"

	"flowsentry/internal/pipeline"
)

// сырой UDP пакет
type Packet struct {
	Remote *net.UDPAddr
	Raw    []byte
}

type Listener struct {
	conn   *net.UDPConn
	parser *Parser
}

func Listen(addr string) (*Listener, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("netflow: resolve %q: %w", addr, err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("netflow: listen udp: %w", err)
	}
	return &Listener{conn: conn, parser: NewParser()}, nil
}

func (l *Listener) Read(ctx context.Context) (<-chan pipeline.Flow, error) {
	packets, err := l.Packets(ctx)
	if err != nil {
		return nil, err
	}
	out := make(chan pipeline.Flow)
	go func() {
		defer close(out)
		for pkt := range packets {
			flows, err := l.parser.ParsePacket(pkt.Raw)
			if err != nil {
				continue
			}
			for _, flow := range flows {
				select {
				case out <- flow:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out, nil
}

func (l *Listener) Addr() net.Addr { return l.conn.LocalAddr() }

func (l *Listener) Close() error { return l.conn.Close() }

func (l *Listener) Packets(ctx context.Context) (<-chan Packet, error) {
	if l.conn == nil {
		return nil, errors.New("netflow: listener is not open")
	}
	out := make(chan Packet)
	go func() {
		defer close(out)
		buf := make([]byte, 65535)
		stop := context.AfterFunc(ctx, func() {
			_ = l.conn.SetReadDeadline(time.Now())
		})
		defer stop()
		for {
			n, remote, err := l.conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			raw := append([]byte(nil), buf[:n]...)
			if err := ValidateHeader(raw); err != nil {
				continue
			}
			select {
			case out <- Packet{Remote: remote, Raw: raw}:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out, nil
}

func ValidateHeader(raw []byte) error {
	if len(raw) < 2 {
		return errors.New("netflow: packet too short")
	}
	version := binary.BigEndian.Uint16(raw[0:2])
	switch version {
	case 5:
		if len(raw) < 24 {
			return errors.New("netflow: v5 header too short")
		}
		count := int(binary.BigEndian.Uint16(raw[2:4]))
		if len(raw) < 24+count*48 {
			return errors.New("netflow: v5 truncated records")
		}
		return nil
	case 9:
		if len(raw) < 20 {
			return errors.New("netflow: v9 header too short")
		}
		count := int(binary.BigEndian.Uint16(raw[2:4]))
		if count == 0 {
			return errors.New("netflow: v9 empty packet")
		}
		return nil
	default:
		return fmt.Errorf("netflow: unsupported version %d", version)
	}
}
