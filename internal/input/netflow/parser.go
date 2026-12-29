package netflow

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"flowsentry/internal/pipeline"
)

type Field struct {
	Type   uint16
	Length uint16
}

type Parser struct {
	templates map[uint32]map[uint16][]Field
}

func NewParser() *Parser {
	return &Parser{templates: make(map[uint32]map[uint16][]Field)}
}

func (p *Parser) ParsePacket(raw []byte) ([]pipeline.Flow, error) {
	if err := ValidateHeader(raw); err != nil {
		return nil, err
	}
	version := binary.BigEndian.Uint16(raw[0:2])
	if version == 5 {
		return parseV5(raw)
	}
	return p.parseV9(raw)
}

func parseV5(raw []byte) ([]pipeline.Flow, error) {
	count := int(binary.BigEndian.Uint16(raw[2:4]))
	sysUptime := binary.BigEndian.Uint32(raw[4:8])
	unixSecs := binary.BigEndian.Uint32(raw[8:12])
	unixNsecs := binary.BigEndian.Uint32(raw[12:16])
	base := time.Unix(int64(unixSecs), int64(unixNsecs)).UTC()

	flows := make([]pipeline.Flow, 0, count)
	for i := 0; i < count; i++ {
		rec := raw[24+i*48 : 24+(i+1)*48]
		src := netip.AddrFrom4([4]byte{rec[0], rec[1], rec[2], rec[3]})
		dst := netip.AddrFrom4([4]byte{rec[4], rec[5], rec[6], rec[7]})
		packets := binary.BigEndian.Uint32(rec[16:20])
		octets := binary.BigEndian.Uint32(rec[20:24])
		first := binary.BigEndian.Uint32(rec[24:28])
		last := binary.BigEndian.Uint32(rec[28:32])
		start := uptimeTime(base, sysUptime, first)
		end := uptimeTime(base, sysUptime, last)
		flows = append(flows, pipeline.Flow{
			SrcIP:         src,
			DstIP:         dst,
			SrcPort:       binary.BigEndian.Uint16(rec[32:34]),
			DstPort:       binary.BigEndian.Uint16(rec[34:36]),
			Proto:         rec[38],
			BytesSent:     uint64(octets),
			PacketsSent:   uint64(packets),
			Start:         start,
			End:           end,
			EventTimes:    []time.Time{start, end},
			IntervalSizes: []uint64{uint64(octets)},
		})
	}
	return flows, nil
}

func uptimeTime(base time.Time, sysUptime, stamp uint32) time.Time {
	deltaMs := int64(sysUptime) - int64(stamp)
	if deltaMs < 0 {
		deltaMs = 0
	}
	return base.Add(-time.Duration(deltaMs) * time.Millisecond)
}

func (p *Parser) parseV9(raw []byte) ([]pipeline.Flow, error) {
	sysUptime := binary.BigEndian.Uint32(raw[4:8])
	unixSecs := binary.BigEndian.Uint32(raw[8:12])
	sourceID := binary.BigEndian.Uint32(raw[12:16])
	base := time.Unix(int64(unixSecs), 0).UTC()
	if p.templates[sourceID] == nil {
		p.templates[sourceID] = make(map[uint16][]Field)
	}

	var flows []pipeline.Flow
	for offset := 20; offset+4 <= len(raw); {
		setID := binary.BigEndian.Uint16(raw[offset : offset+2])
		length := int(binary.BigEndian.Uint16(raw[offset+2 : offset+4]))
		if length < 4 || offset+length > len(raw) {
			return flows, fmt.Errorf("netflow: invalid v9 flowset length %d", length)
		}
		body := raw[offset+4 : offset+length]
		switch {
		case setID == 0:
			if err := p.parseTemplateSet(sourceID, body); err != nil {
				return flows, err
			}
		case setID == 1:
			// options templates не используются для агрегации потоков
		case setID >= 256:
			fields, ok := p.templates[sourceID][setID]
			if !ok {
				return flows, fmt.Errorf("netflow: unknown template %d", setID)
			}
			recLen := 0
			for _, f := range fields {
				recLen += int(f.Length)
			}
			if recLen == 0 {
				return flows, errors.New("netflow: empty template record")
			}
			for pos := 0; pos+recLen <= len(body); pos += recLen {
				flow, err := decodeRecord(fields, body[pos:pos+recLen], base, sysUptime)
				if err != nil {
					return flows, err
				}
				flows = append(flows, flow)
			}
		}
		offset += length
	}
	return flows, nil
}

func (p *Parser) parseTemplateSet(sourceID uint32, body []byte) error {
	for pos := 0; pos+4 <= len(body); {
		templateID := binary.BigEndian.Uint16(body[pos : pos+2])
		fieldCount := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if templateID < 256 || pos+fieldCount*4 > len(body) {
			return errors.New("netflow: malformed template")
		}
		fields := make([]Field, fieldCount)
		for i := range fields {
			fields[i] = Field{
				Type:   binary.BigEndian.Uint16(body[pos : pos+2]),
				Length: binary.BigEndian.Uint16(body[pos+2 : pos+4]),
			}
			pos += 4
		}
		p.templates[sourceID][templateID] = fields
	}
	return nil
}

func decodeRecord(fields []Field, rec []byte, base time.Time, sysUptime uint32) (pipeline.Flow, error) {
	var f pipeline.Flow
	var first, last uint32
	pos := 0
	for _, field := range fields {
		end := pos + int(field.Length)
		if end > len(rec) {
			return f, errors.New("netflow: truncated v9 record")
		}
		val := rec[pos:end]
		switch field.Type {
		case 1:
			f.BytesSent = beUint(val)
			f.IntervalSizes = []uint64{f.BytesSent}
		case 2:
			f.PacketsSent = beUint(val)
		case 4:
			f.Proto = uint8(beUint(val))
		case 7:
			f.SrcPort = uint16(beUint(val))
		case 8:
			if len(val) == 4 {
				f.SrcIP = netip.AddrFrom4([4]byte{val[0], val[1], val[2], val[3]})
			}
		case 11:
			f.DstPort = uint16(beUint(val))
		case 12:
			if len(val) == 4 {
				f.DstIP = netip.AddrFrom4([4]byte{val[0], val[1], val[2], val[3]})
			}
		case 21:
			last = uint32(beUint(val))
		case 22:
			first = uint32(beUint(val))
		}
		pos = end
	}
	f.Start = uptimeTime(base, sysUptime, first)
	f.End = uptimeTime(base, sysUptime, last)
	f.EventTimes = []time.Time{f.Start, f.End}
	return f, nil
}

func beUint(b []byte) uint64 {
	var v uint64
	for _, x := range b {
		v = v<<8 | uint64(x)
	}
	return v
}
