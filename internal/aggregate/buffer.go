package aggregate

import (
	"net/netip"
	"sort"
	"sync"
	"time"

	"flowsentry/internal/pipeline"
)

type FlowKey struct {
	SrcIP, DstIP     netip.Addr
	SrcPort, DstPort uint16
	Proto            uint8
}

func KeyOf(f pipeline.Flow) FlowKey {
	return FlowKey{SrcIP: f.SrcIP, DstIP: f.DstIP, SrcPort: f.SrcPort, DstPort: f.DstPort, Proto: f.Proto}
}

type entry struct {
	flow     pipeline.Flow
	lastSeen time.Time
}

type queueItem struct {
	key FlowKey
	ent *entry
}

type Buffer struct {
	mu         sync.Mutex
	window     time.Duration
	maxEntries int
	entries    map[FlowKey]*entry
	order      []queueItem
	head       int
}

// создает буфер с окном агрегации и максимальным числом ключей
func New(window time.Duration, maxEntries int) *Buffer {
	if window <= 0 {
		window = 5 * time.Minute
	}
	if maxEntries <= 0 {
		maxEntries = 1024
	}
	return &Buffer{
		window:     window,
		maxEntries: maxEntries,
		entries:    make(map[FlowKey]*entry),
	}
}

func (b *Buffer) Add(f pipeline.Flow, now time.Time) []pipeline.Flow {
	b.mu.Lock()
	defer b.mu.Unlock()

	flushed := b.expire(now)
	key := KeyOf(f)
	ent, ok := b.entries[key]
	if ok {
		merge(&ent.flow, f)
		if now.After(ent.lastSeen) {
			ent.lastSeen = now
		}
		return flushed
	}
	if len(b.entries) >= b.maxEntries {
		if evicted, ok := b.popOldest(); ok {
			flushed = append(flushed, evicted)
		}
	}
	ent = &entry{flow: cloneFlow(f), lastSeen: now}
	b.entries[key] = ent
	b.order = append(b.order, queueItem{key: key, ent: ent})
	return flushed
}

func (b *Buffer) Flush(now time.Time) []pipeline.Flow {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.expire(now)
}

func (b *Buffer) Drain() []pipeline.Flow {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]pipeline.Flow, 0, len(b.entries))
	for _, ent := range b.entries {
		out = append(out, cloneFlow(ent.flow))
	}
	b.entries = make(map[FlowKey]*entry)
	b.order = nil
	b.head = 0
	sortFlows(out)
	return out
}

func (b *Buffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.entries)
}

func (b *Buffer) expire(now time.Time) []pipeline.Flow {
	cutoff := now.Add(-b.window)
	var out []pipeline.Flow
	for key, ent := range b.entries {
		if !ent.lastSeen.After(cutoff) {
			out = append(out, cloneFlow(ent.flow))
			delete(b.entries, key)
		}
	}
	sortFlows(out)
	return out
}

func (b *Buffer) popOldest() (pipeline.Flow, bool) {
	for b.head < len(b.order) {
		item := b.order[b.head]
		b.head++
		ent, ok := b.entries[item.key]
		if !ok || ent != item.ent {
			continue
		}
		delete(b.entries, item.key)
		return cloneFlow(ent.flow), true
	}
	return pipeline.Flow{}, false
}

func merge(dst *pipeline.Flow, src pipeline.Flow) {
	if src.Start.Before(dst.Start) || dst.Start.IsZero() {
		dst.Start = src.Start
	}
	if src.End.After(dst.End) {
		dst.End = src.End
	}
	dst.BytesSent += src.BytesSent
	dst.BytesReceived += src.BytesReceived
	dst.PacketsSent += src.PacketsSent
	dst.PacketsReceived += src.PacketsReceived
	dst.EventTimes = append(dst.EventTimes, src.EventTimes...)
	dst.IntervalSizes = append(dst.IntervalSizes, src.IntervalSizes...)
}

func cloneFlow(f pipeline.Flow) pipeline.Flow {
	cp := f
	cp.EventTimes = append([]time.Time(nil), f.EventTimes...)
	cp.IntervalSizes = append([]uint64(nil), f.IntervalSizes...)
	return cp
}

func sortFlows(flows []pipeline.Flow) {
	sort.Slice(flows, func(i, j int) bool {
		a, b := flows[i], flows[j]
		if !a.Start.Equal(b.Start) {
			return a.Start.Before(b.Start)
		}
		if a.SrcIP != b.SrcIP {
			return a.SrcIP.Less(b.SrcIP)
		}
		if a.DstIP != b.DstIP {
			return a.DstIP.Less(b.DstIP)
		}
		if a.SrcPort != b.SrcPort {
			return a.SrcPort < b.SrcPort
		}
		return a.DstPort < b.DstPort
	})
}
