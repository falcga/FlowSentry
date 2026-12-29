package dummy

import (
	"context"

	"flowsentry/internal/pipeline"
)

type Reader struct {
	Flows []pipeline.Flow
}

func New(flows []pipeline.Flow) *Reader {
	cp := make([]pipeline.Flow, len(flows))
	copy(cp, flows)
	return &Reader{Flows: cp}
}

func (r *Reader) Read(ctx context.Context) (<-chan pipeline.Flow, error) {
	ch := make(chan pipeline.Flow)
	go func() {
		defer close(ch)
		for _, f := range r.Flows {
			select {
			case ch <- f:
			case <-ctx.Done():
				return
			}
		}
	}()
	return ch, nil
}
