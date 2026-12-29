package pipeline

import (
	"context"
	"errors"
)

// потребляет финальный поток
type SinkFunc func(ctx context.Context, in <-chan Flow) error

type Pipeline struct {
	Reader FlowReader
	Stages []Processor
	Sink   SinkFunc
}

func (p *Pipeline) Run(ctx context.Context) error {
	if p.Reader == nil {
		return errors.New("pipeline: reader is nil")
	}
	in, err := p.Reader.Read(ctx)
	if err != nil {
		return err
	}
	for _, stage := range p.Stages {
		if stage == nil {
			return errors.New("pipeline: nil processor")
		}
		in = stage.Process(ctx, in)
	}
	if p.Sink == nil {
		for range in {
		}
		return ctx.Err()
	}
	return p.Sink(ctx, in)
}
