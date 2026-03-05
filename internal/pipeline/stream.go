package pipeline

import (
	"context"
	"sync"

	"tip/internal/models"
)

// LogStream provides a channel for streaming log entries
type LogStream <-chan models.LogEntry

// Processor processes incoming log entries (e.g., fraud detection)
type Processor interface {
	Process(ctx context.Context, entry models.LogEntry) ([]models.FraudAlert, error)
}

// Pipeline orchestrates the streaming and processing of log data
type Pipeline struct {
	processors []Processor
	alertCh    chan models.FraudAlert
	mu         sync.RWMutex
}

// NewPipeline creates a new processing pipeline
func NewPipeline(processors ...Processor) *Pipeline {
	return &Pipeline{
		processors: processors,
		alertCh:    make(chan models.FraudAlert, 100),
	}
}

// Run starts processing logs from the given stream
func (p *Pipeline) Run(ctx context.Context, stream LogStream) LogStream {
	output := make(chan models.LogEntry)

	go func() {
		defer close(output)
		for {
			select {
			case <-ctx.Done():
				return
			case entry, ok := <-stream:
				if !ok {
					return
				}
				// Process through all processors
				for _, proc := range p.processors {
					alerts, err := proc.Process(ctx, entry)
					if err != nil {
						continue
					}
					for _, alert := range alerts {
						select {
						case p.alertCh <- alert:
						default:
							// Channel full, drop alert
						}
					}
				}
				select {
				case output <- entry:
				case <-ctx.Done():
					return
				}
			}
		}
	}()

	return output
}

// Alerts returns the channel for fraud alerts
func (p *Pipeline) Alerts() <-chan models.FraudAlert {
	return p.alertCh
}
