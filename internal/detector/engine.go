package detector

import (
	"context"
	"sync"
	"time"

	"tip/internal/models"
)

// Engine implements pipeline.Processor and runs all fraud detection rules
type Engine struct {
	rules []Rule
	mu    sync.RWMutex
}

// NewEngine creates a fraud detection engine with default rules
func NewEngine() *Engine {
	return &Engine{
		rules: []Rule{
			NewRateLimitRule(10, 5*60),           // 10 requests per 5 min
			&SuspiciousIPRule{},
			NewFailedAttemptRule(5),              // 5 failed attempts
			NewVelocityRule(30 * time.Second),    // min 30s between bookings
			NewAmountRule(5000),                  // $5000 threshold
			NewBotPatternRule(3),                 // same payload 3+ times
		},
	}
}

// AddRule adds a custom rule to the engine
func (e *Engine) AddRule(r Rule) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rules = append(e.rules, r)
}

// Process runs all rules against the log entry and returns any fraud alerts
func (e *Engine) Process(ctx context.Context, entry models.LogEntry) ([]models.FraudAlert, error) {
	e.mu.RLock()
	rules := e.rules
	e.mu.RUnlock()

	var alerts []models.FraudAlert
	for _, rule := range rules {
		select {
		case <-ctx.Done():
			return alerts, ctx.Err()
		default:
			if alert := rule.Check(ctx, entry); alert != nil {
				alerts = append(alerts, *alert)
			}
		}
	}
	return alerts, nil
}
