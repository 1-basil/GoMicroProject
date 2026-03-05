package detector

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"tip/internal/models"
)

// Rule defines a fraud detection rule
type Rule interface {
	ID() string
	Check(ctx context.Context, entry models.LogEntry) *models.FraudAlert
}

// RateLimitRule detects excessive attempts from same IP/device
type RateLimitRule struct {
	mu         sync.RWMutex
	counts     map[string][]time.Time
	threshold  int
	window     time.Duration
}

// NewRateLimitRule creates a rate limit detector
func NewRateLimitRule(threshold int, window time.Duration) *RateLimitRule {
	r := &RateLimitRule{
		counts:    make(map[string][]time.Time),
		threshold: threshold,
		window:    window,
	}
	go r.cleanup()
	return r
}

func (r *RateLimitRule) ID() string { return "rate_limit" }

func (r *RateLimitRule) Check(ctx context.Context, entry models.LogEntry) *models.FraudAlert {
	key := entry.IPAddress
	if entry.DeviceID != "" {
		key = entry.DeviceID
	}

	r.mu.Lock()
	now := time.Now()
	r.counts[key] = append(r.counts[key], now)
	// Trim old entries
	cutoff := now.Add(-r.window)
	valid := r.counts[key][:0]
	for _, t := range r.counts[key] {
		if t.After(cutoff) {
			valid = append(valid, t)
		}
	}
	r.counts[key] = valid
	count := len(r.counts[key])
	r.mu.Unlock()

	if count >= r.threshold {
		return &models.FraudAlert{
			ID:          uuid.New().String(),
			DetectedAt:  time.Now(),
			RuleID:      r.ID(),
			Severity:    "high",
			Description: fmt.Sprintf("Excessive booking attempts: %d requests from %s in %v", count, key, r.window),
			LogEntry:    entry,
			RiskScore:   0.9,
		}
	}
	return nil
}

func (r *RateLimitRule) cleanup() {
	ticker := time.NewTicker(5 * time.Minute)
	for range ticker.C {
		r.mu.Lock()
		cutoff := time.Now().Add(-r.window)
		for k, times := range r.counts {
			valid := times[:0]
			for _, t := range times {
				if t.After(cutoff) {
					valid = append(valid, t)
				}
			}
			if len(valid) == 0 {
				delete(r.counts, k)
			} else {
				r.counts[k] = valid
			}
		}
		r.mu.Unlock()
	}
}

// SuspiciousIPRule flags known VPN/proxy and high-risk IP ranges
type SuspiciousIPRule struct{}

func (r *SuspiciousIPRule) ID() string { return "suspicious_ip" }

func (r *SuspiciousIPRule) Check(ctx context.Context, entry models.LogEntry) *models.FraudAlert {
	ip := net.ParseIP(entry.IPAddress)
	if ip == nil {
		return nil
	}

	// Check for private/local IPs used in public-facing kiosks (suspicious)
	if ip.IsPrivate() || ip.IsLoopback() {
		if entry.Source == models.SourceWeb || entry.Source == models.SourceAPI {
			return &models.FraudAlert{
				ID:          uuid.New().String(),
				DetectedAt:  time.Now(),
				RuleID:      r.ID(),
				Severity:    "medium",
				Description: "Private/local IP used for web/API request - possible spoofing",
				LogEntry:    entry,
				RiskScore:   0.6,
			}
		}
	}
	return nil
}

// FailedAttemptRule detects repeated failed booking attempts
type FailedAttemptRule struct {
	mu     sync.RWMutex
	failures map[string]int
	threshold int
}

func NewFailedAttemptRule(threshold int) *FailedAttemptRule {
	return &FailedAttemptRule{
		failures:  make(map[string]int),
		threshold: threshold,
	}
}

func (r *FailedAttemptRule) ID() string { return "failed_attempts" }

func (r *FailedAttemptRule) Check(ctx context.Context, entry models.LogEntry) *models.FraudAlert {
	if entry.StatusCode >= 200 && entry.StatusCode < 400 {
		return nil
	}

	key := entry.IPAddress + "|" + entry.SessionID
	r.mu.Lock()
	r.failures[key]++
	count := r.failures[key]
	r.mu.Unlock()

	if count >= r.threshold {
		return &models.FraudAlert{
			ID:          uuid.New().String(),
			DetectedAt:  time.Now(),
			RuleID:      r.ID(),
			Severity:    "high",
			Description: fmt.Sprintf("Multiple failed attempts: %d failures for session %s", count, entry.SessionID),
			LogEntry:    entry,
			RiskScore:   0.85,
		}
	}
	return nil
}

// VelocityRule detects unusual booking velocity (rapid succession)
type VelocityRule struct {
	mu       sync.RWMutex
	lastSeen map[string]time.Time
	minGap   time.Duration
}

func NewVelocityRule(minGap time.Duration) *VelocityRule {
	return &VelocityRule{
		lastSeen: make(map[string]time.Time),
		minGap:   minGap,
	}
}

func (r *VelocityRule) ID() string { return "velocity" }

func (r *VelocityRule) Check(ctx context.Context, entry models.LogEntry) *models.FraudAlert {
	key := entry.UserID
	if key == "" {
		key = entry.DeviceID
	}
	if key == "" {
		key = entry.SessionID
	}

	r.mu.Lock()
	last, ok := r.lastSeen[key]
	r.lastSeen[key] = entry.Timestamp
	r.mu.Unlock()

	if ok && entry.Timestamp.Sub(last) < r.minGap {
		return &models.FraudAlert{
			ID:          uuid.New().String(),
			DetectedAt:  time.Now(),
			RuleID:      r.ID(),
			Severity:    "medium",
			Description: fmt.Sprintf("Impossible velocity: booking from %s within %v of previous", key, entry.Timestamp.Sub(last)),
			LogEntry:    entry,
			RiskScore:   0.7,
		}
	}
	return nil
}

// AmountRule flags unusually high transaction amounts
type AmountRule struct {
	maxAmount float64
}

func NewAmountRule(maxAmount float64) *AmountRule {
	return &AmountRule{maxAmount: maxAmount}
}

func (r *AmountRule) ID() string { return "amount_anomaly" }

func (r *AmountRule) Check(ctx context.Context, entry models.LogEntry) *models.FraudAlert {
	if entry.Amount <= 0 || entry.Amount <= r.maxAmount {
		return nil
	}
	return &models.FraudAlert{
		ID:          uuid.New().String(),
		DetectedAt:  time.Now(),
		RuleID:      r.ID(),
		Severity:    "medium",
		Description: fmt.Sprintf("Unusually high amount: $%.2f exceeds threshold $%.2f", entry.Amount, r.maxAmount),
		LogEntry:    entry,
		RiskScore:   0.65,
	}
}

// BotPatternRule detects automated/bot-like behavior (repeated identical payloads)
type BotPatternRule struct {
	mu       sync.RWMutex
	payloads map[string]int
	threshold int
}

func NewBotPatternRule(threshold int) *BotPatternRule {
	return &BotPatternRule{
		payloads:  make(map[string]int),
		threshold: threshold,
	}
}

func (r *BotPatternRule) ID() string { return "bot_pattern" }

func (r *BotPatternRule) Check(ctx context.Context, entry models.LogEntry) *models.FraudAlert {
	if strings.TrimSpace(entry.RawPayload) == "" {
		return nil
	}

	key := entry.RawPayload[:min(100, len(entry.RawPayload))]
	r.mu.Lock()
	r.payloads[key]++
	count := r.payloads[key]
	r.mu.Unlock()

	if count >= r.threshold {
		return &models.FraudAlert{
			ID:          uuid.New().String(),
			DetectedAt:  time.Now(),
			RuleID:      r.ID(),
			Severity:    "high",
			Description: fmt.Sprintf("Bot-like pattern: identical payload seen %d times", count),
			LogEntry:    entry,
			RiskScore:   0.8,
		}
	}
	return nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
