package models

import "time"

// Source represents the origin of a log entry
type Source string

const (
	SourceKiosk Source = "kiosk"
	SourceWeb   Source = "web"
	SourceAPI   Source = "api"
)

// EventType represents the type of booking/check-in event
type EventType string

const (
	EventBooking     EventType = "booking"
	EventCheckIn     EventType = "check_in"
	EventModification EventType = "modification"
	EventCancellation EventType = "cancellation"
)

// LogEntry represents a streaming log event from airport systems
type LogEntry struct {
	ID          string    `json:"id"`
	Timestamp   time.Time `json:"timestamp"`
	Source      Source    `json:"source"`
	EventType   EventType `json:"event_type"`
	SessionID   string    `json:"session_id"`
	UserID      string    `json:"user_id,omitempty"`
	IPAddress   string    `json:"ip_address"`
	DeviceID    string    `json:"device_id,omitempty"`
	FlightNumber string   `json:"flight_number,omitempty"`
	Amount      float64   `json:"amount,omitempty"`
	StatusCode  int       `json:"status_code,omitempty"`
	RawPayload  string    `json:"raw_payload,omitempty"`
}

// FraudAlert represents a detected fraudulent activity
type FraudAlert struct {
	ID           string    `json:"id"`
	DetectedAt   time.Time `json:"detected_at"`
	RuleID       string    `json:"rule_id"`
	Severity     string    `json:"severity"`
	Description  string    `json:"description"`
	LogEntry     LogEntry  `json:"log_entry"`
	RiskScore    float64   `json:"risk_score"`
	RelatedEntry *LogEntry `json:"related_entry,omitempty"`
}
