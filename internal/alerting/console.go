package alerting

import (
	"encoding/json"
	"fmt"
	"sync"

	"tip/internal/models"
)

// Handler processes fraud alerts
type Handler interface {
	Handle(alert models.FraudAlert)
}

// ConsoleHandler prints alerts to stdout
type ConsoleHandler struct {
	mu sync.Mutex
}

// NewConsoleHandler creates a handler that logs to console
func NewConsoleHandler() *ConsoleHandler {
	return &ConsoleHandler{}
}

// Handle prints the fraud alert
func (h *ConsoleHandler) Handle(alert models.FraudAlert) {
	h.mu.Lock()
	defer h.mu.Unlock()

	fmt.Printf("\n🚨 FRAUD ALERT [%s] %s\n", alert.Severity, alert.RuleID)
	fmt.Printf("   %s\n", alert.Description)
	fmt.Printf("   Risk Score: %.2f | Source: %s | IP: %s | Time: %s\n",
		alert.RiskScore, alert.LogEntry.Source, alert.LogEntry.IPAddress, alert.DetectedAt.Format("15:04:05"))
	if data, err := json.MarshalIndent(alert.LogEntry, "   ", "  "); err == nil {
		fmt.Printf("   Log: %s\n", string(data))
	}
	fmt.Println()
}
