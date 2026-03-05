package sources

import (
	"context"
	"fmt"
	"math/rand"
	"time"

	"github.com/google/uuid"
	"tip/internal/models"
)

// Generator produces simulated streaming log data from multiple sources
type Generator struct {
	sources []models.Source
}

// NewGenerator creates a log generator for the given sources
func NewGenerator(sources ...models.Source) *Generator {
	if len(sources) == 0 {
		sources = []models.Source{models.SourceKiosk, models.SourceWeb, models.SourceAPI}
	}
	return &Generator{sources: sources}
}

// Stream returns a channel that emits log entries (simulated)
// Includes mix of normal traffic and fraud-inducing patterns for demo
func (g *Generator) Stream(ctx context.Context) <-chan models.LogEntry {
	ch := make(chan models.LogEntry)

	go func() {
		defer close(ch)
		ticker := time.NewTicker(150 * time.Millisecond)
		defer ticker.Stop()

		ips := []string{"203.0.113.42", "198.51.100.22", "192.168.1.1", "10.0.0.5", "172.16.0.1"}
		events := []models.EventType{models.EventBooking, models.EventCheckIn, models.EventModification}
		flights := []string{"AA101", "UA205", "DL301", "BA415", "LH601"}

		// Attacker IP that will trigger rate limit (burst traffic)
		attackerIP := "99.88.77.66"
		burstCount := 0

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				var entry models.LogEntry

				// Occasionally inject fraud patterns
				switch rand.Intn(20) {
				case 0, 1:
					// Burst: many requests from same IP (rate limit)
					burstCount++
					entry = models.LogEntry{
						ID:           uuid.New().String(),
						Timestamp:    time.Now(),
						Source:       models.SourceWeb,
						EventType:    models.EventBooking,
						SessionID:    fmt.Sprintf("burst-%d", burstCount),
						IPAddress:    attackerIP,
						DeviceID:     "attacker-device",
						FlightNumber: flights[rand.Intn(len(flights))],
						Amount:       250,
						StatusCode:   200,
						RawPayload:   "booking_attempt",
					}
				case 2:
					// Failed attempts (multiple 403/500)
					entry = models.LogEntry{
						ID:           uuid.New().String(),
						Timestamp:    time.Now(),
						Source:       models.SourceKiosk,
						EventType:    models.EventBooking,
						SessionID:    "fail-session-1",
						IPAddress:    "203.0.113.99",
						StatusCode:   []int{403, 500, 401}[rand.Intn(3)],
						RawPayload:   "invalid_booking",
					}
				case 3:
					// High amount anomaly
					entry = models.LogEntry{
						ID:           uuid.New().String(),
						Timestamp:    time.Now(),
						Source:       models.SourceAPI,
						EventType:    models.EventBooking,
						SessionID:    uuid.New().String()[:8],
						IPAddress:    ips[rand.Intn(len(ips))],
						Amount:       15000,
						StatusCode:   200,
						FlightNumber: "BA415",
					}
				case 4:
					// Private IP on web (suspicious)
					entry = models.LogEntry{
						ID:           uuid.New().String(),
						Timestamp:    time.Now(),
						Source:       models.SourceWeb,
						EventType:    models.EventBooking,
						SessionID:    uuid.New().String()[:8],
						IPAddress:    "192.168.1.1",
						Amount:       500,
						StatusCode:   200,
					}
				default:
					// Normal traffic
					source := g.sources[rand.Intn(len(g.sources))]
					entry = models.LogEntry{
						ID:           uuid.New().String(),
						Timestamp:    time.Now(),
						Source:       source,
						EventType:    events[rand.Intn(len(events))],
						SessionID:    uuid.New().String()[:8],
						UserID:       uuid.New().String()[:8],
						IPAddress:    ips[rand.Intn(len(ips))],
						DeviceID:     uuid.New().String()[:12],
						FlightNumber: flights[rand.Intn(len(flights))],
						Amount:       float64(rand.Intn(3000) + 100),
						StatusCode:   []int{200, 200, 200, 403, 500}[rand.Intn(5)],
						RawPayload:   "booking_request_" + time.Now().Format("150405"),
					}
				}

				select {
				case ch <- entry:
				case <-ctx.Done():
					return
				}
			}
		}
	}()

	return ch
}
