package analytics

import (
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"tip/internal/geo"
	"tip/internal/models"
)

// Analytics tracks fraud patterns and statistics
type Analytics struct {
	mu             sync.RWMutex
	locator        *geo.Locator
	fraudByType    map[string]int
	fraudBySeverity map[string]int
	fraudLocations []geo.Location
	recentAlerts   []AlertWithLocation
	timeSeriesData []TimeSeriesPoint
}

// AlertWithLocation combines a fraud alert with geographic data
type AlertWithLocation struct {
	Alert    models.FraudAlert `json:"alert"`
	Location geo.Location      `json:"location"`
}

// TimeSeriesPoint represents a point in time with alert counts
type TimeSeriesPoint struct {
	Timestamp time.Time `json:"timestamp"`
	Count     int       `json:"count"`
}

// Stats represents aggregate statistics
type Stats struct {
	FraudByType     map[string]int     `json:"fraud_by_type"`
	FraudBySeverity map[string]int     `json:"fraud_by_severity"`
	Locations       []geo.Location     `json:"locations"`
	TimeSeries      []TimeSeriesPoint  `json:"time_series"`
	TotalAlerts     int                `json:"total_alerts"`
}

// NewAnalytics creates a new analytics tracker
func NewAnalytics() *Analytics {
	return &Analytics{
		locator:        geo.NewLocator(),
		fraudByType:    make(map[string]int),
		fraudBySeverity: make(map[string]int),
		fraudLocations: []geo.Location{},
		recentAlerts:   []AlertWithLocation{},
		timeSeriesData: []TimeSeriesPoint{},
	}
}

// Handle implements the alerting.Handler interface
func (a *Analytics) Handle(alert models.FraudAlert) {
	a.mu.Lock()
	defer a.mu.Unlock()

	// Track by type
	a.fraudByType[alert.RuleID]++

	// Track by severity
	a.fraudBySeverity[alert.Severity]++

	// Get location for this IP
	location := a.locator.Locate(alert.LogEntry.IPAddress)
	
	// Add to locations (keep last 100)
	a.fraudLocations = append(a.fraudLocations, location)
	if len(a.fraudLocations) > 100 {
		a.fraudLocations = a.fraudLocations[1:]
	}

	// Add to recent alerts (keep last 50)
	a.recentAlerts = append(a.recentAlerts, AlertWithLocation{
		Alert:    alert,
		Location: location,
	})
	if len(a.recentAlerts) > 50 {
		a.recentAlerts = a.recentAlerts[1:]
	}

	// Update time series (aggregate by minute)
	now := time.Now().Truncate(time.Minute)
	if len(a.timeSeriesData) == 0 || !a.timeSeriesData[len(a.timeSeriesData)-1].Timestamp.Equal(now) {
		a.timeSeriesData = append(a.timeSeriesData, TimeSeriesPoint{
			Timestamp: now,
			Count:     1,
		})
		// Keep last 30 points
		if len(a.timeSeriesData) > 30 {
			a.timeSeriesData = a.timeSeriesData[1:]
		}
	} else {
		a.timeSeriesData[len(a.timeSeriesData)-1].Count++
	}
}

// GetStats returns current statistics
func (a *Analytics) GetStats() Stats {
	a.mu.RLock()
	defer a.mu.RUnlock()

	total := 0
	for _, count := range a.fraudByType {
		total += count
	}

	return Stats{
		FraudByType:     a.fraudByType,
		FraudBySeverity: a.fraudBySeverity,
		Locations:       a.fraudLocations,
		TimeSeries:      a.timeSeriesData,
		TotalAlerts:     total,
	}
}

// ServeHTTP handles HTTP requests for analytics data
func (a *Analytics) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	
	stats := a.GetStats()
	json.NewEncoder(w).Encode(stats)
}
