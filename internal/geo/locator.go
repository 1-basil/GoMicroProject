package geo

import (
	"math/rand"
	"strings"
)

// Location represents a geographic location
type Location struct {
	IP        string  `json:"ip"`
	City      string  `json:"city"`
	Country   string  `json:"country"`
	Latitude  float64 `json:"latitude"`
	Longitude float64 `json:"longitude"`
}

// Locator provides IP geolocation services
type Locator struct {
	// Mock database of IP ranges to locations
	locations map[string]Location
}

// NewLocator creates a new IP geolocation service
func NewLocator() *Locator {
	return &Locator{
		locations: map[string]Location{
			// Public IPs
			"203.0.113": {City: "Mumbai", Country: "India", Latitude: 19.076, Longitude: 72.8777},
			"198.51.100": {City: "New York", Country: "USA", Latitude: 40.7128, Longitude: -74.0060},
			"192.0.2": {City: "London", Country: "UK", Latitude: 51.5074, Longitude: -0.1278},
			
			// Private IPs (suspicious)
			"10.0": {City: "Private Network", Country: "Unknown", Latitude: 0, Longitude: 0},
			"172.16": {City: "Private Network", Country: "Unknown", Latitude: 0, Longitude: 0},
			"192.168": {City: "Private Network", Country: "Unknown", Latitude: 0, Longitude: 0},
		},
	}
}

// Locate returns the geographic location for an IP address
func (l *Locator) Locate(ip string) Location {
	// Extract IP prefix
	parts := strings.Split(ip, ".")
	if len(parts) < 2 {
		return l.getRandomLocation()
	}
	
	prefix := parts[0] + "." + parts[1]
	if len(parts) >= 3 {
		prefix3 := parts[0] + "." + parts[1] + "." + parts[2]
		if loc, ok := l.locations[prefix3]; ok {
			loc.IP = ip
			return loc
		}
	}
	
	if loc, ok := l.locations[prefix]; ok {
		loc.IP = ip
		return loc
	}
	
	return l.getRandomLocation()
}

// getRandomLocation returns a random location for unknown IPs
func (l *Locator) getRandomLocation() Location {
	cities := []Location{
		{City: "Singapore", Country: "Singapore", Latitude: 1.3521, Longitude: 103.8198},
		{City: "Dubai", Country: "UAE", Latitude: 25.2048, Longitude: 55.2708},
		{City: "Tokyo", Country: "Japan", Latitude: 35.6762, Longitude: 139.6503},
		{City: "Paris", Country: "France", Latitude: 48.8566, Longitude: 2.3522},
		{City: "Sydney", Country: "Australia", Latitude: -33.8688, Longitude: 151.2093},
		{City: "Toronto", Country: "Canada", Latitude: 43.6532, Longitude: -79.3832},
		{City: "Berlin", Country: "Germany", Latitude: 52.5200, Longitude: 13.4050},
		{City: "São Paulo", Country: "Brazil", Latitude: -23.5505, Longitude: -46.6333},
		{City: "Hong Kong", Country: "China", Latitude: 22.3193, Longitude: 114.1694},
		{City: "Amsterdam", Country: "Netherlands", Latitude: 52.3676, Longitude: 4.9041},
	}
	
	return cities[rand.Intn(len(cities))]
}
