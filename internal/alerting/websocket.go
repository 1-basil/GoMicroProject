package alerting

import (
	"encoding/json"
	"log"
	"net/http"
	"sync"

	"tip/internal/models"
)

// WebSocketBroadcaster broadcasts alerts to connected WebSocket clients
type WebSocketBroadcaster struct {
	clients map[chan []byte]bool
	mu      sync.RWMutex
}

// NewWebSocketBroadcaster creates a new WebSocket broadcaster
func NewWebSocketBroadcaster() *WebSocketBroadcaster {
	return &WebSocketBroadcaster{
		clients: make(map[chan []byte]bool),
	}
}

// Handle implements AlertHandler interface
func (w *WebSocketBroadcaster) Handle(alert models.FraudAlert) {
	data, err := json.Marshal(alert)
	if err != nil {
		log.Printf("Error marshaling alert: %v", err)
		return
	}

	w.mu.RLock()
	defer w.mu.RUnlock()

	for client := range w.clients {
		select {
		case client <- data:
		default:
			// Client buffer full, skip
		}
	}
}

// Register adds a client channel
func (w *WebSocketBroadcaster) Register(client chan []byte) {
	w.mu.Lock()
	w.clients[client] = true
	w.mu.Unlock()
}

// Unregister removes a client channel
func (w *WebSocketBroadcaster) Unregister(client chan []byte) {
	w.mu.Lock()
	delete(w.clients, client)
	close(client)
	w.mu.Unlock()
}

// ServeHTTP handles SSE connections for streaming alerts
func (w *WebSocketBroadcaster) ServeHTTP(wr http.ResponseWriter, r *http.Request) {
	// Set headers for Server-Sent Events
	wr.Header().Set("Content-Type", "text/event-stream")
	wr.Header().Set("Cache-Control", "no-cache")
	wr.Header().Set("Connection", "keep-alive")
	wr.Header().Set("Access-Control-Allow-Origin", "*")

	flusher, ok := wr.(http.Flusher)
	if !ok {
		http.Error(wr, "Streaming unsupported", http.StatusInternalServerError)
		return
	}

	// Create client channel
	client := make(chan []byte, 100)
	w.Register(client)
	defer w.Unregister(client)

	// Send initial connection message
	wr.Write([]byte("data: {\"type\":\"connected\"}\n\n"))
	flusher.Flush()

	// Stream alerts to client
	notify := r.Context().Done()
	for {
		select {
		case <-notify:
			return
		case msg := <-client:
			wr.Write([]byte("data: "))
			wr.Write(msg)
			wr.Write([]byte("\n\n"))
			flusher.Flush()
		}
	}
}
