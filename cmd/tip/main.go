package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"tip/internal/alerting"
	"tip/internal/analytics"
	"tip/internal/detector"
	"tip/internal/models"
	"tip/internal/pipeline"
	"tip/internal/sources"
)

func main() {
	fmt.Println("╔══════════════════════════════════════════════════════════╗")
	fmt.Println("║   Real-time Threat Intelligence Platform (TIP)           ║")
	fmt.Println("║   Fraud Detection for Airport Booking Systems            ║")
	fmt.Println("╚══════════════════════════════════════════════════════════╝")
	fmt.Println()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Handle graceful shutdown
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		fmt.Println("\nShutting down...")
		cancel()
	}()

	// Build pipeline: detector -> alert handler
	engine := detector.NewEngine()
	pipe := pipeline.NewPipeline(engine)
	
	// Create handlers: console, web, and analytics
	consoleHandler := alerting.NewConsoleHandler()
	webHandler := alerting.NewWebSocketBroadcaster()
	analyticsHandler := analytics.NewAnalytics()

	// Start HTTP server for web dashboard
	http.Handle("/api/alerts", webHandler)
	http.Handle("/api/analytics", analyticsHandler)
	http.Handle("/", http.FileServer(http.Dir("./web")))
	
	server := &http.Server{Addr: ":8080"}
	go func() {
		fmt.Println("🌐 Web dashboard: http://localhost:8080")
		fmt.Println()
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("HTTP server error: %v", err)
		}
	}()

	// Shutdown server on context cancellation
	go func() {
		<-ctx.Done()
		server.Shutdown(context.Background())
	}()

	// Wait 10 seconds for user to open the dashboard
	fmt.Println("⏳ Waiting 10 seconds for you to open the dashboard...\n")
	for i := 10; i > 0; i-- {
		fmt.Printf("   Starting fraud detection in %d seconds...\n", i)
		time.Sleep(time.Second)
	}
	fmt.Println("\n🚀 Starting fraud detection...\n")

	// Start log stream from kiosks, web, and API
	generator := sources.NewGenerator(models.SourceKiosk, models.SourceWeb, models.SourceAPI)
	stream := generator.Stream(ctx)

	// Run pipeline (processes logs and produces alerts)
	output := pipe.Run(ctx, stream)

	// Consume alerts and send to all handlers
	go func() {
		for alert := range pipe.Alerts() {
			consoleHandler.Handle(alert)
			webHandler.Handle(alert)
			analyticsHandler.Handle(alert)
		}
	}()

	// Drain output to keep pipeline running
	go func() {
		for range output {
			// Logs processed
		}
	}()

	// Wait for context cancellation
	<-ctx.Done()
	fmt.Println("TIP stopped.")
}
