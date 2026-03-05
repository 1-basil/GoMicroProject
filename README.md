# Real-time Threat Intelligence Platform (TIP)

A Go micro project that processes streaming log data from airport kiosks, websites, and APIs to detect fraudulent booking activity in real time.

## Features

- **Multi-source ingestion**: Processes logs from kiosks, web, and API sources
- **Streaming pipeline**: Channel-based architecture for real-time processing
- **Fraud detection rules**:
  - **Rate limit**: Detects excessive requests from same IP/device (e.g., bot attacks)
  - **Suspicious IP**: Flags private/local IPs used in public-facing requests (spoofing)
  - **Failed attempts**: Alerts on repeated failed booking attempts
  - **Velocity**: Detects impossible booking velocity (rapid succession)
  - **Amount anomaly**: Flags unusually high transaction amounts
  - **Bot pattern**: Identifies identical payloads sent repeatedly

## Project Structure

```
tip/
├── cmd/tip/main.go          # Application entry point
├── internal/
│   ├── models/log.go        # Log entry and alert data structures
│   ├── pipeline/stream.go   # Streaming processing pipeline
│   ├── detector/            # Fraud detection engine
│   │   ├── engine.go        # Rule orchestration
│   │   └── rules.go         # Detection rules
│   ├── sources/stream.go    # Simulated log stream (kiosk, web, API)
│   └── alerting/console.go  # Console alert handler
├── go.mod
└── README.md
```

## Prerequisites

- Go 1.21 or later

## Run

```bash
go run ./cmd/tip
```

Press `Ctrl+C` to stop. The simulator injects a mix of normal and suspicious traffic so you'll see fraud alerts in the console.

## Extending

- **Add rules**: Implement the `Rule` interface in `internal/detector/` and register with `engine.AddRule()`
- **Real data sources**: Replace `sources.Generator` with Kafka, HTTP webhooks, or file tailing
- **Alert sinks**: Implement `alerting.Handler` for Slack, email, or SIEM integration
