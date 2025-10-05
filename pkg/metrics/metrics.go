package metrics

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	startTime = time.Now()

	// Request metrics
	HTTPRequestsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "federation_rp_requests_total",
			Help: "Total HTTP requests",
		},
		[]string{"method", "endpoint", "status"},
	)

	HTTPRequestDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name: "federation_rp_request_duration_seconds",
			Help: "HTTP request duration",
		},
		[]string{"method", "endpoint"},
	)

	// Authentication metrics
	AuthenticationsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "federation_rp_authentications_total",
			Help: "Authentication attempts",
		},
		[]string{"provider", "status"},
	)

	AuthenticationsDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name: "federation_rp_authentication_duration_seconds",
			Help: "Authentication duration",
		},
		[]string{"provider"},
	)

	// Federation client metrics
	EntityResolutions = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "federation_rp_entity_resolutions_total",
			Help: "Entity resolution attempts",
		},
		[]string{"entity_id", "trust_anchor", "status"},
	)

	EntityResolutionDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name: "federation_rp_entity_resolution_duration_seconds",
			Help: "Entity resolution duration",
		},
		[]string{"entity_id", "trust_anchor"},
	)

	// Client registration metrics
	ClientRegistrations = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "federation_rp_client_registrations_total",
			Help: "Client registration attempts",
		},
		[]string{"provider", "status"},
	)

	// System metrics
	ActiveConnections = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "federation_rp_active_connections",
			Help: "Active connections",
		},
	)

	UptimeSeconds = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "federation_rp_uptime_seconds",
			Help: "Uptime in seconds",
		},
	)

	ErrorsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "federation_rp_errors_total",
			Help: "Total errors",
		},
		[]string{"error_type", "operation"},
	)
)

// Helper functions
func RecordHTTPRequest(method, endpoint string, statusCode int, duration time.Duration) {
	statusStr := "200"
	if statusCode >= 400 {
		statusStr = "error"
	} else if statusCode >= 300 {
		statusStr = "redirect"
	}
	HTTPRequestsTotal.WithLabelValues(method, endpoint, statusStr).Inc()
	HTTPRequestDuration.WithLabelValues(method, endpoint).Observe(duration.Seconds())
}

func RecordAuthentication(provider, status string, duration time.Duration) {
	AuthenticationsTotal.WithLabelValues(provider, status).Inc()
	AuthenticationsDuration.WithLabelValues(provider).Observe(duration.Seconds())
}

func RecordEntityResolution(entityID, trustAnchor, status string, duration time.Duration) {
	EntityResolutions.WithLabelValues(entityID, trustAnchor, status).Inc()
	EntityResolutionDuration.WithLabelValues(entityID, trustAnchor).Observe(duration.Seconds())
}

func RecordClientRegistration(provider, status string) {
	ClientRegistrations.WithLabelValues(provider, status).Inc()
}

func RecordError(errorType, operation string) {
	ErrorsTotal.WithLabelValues(errorType, operation).Inc()
}

func IncrementActiveConnections() {
	ActiveConnections.Inc()
}

func DecrementActiveConnections() {
	ActiveConnections.Dec()
}

func UpdateUptime() {
	UptimeSeconds.Set(time.Since(startTime).Seconds())
}