"""Prometheus metrics for ZeroWave.

Exposes:
  zerowave_telemetry_events_total{tier,tenant}
  zerowave_soar_actions_total{action_type,status}
  zerowave_circuit_breaker_open (0 or 1)
  zerowave_active_leases
  zerowave_request_latency_seconds
"""

from __future__ import annotations

from prometheus_client import Counter, Gauge, Histogram, generate_latest, CONTENT_TYPE_LATEST


# --------------------------------------------------------------------------- #
# Counters
# --------------------------------------------------------------------------- #
TELEMETRY_EVENTS_TOTAL = Counter(
    "zerowave_telemetry_events_total",
    "Total telemetry events ingested",
    ["tier", "tenant"],
)

SOAR_ACTIONS_TOTAL = Counter(
    "zerowave_soar_actions_total",
    "Total SOAR actions executed",
    ["action_type", "status"],
)

# --------------------------------------------------------------------------- #
# Gauges
# --------------------------------------------------------------------------- #
CIRCUIT_BREAKER_OPEN = Gauge(
    "zerowave_circuit_breaker_open",
    "Circuit breaker state (1 = open/tripped, 0 = closed)",
)

ACTIVE_LEASES = Gauge(
    "zerowave_active_leases",
    "Number of active TTL leases (blocks + freezes)",
)

# --------------------------------------------------------------------------- #
# Histograms
# --------------------------------------------------------------------------- #
REQUEST_LATENCY_SECONDS = Histogram(
    "zerowave_request_latency_seconds",
    "Request latency in seconds",
    ["method", "endpoint"],
)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def record_telemetry_event(tier: str, tenant: str = "default") -> None:
    TELEMETRY_EVENTS_TOTAL.labels(tier=tier, tenant=tenant).inc()


def record_soar_action(action_type: str, status: str) -> None:
    SOAR_ACTIONS_TOTAL.labels(action_type=action_type, status=status).inc()


def set_circuit_breaker(open_: bool) -> None:
    CIRCUIT_BREAKER_OPEN.set(1.0 if open_ else 0.0)


def set_active_leases(count: int) -> None:
    ACTIVE_LEASES.set(float(count))


def metrics_output() -> str:
    """Return the Prometheus text exposition format."""
    return generate_latest().decode("utf-8")


def metrics_content_type() -> str:
    return CONTENT_TYPE_LATEST
