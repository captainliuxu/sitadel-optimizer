"""Scan-time metrics collection (counters, latencies, phase timings).

The scan pipeline had no instrumentation at all: a finished report could not
state how many requests it made, how long each phase took, or how many probes
failed. Without those numbers, a claim like "the optimisation made it faster"
is unfalsifiable.

This module is a small, dependency-free, thread-safe collector. It is registered
in the ``Services`` container as ``"metrics"`` and written to by:

* ``request.request.SingleRequest.send`` — one counter per wire attempt plus a
  latency observation per successful response,
* ``cli.Sitadel._execute`` — a timer per scan phase.

Plugins and the request layer treat the collector as optional (``None`` when not
registered) so unit tests and direct module use are unaffected.
"""
from __future__ import annotations

import threading
import time
from contextlib import contextmanager


def _percentile(sorted_values, pct):
    """Nearest-rank percentile over an already sorted list (0 < pct <= 100)."""
    if not sorted_values:
        return 0.0
    k = max(1, int(round(pct / 100.0 * len(sorted_values))))
    return float(sorted_values[min(k, len(sorted_values)) - 1])


class Metrics:
    """Thread-safe scan metrics.

    Request counters are mutated from the injection thread pool (20 workers) and
    the phase timers from the main thread, so every mutation takes the same lock.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._counters: dict[str, int] = {}
        self._latencies: list[float] = []
        self._phases: dict[str, float] = {}
        self._started = time.monotonic()

    # -- counters ---------------------------------------------------------
    def incr(self, name: str, amount: int = 1) -> None:
        with self._lock:
            self._counters[name] = self._counters.get(name, 0) + amount

    def counter(self, name: str) -> int:
        with self._lock:
            return self._counters.get(name, 0)

    # -- latency ----------------------------------------------------------
    def observe_latency(self, ms: float) -> None:
        with self._lock:
            self._latencies.append(float(ms))

    # -- phases -----------------------------------------------------------
    def record_phase(self, name: str, ms: float) -> None:
        with self._lock:
            self._phases[name] = round(float(ms), 1)

    @contextmanager
    def phase(self, name: str):
        """Time a block and store its duration under ``name`` (always stored)."""
        started = time.perf_counter()
        try:
            yield
        finally:
            self.record_phase(name, (time.perf_counter() - started) * 1000.0)

    # -- snapshot ---------------------------------------------------------
    def snapshot(self) -> dict:
        """Immutable view of the collected data, safe to serialise to JSON."""
        with self._lock:
            counters = dict(self._counters)
            latencies = sorted(self._latencies)
            phases = dict(self._phases)
            wall_ms = (time.monotonic() - self._started) * 1000.0

        return {
            "wall_ms": round(wall_ms, 1),
            "requests": {
                "total": counters.get("requests_total", 0),
                "ok": counters.get("requests_ok", 0),
                "failed": counters.get("requests_failed", 0),
                "timeout": counters.get("requests_timeout", 0),
                "out_of_scope": counters.get("requests_out_of_scope", 0),
            },
            "latency_ms": {
                "avg": round(sum(latencies) / len(latencies), 1) if latencies else 0.0,
                "p50": round(_percentile(latencies, 50), 1),
                "p95": round(_percentile(latencies, 95), 1),
                "max": round(latencies[-1], 1) if latencies else 0.0,
                "samples": len(latencies),
            },
            "phases_ms": phases,
        }
