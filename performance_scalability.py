"""Bounded workload estimation and privacy-preserving runtime metrics."""
from __future__ import annotations

import platform
import sys
import time
from typing import Any, Iterable, Iterator, TypeVar

T = TypeVar("T")
MAX_MATRIX_CHECKS_LIMIT = 1_000_000


def estimate_matrix_work(identities: Iterable[Any]) -> dict[str, int]:
    """Estimate distinct owner/resource/accessor comparisons before a matrix run.

    Resource identifiers are deduplicated per owner, matching the matrix runner's intended work unit.
    The estimate is a lower-bound comparison count: URL variants and second-pass rechecks can add requests.
    """
    # Stream the iterable rather than copying it into a second list. The CLI already
    # loads a bounded identities document, but library callers may supply generators;
    # retaining every identity here adds avoidable O(identity_count) memory.
    identity_count = 0
    resources = 0
    for identity in identities:
        identity_count += 1
        owns = getattr(identity, "owns", ())
        # A single resource identifier is a common library-caller shorthand. Treat
        # strings as one identifier, not as an iterable of individual characters.
        if isinstance(owns, (str, bytes)):
            own_values = (owns,)
        else:
            try:
                own_values = iter(owns)
            except TypeError:
                raise ValueError("identity owns must be a resource identifier or an iterable of identifiers") from None
        # Identities loaded by the CLI normalize resource identifiers to strings, and
        # the matrix runner deduplicates those normalized IDs within each owner.
        resources += len({str(value) for value in own_values})
    checks = resources * max(0, identity_count - 1)
    baselines = resources
    return {
        "identity_count": identity_count,
        "distinct_owned_resources": resources,
        "owner_baseline_requests_estimate": baselines,
        "cross_identity_checks_estimate": checks,
        "first_pass_requests_lower_bound": baselines + checks,
        "second_pass_requests_lower_bound": baselines + checks,
    }


def enforce_matrix_budget(estimate: dict[str, int], maximum: int) -> None:
    if type(maximum) is not int or not 1 <= maximum <= MAX_MATRIX_CHECKS_LIMIT:
        raise ValueError(f"maximum matrix checks must be between 1 and {MAX_MATRIX_CHECKS_LIMIT}")
    checks = estimate.get("cross_identity_checks_estimate")
    if type(checks) is not int or checks < 0:
        raise ValueError("matrix work estimate is invalid")
    if checks > maximum:
        raise ValueError(
            f"estimated authorization matrix has {checks} distinct cross-identity checks, "
            f"above --max-matrix-checks {maximum}; split the authorized test set or raise the limit deliberately"
        )


def chunked(items: Iterable[T], batch_size: int = 256) -> Iterator[list[T]]:
    """Yield bounded batches without materializing an entire input iterable."""
    if type(batch_size) is not int or not 1 <= batch_size <= 10000:
        raise ValueError("batch_size must be an integer from 1 to 10000")
    batch: list[T] = []
    for item in items:
        batch.append(item)
        if len(batch) >= batch_size:
            yield batch
            batch = []
    if batch:
        yield batch


class PerformanceClock:
    """Capture process-local timing; no environment variables or target identifiers are collected."""
    def __init__(self) -> None:
        self.wall_started = time.perf_counter()
        self.cpu_started = time.process_time()

    def report(self, *, workload: dict[str, int] | None = None,
               request_budget: dict[str, Any] | None = None,
               checks_run: int | None = None) -> dict[str, Any]:
        wall = max(0.0, time.perf_counter() - self.wall_started)
        cpu = max(0.0, time.process_time() - self.cpu_started)
        budget = request_budget or {}
        requests = budget.get("requests_sent", 0)
        return {
            "performance_schema_version": 1,
            "runtime": {
                "python": sys.version.split()[0],
                "platform": platform.system().lower() or "unknown",
                "wall_seconds": round(wall, 6),
                "cpu_seconds": round(cpu, 6),
                "cpu_to_wall_ratio": round(cpu / wall, 4) if wall else 0.0,
            },
            "workload": dict(workload or {}),
            "execution": {
                "requests_sent": requests if type(requests) is int else 0,
                "checks_run": checks_run if type(checks_run) is int else None,
                "requests_per_second_observed": round(requests / wall, 3) if wall and type(requests) is int else 0.0,
                "configured_request_rate": budget.get("rate_limit_per_second"),
                "configured_request_limit": budget.get("max_requests"),
                "normal_requests": budget.get("normal_requests"),
                "cleanup_requests": budget.get("cleanup_requests"),
            },
            "privacy": "No URLs, hostnames, credentials, request bodies, or resource identifiers are recorded.",
        }
