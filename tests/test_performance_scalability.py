from __future__ import annotations

import sys
import weakref
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402
from performance_scalability import (PerformanceClock, chunked, enforce_matrix_budget,
                                     estimate_matrix_work)  # noqa: E402


@dataclass
class Identity:
    owns: list[str]


def test_matrix_work_estimate_deduplicates_resource_ids():
    result = estimate_matrix_work([Identity(["1", "1", "2"]), Identity(["3", "4"])])
    assert result == {
        "identity_count": 2,
        "distinct_owned_resources": 4,
        "owner_baseline_requests_estimate": 4,
        "cross_identity_checks_estimate": 4,
        "first_pass_requests_lower_bound": 8,
        "second_pass_requests_lower_bound": 8,
    }




def test_matrix_work_estimate_treats_string_owner_as_one_resource():
    result = estimate_matrix_work([Identity("resource-123"), Identity(["other"])])
    assert result["distinct_owned_resources"] == 2
    assert result["cross_identity_checks_estimate"] == 2


def test_matrix_work_estimate_rejects_non_iterable_owner_value():
    with pytest.raises(ValueError, match="owns must be"):
        estimate_matrix_work([Identity(42)])


def test_matrix_work_estimate_streams_identity_generators_without_retaining_rows():
    references = []

    def identities():
        for index in range(200):
            # Once the consumer advances beyond the current row, prior rows should be
            # released. A list(identities) implementation would keep all of them alive.
            if len(references) > 1:
                assert all(reference() is None for reference in references[:-1])
            identity = Identity([str(index)])
            references.append(weakref.ref(identity))
            yield identity

    result = estimate_matrix_work(identities())
    assert result["identity_count"] == 200
    assert result["distinct_owned_resources"] == 200
    assert result["cross_identity_checks_estimate"] == 200 * 199
    assert references[-1]() is None


def test_matrix_budget_refuses_before_excessive_work():
    estimate = estimate_matrix_work([Identity([str(i) for i in range(10)]), Identity(["x"])])
    with pytest.raises(ValueError, match="above --max-matrix-checks"):
        enforce_matrix_budget(estimate, 9)
    enforce_matrix_budget(estimate, 11)


@pytest.mark.parametrize("value", [0, -1, 1_000_001, True, 1.5])
def test_matrix_budget_limit_is_strict(value):
    with pytest.raises(ValueError):
        enforce_matrix_budget({"cross_identity_checks_estimate": 0}, value)


def test_chunked_is_bounded_and_preserves_order():
    assert list(chunked(range(7), 3)) == [[0, 1, 2], [3, 4, 5], [6]]
    with pytest.raises(ValueError):
        list(chunked(range(3), 0))


def test_performance_clock_reports_privacy_preserving_metrics():
    report = PerformanceClock().report(
        workload={"cross_identity_checks_estimate": 12},
        request_budget={"requests_sent": 5, "max_requests": 100, "rate_limit_per_second": 5,
                        "normal_requests": 4, "cleanup_requests": 1},
        checks_run=4,
    )
    assert report["performance_schema_version"] == 1
    assert report["execution"]["requests_sent"] == 5
    assert "URLs" in report["privacy"]
    assert "target" not in report
