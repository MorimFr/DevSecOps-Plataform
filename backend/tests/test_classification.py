"""FT-CLS-01: table-driven classification against ARCHITECTURE section 5.1, exhaustively."""

from __future__ import annotations

import itertools

import pytest

from app.analyses.classification import classify
from dsp_common.contracts import AnalysisState, ToolStatus

S = ToolStatus
FINAL = [s for s in ToolStatus if s not in (S.PENDING, S.RUNNING)]


def reference(statuses: tuple[ToolStatus, ...]) -> AnalysisState:
    """Literal transcription of the ARCHITECTURE section 5.1 pseudo-code."""
    applicable = [t for t in statuses if t not in (S.NOT_SELECTED, S.NOT_APPLICABLE)]
    ok = [t for t in applicable if t in (S.SUCCEEDED, S.LIMITED)]
    if not applicable or not ok:
        return AnalysisState.FAILED
    if all(t == S.SUCCEEDED for t in applicable):
        return AnalysisState.COMPLETED
    return AnalysisState.PARTIAL


@pytest.mark.parametrize("size", [1, 2, 3])
def test_every_combination_matches_the_specification(size: int) -> None:
    for combo in itertools.product(FINAL, repeat=size):
        got = classify(combo, user_cancelled=False, acquisition_failed=False, finalize_failed=False)
        assert got is reference(combo), combo


@pytest.mark.parametrize(
    ("statuses", "expected"),
    [
        ([S.SUCCEEDED, S.SUCCEEDED], AnalysisState.COMPLETED),
        ([S.SUCCEEDED, S.NOT_APPLICABLE, S.NOT_SELECTED], AnalysisState.COMPLETED),
        ([S.LIMITED, S.LIMITED], AnalysisState.PARTIAL),
        ([S.SUCCEEDED, S.FAILED], AnalysisState.PARTIAL),
        ([S.SUCCEEDED, S.TIMED_OUT], AnalysisState.PARTIAL),
        ([S.FAILED, S.TIMED_OUT], AnalysisState.FAILED),
        ([S.NOT_SELECTED, S.NOT_APPLICABLE], AnalysisState.FAILED),
        ([], AnalysisState.FAILED),
    ],
)
def test_named_cases(statuses: list[ToolStatus], expected: AnalysisState) -> None:
    flags = {"user_cancelled": False, "acquisition_failed": False, "finalize_failed": False}
    assert classify(statuses, **flags) is expected


def test_flags_take_precedence() -> None:
    ok = [S.SUCCEEDED]
    assert classify(ok, user_cancelled=True, acquisition_failed=True, finalize_failed=True) is (
        AnalysisState.CANCELLED
    )
    assert classify(ok, user_cancelled=False, acquisition_failed=True, finalize_failed=False) is (
        AnalysisState.FAILED
    )
    assert classify(ok, user_cancelled=False, acquisition_failed=False, finalize_failed=True) is (
        AnalysisState.FAILED
    )
