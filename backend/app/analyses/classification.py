"""Analysis classification (ARCHITECTURE section 5.1, ADR-023). Implemented once, here.

Findings never affect the outcome: only tool statuses do.
"""

from __future__ import annotations

from collections.abc import Iterable

from dsp_common.contracts import AnalysisState, ToolStatus

NOT_COUNTED = frozenset({ToolStatus.NOT_SELECTED, ToolStatus.NOT_APPLICABLE})
VALID = frozenset({ToolStatus.SUCCEEDED, ToolStatus.LIMITED})


def classify(
    statuses: Iterable[ToolStatus],
    *,
    user_cancelled: bool,
    acquisition_failed: bool,
    finalize_failed: bool,
) -> AnalysisState:
    if user_cancelled:
        return AnalysisState.CANCELLED
    if acquisition_failed or finalize_failed:
        return AnalysisState.FAILED
    applicable = [s for s in statuses if s not in NOT_COUNTED]
    ok = [s for s in applicable if s in VALID]
    if not applicable or not ok:
        return AnalysisState.FAILED
    if all(s is ToolStatus.SUCCEEDED for s in applicable):
        return AnalysisState.COMPLETED
    return AnalysisState.PARTIAL


LIMITATION_NOTICE = (
    "Results are only as complete as the coverage report: tools marked LIMITED, FAILED, "
    "TIMED_OUT, CANCELLED or NOT_APPLICABLE did not analyse all content. An empty finding list "
    "does not mean the code is free of vulnerabilities."
)
