from pathlib import Path

import pytest

from GitSpark.core.Executor import ExecutionResult
from GitSpark.core.ModuleContracts import (
    Finding,
    ModuleReport,
    ModuleStatus,
    RunContext,
    Severity,
)
from GitSpark.core.RunSummary import build_summary

OK = ModuleStatus.OK
WARNING = ModuleStatus.WARNING
ERROR = ModuleStatus.ERROR
SKIPPED = ModuleStatus.SKIPPED


def _result(*reports: ModuleReport, skipped: tuple[str, ...] = ()) -> ExecutionResult:
    context = RunContext(repo_path=Path("."), mode="ci")
    return ExecutionResult(context=context, reports=reports, skipped=skipped)


def _from_statuses(*statuses: ModuleStatus) -> ExecutionResult:
    return _result(*(ModuleReport(module_name=f"m{i}", status=s) for i, s in enumerate(statuses)))


@pytest.mark.parametrize(
    "statuses, fail_on_warning, expected_status, expected_exit_code",
    [
        ((), False, OK, 0),
        ((), True, OK, 0),
        ((OK, OK), False, OK, 0),
        ((OK, OK), True, OK, 0),
        ((SKIPPED,), True, OK, 0),
        ((OK, WARNING), False, WARNING, 0),
        ((OK, WARNING), True, WARNING, 1),
        ((SKIPPED, WARNING), True, WARNING, 1),
        ((OK, ERROR), False, ERROR, 1),
        ((ERROR,), True, ERROR, 1),
        ((WARNING, ERROR, OK), False, ERROR, 1),
        ((ERROR, WARNING), True, ERROR, 1),
    ],
)
def test_status_and_exit_code(
    statuses: tuple[ModuleStatus, ...],
    fail_on_warning: bool,
    expected_status: ModuleStatus,
    expected_exit_code: int,
) -> None:
    summary = build_summary(_from_statuses(*statuses), fail_on_warning=fail_on_warning)

    assert summary.status is expected_status
    assert summary.exit_code == expected_exit_code


def test_reports_keep_execution_order() -> None:
    result = _from_statuses(WARNING, OK, ERROR, SKIPPED)

    summary = build_summary(result)

    assert summary.reports == result.reports
    assert [r.module_name for r in summary.reports] == ["m0", "m1", "m2", "m3"]


def test_empty_result_has_no_reports_or_findings() -> None:
    summary = build_summary(_result())

    assert summary.reports == ()
    assert summary.all_findings() == ()


def test_all_findings_collected_from_reports() -> None:
    a = Finding(rule_id="R1", severity=Severity.WARNING, message="a")
    b = Finding(rule_id="R2", severity=Severity.ERROR, message="b")
    c = Finding(rule_id="R3", severity=Severity.INFO, message="c")
    result = _result(
        ModuleReport("git", WARNING, findings=(a,)),
        ModuleReport("env", OK),
        ModuleReport("security", ERROR, findings=(b, c)),
    )

    summary = build_summary(result)

    assert summary.all_findings() == (a, b, c)