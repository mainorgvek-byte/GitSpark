from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from GitSpark.core.ModuleContracts import (
    Finding,
    ModuleReport,
    ModuleStatus,
    RunContext,
    RunSummary,
    Severity,
)


def _finding(severity: Severity = Severity.WARNING) -> Finding:
    return Finding(rule_id="SEC001", severity=severity, message="msg")


def test_finding_defaults_are_none() -> None:
    f = _finding()
    assert f.file_path is None
    assert f.line is None
    assert f.suggestion is None


def test_finding_full_creation() -> None:
    f = Finding(
        rule_id="SEC002",
        severity=Severity.ERROR,
        message="hardcoded secret",
        file_path=Path("src/app.py"),
        line=10,
        suggestion="use env var",
    )
    assert f.file_path == Path("src/app.py")
    assert f.line == 10
    assert f.suggestion == "use env var"


def test_run_context_defaults() -> None:
    ctx = RunContext(repo_path=Path("."), mode="pre-commit")
    assert ctx.target_files == ()
    assert dict(ctx.options) == {}


def test_enum_values_are_stable_strings() -> None:
    assert Severity.ERROR.value == "error"
    assert ModuleStatus.SKIPPED.value == "skipped"


@pytest.mark.parametrize(
    "obj",
    [
        _finding(),
        RunContext(repo_path=Path("."), mode="ci"),
        ModuleReport(module_name="git", status=ModuleStatus.OK),
        RunSummary(status=ModuleStatus.OK, reports=(), exit_code=0),
    ],
)
def test_structures_are_frozen(obj: object) -> None:
    with pytest.raises(FrozenInstanceError):
        obj.some_new_attr = 1  # type: ignore[attr-defined]


def test_field_reassignment_is_blocked() -> None:
    f = _finding()
    with pytest.raises(FrozenInstanceError):
        setattr(f, "message", "other")


def test_options_are_copied_and_read_only() -> None:
    source: dict[str, object] = {"strict": True}
    ctx = RunContext(repo_path=Path("."), mode="ci", options=source)

    source["strict"] = False  # зміна оригіналу не впливає на контекст
    assert ctx.options["strict"] is True

    with pytest.raises(TypeError):
        ctx.options["strict"] = False  # type: ignore[index]


def test_report_data_is_copied_and_read_only() -> None:
    source: dict[str, object] = {"changed": ["a.py"]}
    report = ModuleReport(module_name="git", status=ModuleStatus.OK, data=source)

    source["changed"] = []
    assert report.data["changed"] == ["a.py"]

    with pytest.raises(TypeError):
        report.data["new"] = 1  # type: ignore[index]


def test_count_findings_by_severity() -> None:
    report = ModuleReport(
        module_name="security",
        status=ModuleStatus.ERROR,
        findings=(
            _finding(Severity.ERROR),
            _finding(Severity.WARNING),
            _finding(Severity.ERROR),
        ),
    )
    assert report.count_findings(Severity.ERROR) == 2
    assert report.count_findings(Severity.WARNING) == 1
    assert report.count_findings(Severity.INFO) == 0


def test_summary_all_findings_keeps_module_order() -> None:
    a, b, c = (_finding(s) for s in (Severity.INFO, Severity.WARNING, Severity.ERROR))
    summary = RunSummary(
        status=ModuleStatus.ERROR,
        reports=(
            ModuleReport("git", ModuleStatus.OK, findings=(a,)),
            ModuleReport("env", ModuleStatus.SKIPPED),
            ModuleReport("security", ModuleStatus.ERROR, findings=(b, c)),
        ),
        exit_code=1,
    )
    assert summary.all_findings() == (a, b, c)