from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from GitSpark.core.Executor import ExecutionResult, execute_plan
from GitSpark.core.ExecutionPlanner import ExecutionPlan, build_plan
from GitSpark.core.ModuleContracts import ModuleReport, ModuleStatus, RunContext
from GitSpark.core.ModuleRegistry import ModuleFunc, ModuleRegistry

# Журнал викликів: (ім'я модуля, імена звітів, які він отримав як `previous`).
CallLog = list[tuple[str, tuple[str, ...]]]


def _context() -> RunContext:
    return RunContext(repo_path=Path("."), mode="ci")


def _recording(name: str, log: CallLog) -> ModuleFunc:
    def module(ctx: RunContext, previous: tuple[ModuleReport, ...]) -> ModuleReport:
        log.append((name, tuple(r.module_name for r in previous)))
        return ModuleReport(module_name=name, status=ModuleStatus.OK)

    return module


def _boom(ctx: RunContext, previous: tuple[ModuleReport, ...]) -> ModuleReport:
    raise ValueError("boom")


def _plan(*modules: tuple[str, ModuleFunc], disabled: tuple[str, ...] = ()) -> ExecutionPlan:
    registry = ModuleRegistry()
    for name, func in modules:
        registry.register(name, func, enabled=name not in disabled)
    return build_plan(registry, _context())


def test_modules_run_in_plan_order() -> None:
    log: CallLog = []
    plan = _plan(("c", _recording("c", log)), ("a", _recording("a", log)), ("b", _recording("b", log)))

    result = execute_plan(plan)

    assert [name for name, _ in log] == ["c", "a", "b"]
    assert [r.module_name for r in result.reports] == ["c", "a", "b"]


def test_previous_reports_are_passed_to_next_modules() -> None:
    log: CallLog = []
    plan = _plan(("a", _recording("a", log)), ("b", _recording("b", log)), ("c", _recording("c", log)))

    execute_plan(plan)

    assert log == [("a", ()), ("b", ("a",)), ("c", ("a", "b"))]


def test_modules_receive_plan_context() -> None:
    seen: list[RunContext] = []

    def module(ctx: RunContext, previous: tuple[ModuleReport, ...]) -> ModuleReport:
        seen.append(ctx)
        return ModuleReport(module_name="a", status=ModuleStatus.OK)

    plan = _plan(("a", module))
    execute_plan(plan)

    assert seen == [plan.context]
    assert seen[0] is plan.context


def test_empty_plan() -> None:
    plan = _plan()

    result = execute_plan(plan)

    assert result.reports == ()
    assert result.skipped == ()
    assert result.context is plan.context


def test_module_exception_becomes_error_report_and_run_continues() -> None:
    log: CallLog = []
    plan = _plan(("a", _recording("a", log)), ("b", _boom), ("c", _recording("c", log)))

    result = execute_plan(plan)

    assert [r.module_name for r in result.reports] == ["a", "b", "c"]
    failed = result.reports[1]
    assert failed.status is ModuleStatus.ERROR
    assert failed.errors == ("ValueError: boom",)
    assert failed.findings == ()
    assert result.reports[0].status is ModuleStatus.OK
    assert result.reports[2].status is ModuleStatus.OK
    # Наступний модуль бачить звіт про збій серед попередніх.
    assert log[-1] == ("c", ("a", "b"))


def test_base_exceptions_are_not_swallowed() -> None:
    def interrupted(ctx: RunContext, previous: tuple[ModuleReport, ...]) -> ModuleReport:
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        execute_plan(_plan(("a", interrupted)))


def test_skipped_and_context_are_preserved() -> None:
    log: CallLog = []
    plan = _plan(
        ("a", _recording("a", log)),
        ("b", _recording("b", log)),
        disabled=("b",),
    )

    result = execute_plan(plan)

    assert result.skipped == ("b",)
    assert result.context is plan.context
    assert [name for name, _ in log] == ["a"]


def test_duration_is_filled_when_missing_and_kept_when_set() -> None:
    def timed(ctx: RunContext, previous: tuple[ModuleReport, ...]) -> ModuleReport:
        return ModuleReport(module_name="timed", status=ModuleStatus.OK, duration_ms=123.0)

    log: CallLog = []
    result = execute_plan(_plan(("plain", _recording("plain", log)), ("timed", timed), ("bad", _boom)))

    plain, kept, failed = result.reports
    assert plain.duration_ms is not None and plain.duration_ms >= 0
    assert kept.duration_ms == 123.0
    assert failed.duration_ms is not None and failed.duration_ms >= 0


def test_result_is_frozen() -> None:
    result = execute_plan(_plan())

    assert isinstance(result, ExecutionResult)
    with pytest.raises(FrozenInstanceError):
        result.reports = ()  # type: ignore[misc]