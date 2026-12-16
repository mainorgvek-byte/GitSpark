from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from GitSpark.core.ExecutionPlanner import PlannerError, build_plan
from GitSpark.core.ModuleContracts import ModuleReport, ModuleStatus, RunContext
from GitSpark.core.ModuleRegistry import ModuleRegistry


def _noop(ctx: RunContext, previous: tuple[ModuleReport, ...]) -> ModuleReport:
    return ModuleReport(module_name="noop", status=ModuleStatus.OK)


def _context() -> RunContext:
    return RunContext(repo_path=Path("."), mode="ci")


def _registry(*names: str, disabled: tuple[str, ...] = ()) -> ModuleRegistry:
    registry = ModuleRegistry()
    for name in names:
        registry.register(name, _noop, enabled=name not in disabled)
    return registry


def test_plan_has_enabled_modules_in_registration_order() -> None:
    plan = build_plan(_registry("security", "git", "env"), _context())

    assert [m.name for m in plan.modules] == ["security", "git", "env"]
    assert plan.skipped == ()


def test_plan_carries_context() -> None:
    ctx = _context()
    assert build_plan(_registry("git"), ctx).context is ctx


def test_disabled_modules_are_skipped() -> None:
    plan = build_plan(_registry("git", "env", "output", disabled=("env",)), _context())

    assert [m.name for m in plan.modules] == ["git", "output"]
    assert plan.skipped == ("env",)


def test_empty_registry_gives_empty_plan() -> None:
    plan = build_plan(ModuleRegistry(), _context())

    assert plan.modules == ()
    assert plan.skipped == ()


def test_all_disabled_gives_empty_plan() -> None:
    plan = build_plan(_registry("a", "b", disabled=("a", "b")), _context())

    assert plan.modules == ()
    assert plan.skipped == ("a", "b")


def test_only_selects_subset_in_registration_order() -> None:
    plan = build_plan(_registry("a", "b", "c"), _context(), only=["c", "a"])

    assert [m.name for m in plan.modules] == ["a", "c"]
    assert plan.skipped == ("b",)


def test_empty_only_runs_nothing() -> None:
    plan = build_plan(_registry("a", "b"), _context(), only=())

    assert plan.modules == ()
    assert plan.skipped == ("a", "b")


def test_exclude_skips_modules_and_wins_over_only() -> None:
    registry = _registry("a", "b", "c")

    assert [m.name for m in build_plan(registry, _context(), exclude=["b"]).modules] == ["a", "c"]

    plan = build_plan(registry, _context(), only=["a", "b"], exclude=["b"])
    assert [m.name for m in plan.modules] == ["a"]
    assert plan.skipped == ("b", "c")


def test_disabled_module_stays_skipped_even_if_requested() -> None:
    plan = build_plan(_registry("a", "b", disabled=("b",)), _context(), only=["a", "b"])

    assert [m.name for m in plan.modules] == ["a"]
    assert plan.skipped == ("b",)


def test_unknown_module_in_only_raises() -> None:
    with pytest.raises(PlannerError, match="in only: 'nope', 'ghost'"):
        build_plan(_registry("git"), _context(), only=["git", "nope", "ghost", "nope"])


def test_unknown_module_in_exclude_raises() -> None:
    with pytest.raises(PlannerError, match="in exclude: 'nope'"):
        build_plan(_registry("git"), _context(), exclude=["nope"])


def test_unknown_module_with_empty_registry_raises() -> None:
    with pytest.raises(PlannerError, match="unknown module"):
        build_plan(ModuleRegistry(), _context(), only=["git"])


def test_plan_is_frozen_and_independent_of_later_registry_changes() -> None:
    registry = _registry("git", "env")
    plan = build_plan(registry, _context())

    registry.disable("git")

    assert [m.name for m in plan.modules] == ["git", "env"]
    assert plan.modules[0].enabled is True
    with pytest.raises(FrozenInstanceError):
        plan.skipped = ()  # type: ignore[misc]