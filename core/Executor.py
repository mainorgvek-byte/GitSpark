"""Виконавець ядра.

Послідовно запускає модулі з готового `ExecutionPlan`. План не будує і до
реєстру не звертається. Збій одного модуля не зупиняє прогін: він
фіксується у звіті зі статусом ERROR, а наступні модулі запускаються далі.
"""

import logging
import time
from dataclasses import dataclass, replace

from GitSpark.core.ExecutionPlanner import ExecutionPlan
from GitSpark.core.ModuleContracts import ModuleReport, ModuleStatus, RunContext
from GitSpark.core.ModuleRegistry import RegisteredModule

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ExecutionResult:
    """Результат запуску: звіти в порядку виконання та пропущені модулі."""

    context: RunContext
    reports: tuple[ModuleReport, ...]
    skipped: tuple[str, ...]


def execute_plan(plan: ExecutionPlan) -> ExecutionResult:
    """Запускає модулі плану по черзі в порядку плану.

    Кожен модуль отримує `plan.context` і кортеж звітів уже відпрацьованих
    модулів (включно зі звітами про збій). Виняток `Exception` усередині
    модуля перетворюється на звіт зі статусом ERROR; `KeyboardInterrupt` та
    інші `BaseException` не перехоплюються.
    """
    reports: tuple[ModuleReport, ...] = ()
    for entry in plan.modules:
        reports = (*reports, _run_module(entry, plan.context, reports))
    return ExecutionResult(context=plan.context, reports=reports, skipped=plan.skipped)


def _run_module(
    entry: RegisteredModule,
    context: RunContext,
    previous: tuple[ModuleReport, ...],
) -> ModuleReport:
    started = time.perf_counter()
    try:
        report = entry.module(context, previous)
    except Exception as exc:
        logger.exception("module %r failed", entry.name)
        report = ModuleReport(
            module_name=entry.name,
            status=ModuleStatus.ERROR,
            errors=(f"{type(exc).__name__}: {exc}",),
        )
    if report.duration_ms is None:
        report = replace(report, duration_ms=(time.perf_counter() - started) * 1000)
    return report