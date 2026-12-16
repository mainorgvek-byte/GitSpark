"""Зведення результату виконання в `RunSummary`.

Чиста функція: статус і код виходу залежать лише від статусів звітів модулів
та параметра `fail_on_warning`.
"""

from GitSpark.core.Executor import ExecutionResult
from GitSpark.core.ModuleContracts import ModuleStatus, RunSummary


def build_summary(result: ExecutionResult, *, fail_on_warning: bool = False) -> RunSummary:
    """Будує `RunSummary` зі звітів `result`.

    Статус: ERROR > WARNING > OK. Звіти зі статусом SKIPPED на підсумок не
    впливають; порожній прогін (чи лише SKIPPED) дає OK.
    Код виходу: 1 для ERROR, а для WARNING лише при `fail_on_warning=True`;
    в інших випадках 0.
    """
    statuses = {report.status for report in result.reports}

    if ModuleStatus.ERROR in statuses:
        status = ModuleStatus.ERROR
    elif ModuleStatus.WARNING in statuses:
        status = ModuleStatus.WARNING
    else:
        status = ModuleStatus.OK

    failed = status is ModuleStatus.ERROR or (status is ModuleStatus.WARNING and fail_on_warning)
    return RunSummary(status=status, reports=result.reports, exit_code=1 if failed else 0)