"""Планувальник виконання ядра.

Будує незмінний план: які модулі запустити і в якому порядку. Самі модулі
не виконує, це задача наступного блоку (виконавця).

Порядок запуску завжди збігається з порядком реєстрації в `ModuleRegistry`,
незалежно від порядку імен у `only`.
"""

from collections.abc import Collection
from dataclasses import dataclass

from GitSpark.core.ModuleContracts import RunContext
from GitSpark.core.ModuleRegistry import ModuleRegistry, RegisteredModule


class PlannerError(Exception):
    """Запрошено модуль, якого немає в реєстрі."""


@dataclass(frozen=True)
class ExecutionPlan:
    """Що запускати і з яким контекстом.

    `modules` і `skipped` разом дають усі зареєстровані модулі (кожен рівно в
    одному зі списків). `modules` містить знімки записів реєстру на момент
    побудови плану: пізніші `enable`/`disable` на план не впливають.
    """

    context: RunContext
    modules: tuple[RegisteredModule, ...]
    skipped: tuple[str, ...]


def build_plan(
    registry: ModuleRegistry,
    context: RunContext,
    *,
    only: Collection[str] | None = None,
    exclude: Collection[str] = (),
) -> ExecutionPlan:
    """Будує план із увімкнених модулів реєстру.

    `only`: якщо задано, запускаються лише ці модулі (`None` = усі; порожній
    набір = жоден). `exclude`: ці модулі не запускаються (має пріоритет над
    `only`). Вимкнений у реєстрі модуль пропускається, навіть якщо його
    запрошено явно. Невідоме ім'я в `only` чи `exclude` дає `PlannerError`.
    """
    registered = registry.list_modules()
    known = {entry.name for entry in registered}

    only_names = None if only is None else tuple(only)
    exclude_names = tuple(exclude)
    if only_names is not None:
        _ensure_known("only", only_names, known)
    _ensure_known("exclude", exclude_names, known)

    only_set = None if only_names is None else frozenset(only_names)
    exclude_set = frozenset(exclude_names)

    modules: list[RegisteredModule] = []
    skipped: list[str] = []
    for entry in registered:
        requested = only_set is None or entry.name in only_set
        if entry.enabled and requested and entry.name not in exclude_set:
            modules.append(entry)
        else:
            skipped.append(entry.name)

    return ExecutionPlan(context=context, modules=tuple(modules), skipped=tuple(skipped))


def _ensure_known(option: str, names: tuple[str, ...], known: set[str]) -> None:
    unknown = [name for name in dict.fromkeys(names) if name not in known]
    if unknown:
        listed = ", ".join(repr(name) for name in unknown)
        raise PlannerError(f"unknown module(s) in {option}: {listed}")