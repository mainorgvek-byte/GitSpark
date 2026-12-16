"""Базові контракти даних Git Spark.

Єдиний шар типів, через який спілкуються Вхід, Ядро та модулі:
Entry -> RunContext -> Ядро -> ModuleReport (по одному від кожного модуля) -> RunSummary.

Усі структури незмінні. Поля-словники (`options`, `data`) копіюються при
створенні й обгортаються в read-only `MappingProxyType`, тому модулі не можуть
випадково змінити спільний стан.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from types import MappingProxyType


class Severity(StrEnum):
    """Серйозність окремої знахідки."""

    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


class ModuleStatus(StrEnum):
    """Підсумковий статус роботи модуля (або всього запуску)."""

    OK = "ok"
    WARNING = "warning"
    ERROR = "error"
    SKIPPED = "skipped"


def _freeze(value: Mapping[str, object]) -> Mapping[str, object]:
    """Робить захисну копію словника і повертає її в режимі read-only."""
    return MappingProxyType(dict(value))


@dataclass(frozen=True)
class Finding:
    """Одна знахідка модуля: порушення правила, ризик, зауваження."""

    rule_id: str
    severity: Severity
    message: str
    file_path: Path | None = None
    line: int | None = None
    suggestion: str | None = None


@dataclass(frozen=True)
class RunContext:
    """Вхідні дані запуску: формується Входом, читається Ядром і модулями."""

    repo_path: Path
    mode: str
    target_files: tuple[Path, ...] = ()
    options: Mapping[str, object] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "options", _freeze(self.options))


@dataclass(frozen=True)
class ModuleReport:
    """Результат одного модуля: знахідки, дані для інших модулів, збої."""

    module_name: str
    status: ModuleStatus
    findings: tuple[Finding, ...] = ()
    data: Mapping[str, object] = field(default_factory=dict)
    errors: tuple[str, ...] = ()
    duration_ms: float | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "data", _freeze(self.data))

    def count_findings(self, severity: Severity) -> int:
        """Кількість знахідок заданої серйозності."""
        return sum(1 for f in self.findings if f.severity is severity)


@dataclass(frozen=True)
class RunSummary:
    """Підсумок запуску: збирається Ядром зі звітів усіх модулів."""

    status: ModuleStatus
    reports: tuple[ModuleReport, ...]
    exit_code: int

    def all_findings(self) -> tuple[Finding, ...]:
        """Усі знахідки всіх модулів у порядку виконання модулів."""
        return tuple(f for r in self.reports for f in r.findings)