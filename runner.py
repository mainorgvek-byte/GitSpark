"""Єдина точка входу сканування: від запиту до готового результату.

Прошарок між ядром і майбутніми інтерфейсами (CLI з JSON-звітом, GUI, розширення
VS Code). Тут немає форматування, аргументів командного рядка чи інтерфейсу:
інтерфейс створює `ScanRequest`, викликає `run_scan` і сам вирішує, як показати
`ScanRunResult`.

Як проходить прогін:
    1. validate_request  - корінь репозиторію існує, імена модулів відомі
    2. prepare_session   - одна `ScanSession` на весь прогін (або передана, якщо вона для цього кореня)
    3. build_registry    - реєстр із доступними модулями в стабільному порядку
    4. build_plan / execute_plan / build_summary - звичайний конвеєр ядра
"""

import logging
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from GitSpark.core.ExecutionPlanner import build_plan
from GitSpark.core.Executor import execute_plan
from GitSpark.core.ModuleContracts import Finding, ModuleReport, ModuleStatus, RunContext, RunSummary
from GitSpark.core.ModuleRegistry import ModuleFunc, ModuleRegistry
from GitSpark.core.RunSummary import build_summary
from GitSpark.core.ScanSession import SESSION_OPTION, FileSkipped, ScanSession, get_scan_session
from GitSpark.modules.code_hygiene import module as code_hygiene
from GitSpark.modules.env_check import module as env_check
from GitSpark.modules.secrets import module as secrets

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Доступні модулі (змінюй тут)
# ---------------------------------------------------------------------------

# Порядок тут це порядок запуску: його зберігають реєстр і планувальник.
# Новий модуль додається одним рядком.
AVAILABLE_MODULES: tuple[tuple[str, ModuleFunc], ...] = (
    (secrets.MODULE_NAME, secrets.run),
    (code_hygiene.MODULE_NAME, code_hygiene.run),
    (env_check.MODULE_NAME, env_check.run),
)

DEFAULT_MODE = "manual"

# ---------------------------------------------------------------------------
# Вхід і вихід
# ---------------------------------------------------------------------------


class ScanRequestError(ValueError):
    """Запит не можна виконати: немає репозиторію чи вказаного файлу, невідомі чи порожні модулі."""


@dataclass(frozen=True)
class ScanRequest:
    """Що сканувати і як. Створюється інтерфейсом (CLI, GUI, VS Code).

    `modules`:  означає всі доступні модулі; інакше лише названі (порядок
    запуску все одно стабільний, як в `AVAILABLE_MODULES`).
    `target_files`: відносні шляхи рахуються від `repo_path`; порожньо означає весь репозиторій.
    `options`: додаткові параметри для модулів; сюди ж можна покласти власну `ScanSession`.
    """

    repo_path: Path
    mode: str = DEFAULT_MODE
    target_files: tuple[Path, ...] = ()
    modules: tuple[str, ...] | None = None
    options: Mapping[str, object] = field(default_factory=dict)
    fail_on_warning: bool = False


@dataclass(frozen=True)
class ScanRunResult:
    """Результат одного прогону. Лише дані: форматування робить інтерфейс."""

    repo_root: Path
    summary: RunSummary
    skipped_modules: tuple[str, ...]
    disk_reads: int  # читань з диска саме за цей прогін (для всіх модулів разом)
    duration_ms: float
    skipped_files: tuple[FileSkipped, ...] = ()  # є в репозиторії, але вміст не перевірено

    @property
    def status(self) -> ModuleStatus:
        return self.summary.status

    @property
    def exit_code(self) -> int:
        return self.summary.exit_code

    @property
    def reports(self) -> tuple[ModuleReport, ...]:
        """Звіти модулів у порядку запуску."""
        return self.summary.reports

    def report(self, module_name: str) -> ModuleReport | None:
        """Звіт конкретного модуля або `None`, якщо модуль не запускався."""
        for report in self.summary.reports:
            if report.module_name == module_name:
                return report
        return None

    def findings(self) -> tuple[Finding, ...]:
        """Усі знахідки всіх модулів у порядку запуску модулів."""
        return self.summary.all_findings()

    def errors(self) -> tuple[str, ...]:
        """Збої всіх модулів з іменем модуля на початку: `secrets: a.py: Permission denied`."""
        return tuple(f"{report.module_name}: {error}" for report in self.summary.reports for error in report.errors)


# ---------------------------------------------------------------------------
# Кроки прогону
# ---------------------------------------------------------------------------


def available_module_names() -> tuple[str, ...]:
    """Імена доступних модулів у порядку запуску."""
    return tuple(name for name, _ in AVAILABLE_MODULES)


def validate_request(request: ScanRequest) -> Path:
    """Перевіряє запит і повертає нормалізований корінь репозиторію.

    Невідомі імена перевіряються тут, а не лише в планувальнику, щоб помилка
    перелічувала доступні модулі й мала один тип для всіх інтерфейсів.
    """
    try:
        repo_root = request.repo_path.resolve()
    except (OSError, RuntimeError) as exc:
        raise ScanRequestError(f"cannot resolve repository path {request.repo_path}: {exc}") from None
    if not repo_root.is_dir():
        raise ScanRequestError(f"repository path is not a directory: {request.repo_path}")

    if request.modules is not None:
        if not request.modules:
            raise ScanRequestError("no modules selected; pass None to run all modules")
        known = available_module_names()
        unknown = [name for name in dict.fromkeys(request.modules) if name not in known]
        if unknown:
            listed = ", ".join(repr(name) for name in unknown)
            raise ScanRequestError(f"unknown module(s): {listed}; available: {', '.join(known)}")
    return repo_root


def prepare_session(repo_root: Path, request: ScanRequest) -> ScanSession:
    """Сесія на весь прогін: передана в `options`, якщо вона для цього кореня, інакше нова."""
    probe = RunContext(repo_path=repo_root, mode=request.mode, options=request.options)
    return get_scan_session(probe)


def validate_targets(session: ScanSession, target_files: tuple[Path, ...]) -> None:
    """Кожен явно вказаний файл має існувати всередині репозиторію.

    Інакше одруківка в імені дала б «OK», хоча насправді нічого не перевірено.
    """
    problems: list[str] = []
    for target in dict.fromkeys(target_files):
        resolved = session.resolve(session.repo_root / target)
        if resolved is None:
            problems.append(f"{target} (outside the repository)")
        elif resolved.is_dir():
            problems.append(f"{target} (is a directory)")
        elif not resolved.exists():
            problems.append(f"{target} (not found)")
    if problems:
        raise ScanRequestError(f"cannot scan target file(s): {', '.join(problems)}")


def build_registry() -> ModuleRegistry:
    """Новий реєстр із доступними модулями (новий на кожен прогін: без глобального стану)."""
    registry = ModuleRegistry()
    for name, func in AVAILABLE_MODULES:
        registry.register(name, func)
    return registry


def build_context(repo_root: Path, request: ScanRequest, session: ScanSession) -> RunContext:
    """Контекст для модулів: опції запиту плюс спільна сесія під `SESSION_OPTION`."""
    options: dict[str, object] = dict(request.options)
    options[SESSION_OPTION] = session
    return RunContext(repo_path=repo_root, mode=request.mode, target_files=request.target_files, options=options)


# ---------------------------------------------------------------------------
# Точка входу
# ---------------------------------------------------------------------------


def run_scan(request: ScanRequest) -> ScanRunResult:
    """Виконує сканування за запитом.

    Кидає `ScanRequestError`, якщо запит некоректний. Збої окремих модулів чи файлів
    винятків не кидають: вони потрапляють у звіти (`ScanRunResult.errors()`).
    """
    started = time.perf_counter()
    repo_root = validate_request(request)
    session = prepare_session(repo_root, request)
    validate_targets(session, request.target_files)
    reads_before = session.disk_reads

    context = build_context(repo_root, request, session)
    plan = build_plan(build_registry(), context, only=request.modules)
    logger.info("scan %s: modules %s", repo_root, ", ".join(entry.name for entry in plan.modules))

    result = execute_plan(plan)
    summary = build_summary(result, fail_on_warning=request.fail_on_warning)
    duration_ms = (time.perf_counter() - started) * 1000
    logger.info("scan %s finished: %s (exit code %d)", repo_root, summary.status.value, summary.exit_code)

    return ScanRunResult(
        repo_root=repo_root,
        summary=summary,
        skipped_modules=result.skipped,
        disk_reads=session.disk_reads - reads_before,
        duration_ms=duration_ms,
        skipped_files=session.skipped_files(),
    )

