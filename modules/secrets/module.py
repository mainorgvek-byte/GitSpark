"""Точка входу модуля `secrets`: добирає файли й викликає `scan_text`.

Ядро бачить лише функцію `run(context, previous) -> ModuleReport`
(це `ModuleFunc` з `ModuleRegistry`). Реєстрація:

    registry.register(MODULE_NAME, run)

Конвеєр:
    1. select_files    - які файли розглядати (target_files або обхід репозиторію)
    2. scan_file       - прочитати файл через `ScanSession` і знайти секрети
    3. decide_status   - звести знахідки та збої в `ModuleStatus`

Безпека шляхів, перевірки файлу (розмір, бінарність), читання з диска та кеш
результатів живуть у `GitSpark.core.ScanSession`. Тут лишається лише те, що
стосується саме цього модуля: фільтри, виклик `scan_text` і формування звіту.
"""

import logging
import os
from collections.abc import Iterable, Sequence
from pathlib import Path

from GitSpark.core.ModuleContracts import (
    Finding,
    ModuleReport,
    ModuleStatus,
    RunContext,
    Severity,
)
from GitSpark.core.ScanSession import (
    FileContent,
    FileReadError,
    FileSkipped,
    ScanResult,
    ScanSession,
    get_scan_session,
    ignored_dirs_for,
)
from GitSpark.modules.secrets.rules import scan_text

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Налаштування: фільтри (змінюй тут)
# ---------------------------------------------------------------------------

MODULE_NAME = "secrets"

# Службові директорії: не заходимо в них і пропускаємо файли з них.
IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git", ".hg", ".svn",
        ".venv", "venv",
        "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox",
        "node_modules",
        ".idea", ".vscode",
        "dist", "build",
    }
)  # fmt: skip

# Файли з високою ентропією, але без секретів (порівнюємо в нижньому регістрі).
IGNORED_FILE_NAMES: frozenset[str] = frozenset(
    {"package-lock.json", "pnpm-lock.yaml", "npm-shrinkwrap.json"}
)

# Закінчення імен файлів, які не скануємо. `.env` сюди НЕ входить: його перевіряємо.
IGNORED_SUFFIXES: tuple[str, ...] = (
    # зображення
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp",
    # архіви
    ".zip", ".gz", ".tar", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".whl",
    # скомпільоване
    ".exe", ".dll", ".so", ".dylib", ".bin", ".o", ".a", ".class", ".pyc", ".pyo",
    # шрифти, медіа, документи, бази
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp3", ".mp4", ".mov", ".avi", ".wav",
    ".pdf", ".sqlite", ".db",
    # lock-файли та мінімізований код: багато «випадкових» рядків без секретів
    ".lock", ".min.js", ".min.css", ".map",
)  # fmt: skip

# ---------------------------------------------------------------------------
# Крок 1: вибір файлів
# ---------------------------------------------------------------------------


def is_ignored(relative: Path, ignored_dirs: frozenset[str] = IGNORED_DIRS) -> bool:
    """Чи треба пропустити файл за шляхом (службова директорія, ім'я, розширення)."""
    if any(part in ignored_dirs for part in relative.parts[:-1]):
        return True
    name = relative.name.lower()
    return name in IGNORED_FILE_NAMES or name.endswith(IGNORED_SUFFIXES)


def walk_repo(repo_root: Path, errors: list[str], ignored_dirs: frozenset[str] = IGNORED_DIRS) -> list[Path]:
    """Усі файли репозиторію в стабільному порядку; службові директорії не обходяться.

    Директорії, які не вдалося прочитати, додаються в `errors`.
    """

    def record_error(exc: OSError) -> None:
        errors.append(f"cannot read directory {exc.filename}: {exc.strerror}")

    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(repo_root, onerror=record_error):
        dirnames[:] = sorted(name for name in dirnames if name not in ignored_dirs)
        files.extend(Path(dirpath) / name for name in sorted(filenames))
    return files


def keep_scannable(
    session: ScanSession, candidates: Iterable[Path], ignored_dirs: frozenset[str] = IGNORED_DIRS
) -> list[Path]:
    """Лишає унікальні файли всередині репозиторію, що не потрапляють під ігнор."""
    selected: list[Path] = []
    seen: set[Path] = set()
    for candidate in candidates:
        resolved = session.resolve(candidate)
        if resolved is None:
            logger.warning("skip %s: outside the repository or unresolvable", candidate)
            continue
        if resolved in seen or is_ignored(resolved.relative_to(session.repo_root), ignored_dirs):
            continue
        seen.add(resolved)
        selected.append(resolved)
    return selected


def select_files(
    session: ScanSession,
    target_files: tuple[Path, ...],
    errors: list[str],
    ignored_dirs: frozenset[str] = IGNORED_DIRS,
) -> list[Path]:
    """`target_files` (відносні шляхи рахуються від кореня) або, якщо їх немає, увесь репозиторій."""
    if target_files:
        candidates = [session.repo_root / target for target in target_files]
    else:
        candidates = walk_repo(session.repo_root, errors, ignored_dirs)
    return keep_scannable(session, candidates, ignored_dirs)


# ---------------------------------------------------------------------------
# Крок 2: сканування одного файлу
# ---------------------------------------------------------------------------


def scan_file(path: Path, session: ScanSession) -> ScanResult | FileSkipped | FileReadError:
    """Читає файл через сесію й сканує його правилами цього модуля.

    Пропуск і збій читання повертаються як є: `run` вирішує, що з ними робити.
    """
    outcome = session.read(path)
    if isinstance(outcome, FileContent):
        return session.scan(MODULE_NAME, outcome, scan_text)
    return outcome


# ---------------------------------------------------------------------------
# Крок 3: статус і точка входу
# ---------------------------------------------------------------------------


def decide_status(findings: Sequence[Finding], errors: Sequence[str]) -> ModuleStatus:
    """ERROR при будь-якій знахідці ERROR; WARNING при знахідках WARNING або збоях читання; інакше OK.

    Збої читання дають WARNING, бо скан неповний: «чисто» там було б оманою.
    """
    if any(finding.severity is Severity.ERROR for finding in findings):
        return ModuleStatus.ERROR
    if errors or any(finding.severity is Severity.WARNING for finding in findings):
        return ModuleStatus.WARNING
    return ModuleStatus.OK


def run(context: RunContext, previous: tuple[ModuleReport, ...]) -> ModuleReport:
    """Точка входу для ядра. `previous` цей модуль не використовує.

    Сесія береться з `context.options` (якщо Вхід передав спільну) або створюється нова
    на цей виклик: тоді вона живе рівно один прогін цього модуля.
    """
    session = get_scan_session(context)
    if not session.repo_root.is_dir():
        return ModuleReport(
            module_name=MODULE_NAME,
            status=ModuleStatus.ERROR,
            errors=(f"repository path is not a directory: {context.repo_path}",),
        )

    errors: list[str] = []
    files = select_files(session, context.target_files, errors, ignored_dirs_for(context, IGNORED_DIRS))

    findings: list[Finding] = []
    scanned = 0
    skipped = 0
    cache_hits = 0
    for path in files:
        outcome = scan_file(path, session)
        if isinstance(outcome, FileReadError):
            errors.append(f"{outcome.relative_path}: {outcome.message}")
        elif isinstance(outcome, FileSkipped):
            skipped += 1
        else:
            scanned += 1
            if outcome.from_cache:
                cache_hits += 1
            findings.extend(outcome.findings)

    return ModuleReport(
        module_name=MODULE_NAME,
        status=decide_status(findings, errors),
        findings=tuple(findings),
        data={
            "files_scanned": scanned,
            "files_skipped": skipped,
            "cache_hits": cache_hits,
        },
        errors=tuple(errors),
    )