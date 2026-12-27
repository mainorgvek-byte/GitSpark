"""Точка входу модуля `env_check`: шаблони `.env.*`, файли оточення та конфіги.

Ядро бачить лише функцію `run(context, previous) -> ModuleReport`
(це `ModuleFunc` з `ModuleRegistry`). Реєстрація:

    registry.register(MODULE_NAME, run)

Конвеєр:
    1. select_files     - які файли розглядати (за типом: шаблон / оточення / конфіг)
    2. scan_file        - прочитати файл через `ScanSession` і перевірити правилами ENV002-ENV004
    3. find_partners    - для ENV001 дочитати «пару» файлу (шаблон <-> його `.env`) через ту саму сесію
    4. check_missing    - ENV001: ключі шаблону, яких немає серед активних рядків файлу оточення
    5. decide_status    - звести знахідки та збої в `ModuleStatus`

Безпека шляхів, перевірки файлу, читання з диска й кеш результатів живуть у
`GitSpark.core.ScanSession`. Значення змінних у `report.data` не потрапляють:
лише імена змінних, шляхи файлів і лічильники.
"""

import logging
import os
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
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
    ScanSession,
    get_scan_session,
    ignored_dirs_for,
)
from GitSpark.modules.env_check.rules import (
    TEMPLATE_SUFFIXES,
    FileKind,
    active_names,
    classify_file,
    find_missing_keys,
    missing_key_finding,
    parse_env_text,
    scan_text,
    template_target,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Налаштування: фільтри (змінюй тут)
# ---------------------------------------------------------------------------

MODULE_NAME = "env_check"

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

# ---------------------------------------------------------------------------
# Стан одного виклику `run`
# ---------------------------------------------------------------------------


@dataclass
class RunState:
    """Що модуль накопичує за один виклик `run`.

    `texts` тримає прочитаний вміст шаблонів і файлів оточення лише до кінця виклику,
    щоб порівняти їх для ENV001. Це не кеш між прогонами: читання й кешування робить сесія.
    """

    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    scanned: int = 0
    skipped: int = 0
    cache_hits: int = 0
    # відносний шлях (posix) -> вміст, для шаблонів і файлів оточення
    texts: dict[str, FileContent] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Крок 1: вибір файлів
# ---------------------------------------------------------------------------


def is_ignored(relative: Path, ignored_dirs: frozenset[str] = IGNORED_DIRS) -> bool:
    """Чи лежить файл у службовій директорії."""
    return any(part in ignored_dirs for part in relative.parts[:-1])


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
    """Лишає унікальні файли всередині репозиторію, тип яких цікавить модуль."""
    selected: list[Path] = []
    seen: set[Path] = set()
    for candidate in candidates:
        resolved = session.resolve(candidate)
        if resolved is None:
            logger.warning("skip %s: outside the repository or unresolvable", candidate)
            continue
        if resolved in seen:
            continue
        relative = resolved.relative_to(session.repo_root)
        if is_ignored(relative, ignored_dirs) or classify_file(relative.as_posix()) is None:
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


def cache_namespace(kind: FileKind) -> str:
    """Ім'я для кешу результатів сесії: окреме для кожного типу файлу.

    Кеш сесії ключується `(ім'я, SHA-256 вмісту)`. Але для цього модуля той самий
    вміст означає різне залежно від типу: `.env`, скопійований з `.env.example`
    без змін, має ті самі байти, а правила для нього інші. Тому тип іде в ім'я.
    """
    return f"{MODULE_NAME}:{kind.value}"


def scan_file(path: Path, session: ScanSession, state: RunState) -> None:
    """Читає файл через сесію, перевіряє правилами ENV002-ENV004 і оновлює стан."""
    outcome = session.read(path)
    if isinstance(outcome, FileReadError):
        state.errors.append(f"{outcome.relative_path}: {outcome.message}")
        return
    if isinstance(outcome, FileSkipped):
        state.skipped += 1
        return

    kind = classify_file(outcome.relative_path)
    if kind is None:  # не трапляється після select_files, але тримає типи чесними
        state.skipped += 1
        return

    result = session.scan(cache_namespace(kind), outcome, scan_text)
    state.scanned += 1
    if result.from_cache:
        state.cache_hits += 1
    state.findings.extend(result.findings)
    if kind is not FileKind.CONFIG:
        state.texts[outcome.relative_path] = outcome


# ---------------------------------------------------------------------------
# Кроки 3-4: пари «шаблон <-> файл оточення» та ENV001
# ---------------------------------------------------------------------------


def templates_for(env_path: str) -> list[str]:
    """Можливі шаблони для файлу оточення: `a/.env` -> `a/.env.example`, `a/.env.template`, ..."""
    return [f"{env_path}.{suffix}" for suffix in TEMPLATE_SUFFIXES]


def partner_paths(known: Iterable[str]) -> list[str]:
    """Шляхи пар для відомих файлів, яких ще немає серед прочитаних (стабільний порядок)."""
    already = set(known)
    partners: list[str] = []
    for relative in sorted(already):
        kind = classify_file(relative)
        candidates = templates_for(relative) if kind in (FileKind.ENV, FileKind.PRODUCTION_ENV) else []
        target = template_target(relative)
        if target is not None:
            candidates.append(target)
        for candidate in candidates:
            if candidate not in already and candidate not in partners:
                partners.append(candidate)
    return partners


def find_partners(
    session: ScanSession, state: RunState, ignored_dirs: frozenset[str] = IGNORED_DIRS
) -> None:
    """Дочитує через сесію пари файлів для ENV001 (наприклад, `.env`, якого немає в `target_files`).

    Пари лише беруть участь у порівнянні: правила ENV002-ENV004 до них не застосовуються,
    і в `files_scanned` вони не рахуються. Відсутня пара просто пропускається.
    """
    for relative in partner_paths(state.texts):
        if is_ignored(Path(relative), ignored_dirs):
            continue
        outcome = session.read(session.repo_root / relative)  # відсутній файл повертається як FileSkipped
        if isinstance(outcome, FileReadError):
            state.errors.append(f"{outcome.relative_path}: {outcome.message}")
        elif isinstance(outcome, FileContent):
            state.texts[outcome.relative_path] = outcome


def check_missing(state: RunState) -> list[str]:
    """ENV001 для кожного файлу оточення, що має шаблон. Повертає імена відсутніх змінних."""
    missing_names: set[str] = set()
    for relative in sorted(state.texts):
        if classify_file(relative) not in (FileKind.ENV, FileKind.PRODUCTION_ENV):
            continue
        templates = [
            (template, state.texts[template].text()) for template in templates_for(relative) if template in state.texts
        ]
        if not templates:
            continue
        for missing in find_missing_keys(templates, state.texts[relative].text()):
            state.findings.append(missing_key_finding(relative, missing))
            missing_names.add(missing.name)
    return sorted(missing_names)


# ---------------------------------------------------------------------------
# Крок 5: дані для інших модулів, статус і точка входу
# ---------------------------------------------------------------------------


def files_of_kind(state: RunState, kinds: tuple[FileKind, ...]) -> list[str]:
    """Відсортовані шляхи прочитаних файлів заданих типів."""
    return sorted(relative for relative in state.texts if classify_file(relative) in kinds)


def collect_env_vars(state: RunState) -> list[str]:
    """Відсортовані унікальні імена активних змінних із шаблонів і файлів оточення (без значень)."""
    names: set[str] = set()
    for content in state.texts.values():
        names.update(active_names(parse_env_text(content.text())))
    return sorted(names)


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
    на цей виклик.
    """
    session = get_scan_session(context)
    if not session.repo_root.is_dir():
        return ModuleReport(
            module_name=MODULE_NAME,
            status=ModuleStatus.ERROR,
            errors=(f"repository path is not a directory: {context.repo_path}",),
        )

    state = RunState()
    ignored_dirs = ignored_dirs_for(context, IGNORED_DIRS)
    for path in select_files(session, context.target_files, state.errors, ignored_dirs):
        scan_file(path, session, state)
    find_partners(session, state, ignored_dirs)
    missing_vars = check_missing(state)

    findings = sorted(state.findings, key=lambda f: (f.file_path.as_posix() if f.file_path else "", f.line or 0))
    return ModuleReport(
        module_name=MODULE_NAME,
        status=decide_status(findings, state.errors),
        findings=tuple(findings),
        data={
            "env_vars": collect_env_vars(state),
            "template_files": files_of_kind(state, (FileKind.TEMPLATE,)),
            "env_files": files_of_kind(state, (FileKind.ENV, FileKind.PRODUCTION_ENV)),
            "missing_vars": missing_vars,
            "files_scanned": state.scanned,
            "files_skipped": state.skipped,
            "cache_hits": state.cache_hits,
        },
        errors=tuple(state.errors),
    )