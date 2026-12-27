"""Сесія сканування: стан і кеші на час одного запуску.

`ScanSession` потрібна, щоб модулі залишались незалежними один від одного, а спільна
робота не дублювалась:
    - шлях перевіряється один раз і однаково для всіх (`resolve`);
    - кожен файл читається з диска не більше одного разу за прогін (`read`);
    - файли з однаковим вмістом не проганяються через правила того самого модуля
      вдруге (`scan`).

Сесія нічого не знає про конкретні модулі: вони передають лише своє ім'я та свою
функцію-сканер (наприклад, `scan_text`).

Як сесія потрапляє до кількох модулів. Ядро викликає кожен модуль окремо, а його
файли міняти не можна, тому Вхід створює одну сесію й кладе її в `RunContext.options`:

    session = ScanSession(repo_root=repo_path)
    context = RunContext(..., options={SESSION_OPTION: session})

А модуль у `run` бере її так: `session = get_scan_session(context)`. Якщо Вхід сесію
не передав, модуль отримує власну тимчасову (усе працює, але без спільного читання).

Сесія мутабельна й живе лише в межах одного прогону: це не глобальний стан.
"""

import codecs
import hashlib
import logging
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path

from GitSpark.core.ModuleContracts import Finding, RunContext

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Налаштування (змінюй тут)
# ---------------------------------------------------------------------------

# Ключ у `RunContext.options`, під яким Вхід передає сесію всім модулям прогону.
SESSION_OPTION = "scan_session"

# Файли більші за цей розмір не читаються й не скануються.
MAX_FILE_SIZE_BYTES = 1 * 1024 * 1024

# Скільки перших байтів перевіряти на нульовий байт (ознака бінарного файлу).
BINARY_CHECK_BYTES = 8192

# Скільки байтів вмісту сесія тримає в пам'яті. Файли понад ліміт віддаються без
# збереження (наступний запит прочитає їх із диска ще раз), тож пам'ять обмежена.
MAX_CACHED_BYTES = 256 * 1024 * 1024

# Причина пропуску для шляхів, які не є файлами (зокрема відсутніх).
NOT_A_FILE = "not a regular file"

# `RunContext.mode`, який передає pre-commit хук: усі файли прогону йдуть у коміт.
PRE_COMMIT_MODE = "pre-commit"

# Папки, які ігноруються при скані всього репозиторію, але перевіряються, якщо файл
# вказано явно або він іде в коміт: раз його комітять, це вже не локальне сміття.
COMMITTABLE_DIRS: frozenset[str] = frozenset({"dist", "build", ".vscode", ".idea"})

# BOM -> кодування. UTF-32 LE починається з тих самих байтів, що й UTF-16 LE, тому він раніше.
_BOM_ENCODINGS: tuple[tuple[bytes, str], ...] = (
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF32_LE, "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)

# Сканер модуля: (відносний шлях, текст) -> знахідки. Наприклад, `scan_text` з `rules.py`.
Scanner = Callable[[str, str], tuple[Finding, ...]]

# ---------------------------------------------------------------------------
# Результати читання: рівно один із трьох варіантів
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FileContent:
    """Файл прочитано: байти та їхній SHA-256. Текст декодується за запитом."""

    relative_path: str  # відносно `repo_root`, зі слешами `/`
    data: bytes
    sha256: str

    def text(self) -> str:
        """Кодування за BOM, інакше UTF-8. BOM у текст не потрапляє.

        Некоректні байти замінюються на U+FFFD, тож декодування не падає.
        """
        return self.data.decode(bom_encoding(self.data) or "utf-8", errors="replace")


@dataclass(frozen=True)
class FileSkipped:
    """Файл свідомо пропущено (не файл, завеликий, бінарний, поза репозиторієм)."""

    relative_path: str
    reason: str


@dataclass(frozen=True)
class FileReadError:
    """Файл не вдалося прочитати (`OSError`): викликач запише це в `errors` звіту."""

    relative_path: str
    message: str


ReadOutcome = FileContent | FileSkipped | FileReadError


@dataclass(frozen=True)
class ScanResult:
    """Знахідки одного файлу та ознака, що їх узято з кешу результатів."""

    findings: tuple[Finding, ...]
    from_cache: bool


# ---------------------------------------------------------------------------
# Перевірки файлу (чисті функції)
# ---------------------------------------------------------------------------


def skip_reason(path: Path, max_file_size_bytes: int) -> str | None:
    """Чому файл не можна читати (не звичайний файл, завеликий), або `None`."""
    if not path.is_file():
        return NOT_A_FILE
    size = path.stat().st_size
    if size > max_file_size_bytes:
        return f"too large ({size} bytes)"
    return None


def bom_encoding(data: bytes) -> str | None:
    """Кодування за BOM на початку файлу або `None`."""
    return next((encoding for bom, encoding in _BOM_ENCODINGS if data.startswith(bom)), None)


def looks_binary(data: bytes) -> bool:
    """Нульовий байт на початку файлу означає бінарні дані (крім тексту UTF-16/32 з BOM)."""
    if bom_encoding(data) not in (None, "utf-8-sig"):
        return False
    return b"\x00" in data[:BINARY_CHECK_BYTES]


# ---------------------------------------------------------------------------
# Сесія
# ---------------------------------------------------------------------------


@dataclass
class ScanSession:
    """Стан одного запуску: корінь репозиторію, прочитані файли, результати сканування.

    `disk_reads` це лічильник справжніх читань з диска (для перевірок і діагностики).
    """

    repo_root: Path
    max_file_size_bytes: int = MAX_FILE_SIZE_BYTES
    max_cached_bytes: int = MAX_CACHED_BYTES
    disk_reads: int = 0
    # нормалізований повний шлях -> результат читання (включно з пропусками та збоями)
    _reads: dict[Path, ReadOutcome] = field(default_factory=dict, init=False, repr=False)
    _cached_bytes: int = field(default=0, init=False, repr=False)
    # (ім'я модуля, SHA-256 вмісту) -> знахідки
    _scans: dict[tuple[str, str], tuple[Finding, ...]] = field(default_factory=dict, init=False, repr=False)

    def __post_init__(self) -> None:
        self.repo_root = self.repo_root.resolve()

    # --- шляхи ---

    def resolve(self, candidate: Path) -> Path | None:
        """Нормалізований повний шлях (без `..` і symlink), якщо він усередині `repo_root`.

        Захист від path traversal: `../../etc/passwd` чи symlink назовні дають `None`.
        """
        try:
            resolved = candidate.resolve()
        except (OSError, RuntimeError):  # RuntimeError: цикл символічних посилань
            return None
        try:
            resolved.relative_to(self.repo_root)
        except ValueError:
            return None
        return resolved

    def relative_path(self, resolved: Path) -> str:
        """Шлях відносно `repo_root` зі слешами `/` (однаковий на всіх платформах)."""
        return resolved.relative_to(self.repo_root).as_posix()

    # --- читання ---

    def read(self, path: Path) -> ReadOutcome:
        """Вміст файлу; з диска лише при першому запиті за нормалізованим шляхом.

        Не кидає `OSError`: збій повертається як `FileReadError`, а пропуск як `FileSkipped`.
        Збої кешуються так само, як вміст: кожен модуль отримає ту саму відповідь.
        """
        resolved = self.resolve(path)
        if resolved is None:
            return FileSkipped(relative_path=path.as_posix(), reason="outside the repository")

        cached = self._reads.get(resolved)
        if cached is not None:
            return cached

        outcome = self._load(resolved)
        self._remember(resolved, outcome)
        return outcome

    def _load(self, resolved: Path) -> ReadOutcome:
        relative = self.relative_path(resolved)
        try:
            reason = skip_reason(resolved, self.max_file_size_bytes)
            if reason is not None:
                logger.debug("skip %s: %s", relative, reason)
                return FileSkipped(relative_path=relative, reason=reason)
            self.disk_reads += 1
            data = resolved.read_bytes()
        except OSError as exc:
            logger.debug("cannot read %s: %s", relative, exc)
            return FileReadError(relative_path=relative, message=exc.strerror or type(exc).__name__)

        if looks_binary(data):
            logger.debug("skip %s: binary content", relative)
            return FileSkipped(relative_path=relative, reason="binary content")
        return FileContent(relative_path=relative, data=data, sha256=hashlib.sha256(data).hexdigest())

    def _remember(self, resolved: Path, outcome: ReadOutcome) -> None:
        """Запам'ятовує результат читання; вміст понад `max_cached_bytes` не зберігається."""
        if isinstance(outcome, FileContent):
            if self._cached_bytes + len(outcome.data) > self.max_cached_bytes:
                return
            self._cached_bytes += len(outcome.data)
        self._reads[resolved] = outcome

    def skipped_files(self) -> tuple[FileSkipped, ...]:
        """Наявні файли, вміст яких не перевірено (завеликі, бінарні), за шляхом."""
        skipped = [
            outcome
            for outcome in self._reads.values()
            if isinstance(outcome, FileSkipped) and outcome.reason != NOT_A_FILE
        ]
        return tuple(sorted(skipped, key=lambda item: item.relative_path))

    # --- кеш результатів сканування ---

    def scan(self, module_name: str, content: FileContent, scanner: Scanner) -> ScanResult:
        """Знахідки для файлу. Однаковий вміст у межах одного модуля скануються один раз.

        При збігу `(module_name, sha256)` знахідки беруться з кешу, а `file_path`
        підставляється для поточного файлу.
        """
        key = (module_name, content.sha256)
        cached = self._scans.get(key)
        if cached is not None:
            retargeted = tuple(replace(finding, file_path=Path(content.relative_path)) for finding in cached)
            return ScanResult(findings=retargeted, from_cache=True)

        findings = scanner(content.relative_path, content.text())
        self._scans[key] = findings
        return ScanResult(findings=findings, from_cache=False)


def ignored_dirs_for(context: RunContext, ignored_dirs: frozenset[str]) -> frozenset[str]:
    """Папки, які ігнорує цей прогін: для явних файлів і коміту без `COMMITTABLE_DIRS`."""
    if context.target_files or context.mode == PRE_COMMIT_MODE:
        return ignored_dirs - COMMITTABLE_DIRS
    return ignored_dirs


def get_scan_session(context: RunContext) -> ScanSession:
    """Спільна сесія з `context.options` або, якщо її там немає, нова приватна.

    Чужа сесія (для іншого `repo_root`) не підходить: вона перевіряла б шляхи за хибним коренем.
    """
    root = context.repo_path.resolve()
    shared = context.options.get(SESSION_OPTION)
    if isinstance(shared, ScanSession) and shared.repo_root == root:
        return shared
    return ScanSession(repo_root=root)