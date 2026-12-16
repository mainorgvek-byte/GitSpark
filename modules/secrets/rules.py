"""Правила пошуку секретів у тексті файлу.

Чиста логіка без I/O: на вхід іде вже прочитаний текст і назва файлу (рядок),
на виході кортеж `Finding`. `pathlib.Path` тут лише будує `Finding.file_path`
(файлова система не читається).

Шари перевірки (від найточнішого до найслабшого):
    1. PEM-ключі та відомі префікси токенів     -> SEC001..SEC009 (ERROR)
    2. Присвоєння з чутливими іменами            -> SEC010 (ERROR)
    3. Ентропія Шеннона для довгих літералів     -> SEC020 (WARNING)
Потім дублікати прибираються, а зміщення символів перетворюються на номери
рядків (індекс початків рядків + бінарний пошук).

Секрет у повідомленнях ніколи не друкується повністю, лише маска.
"""

import math
import re
import string
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from GitSpark.core.ModuleContracts import Finding, Severity

# ---------------------------------------------------------------------------
# Налаштування: пороги й списки, які зручно міняти під себе
# ---------------------------------------------------------------------------

# Присвоєння: значення коротше за це ігнорується.
MIN_VALUE_LENGTH = 8

# Ентропія: розглядаємо лише довгі літерали й високу «випадковість».
# Ентропія за частотами не перевищує log2(довжина), тому короткі рядки
# майже ніколи не набирають високого значення: поріг має йти разом з довжиною.
ENTROPY_MIN_LENGTH = 32
ENTROPY_THRESHOLD = 4.3  # біт на символ; hex-рядки (хеші) ніколи не доходять до 4.0

# Маскування: значення коротші за MASK_MIN_LENGTH ховаються повністю,
# довші показують лише MASK_VISIBLE символів на початку й в кінці.
MASK_MIN_LENGTH = 16  # при 2+2 видимих символах відкрито не більше чверті значення
MASK_VISIBLE = 2

# Імена, за якими шукаємо присвоєння (це шматки регулярного виразу).
# Ім'я має ЗАКІНЧУВАТИСЯ на ці слова: `db_password` спрацює, `password_hash` ні.
SENSITIVE_NAMES: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "secret[_-]?key",
    "token",
    "api[_-]?key",
    "apikey",
    "access[_-]?key",
    "private[_-]?key",
    "client[_-]?secret",
)

# Підрядки, за якими значення вважається заглушкою (порівнюємо в нижньому регістрі).
PLACEHOLDER_MARKERS: tuple[str, ...] = (
    "changeme",
    "change_me",
    "change-me",
    "example",
    "dummy",
    "placeholder",
    "sample",
    "test",
    "todo",
    "fixme",
    "redacted",
    "xxxx",
)

# Значення, які вважаються заглушкою, лише якщо збігаються повністю.
WEAK_LITERALS: frozenset[str] = frozenset(
    {"password", "passwd", "secret", "token", "none", "null", "nil", "true", "false", "undefined"}
)

# Значення з таких початків це посилання на змінну або шаблон, а не секрет.
TEMPLATE_PREFIXES: tuple[str, ...] = ("$", "{{", "<", "%(")

SUGGESTION = "Remove the secret from the code, store it in an environment variable or a secret manager, and rotate it."

# ---------------------------------------------------------------------------
# Структури
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Hit:
    """Знахідка до перетворення на `Finding`: ще зі зміщенням замість номера рядка."""

    rule_id: str
    severity: Severity
    message: str
    offset: int  # зміщення початку секрету в тексті (0-based)


@dataclass(frozen=True)
class TokenSignature:
    """Правило для токена з відомим префіксом."""

    rule_id: str
    title: str
    pattern: re.Pattern[str]


TOKEN_SIGNATURES: tuple[TokenSignature, ...] = (
    TokenSignature("SEC002", "AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    TokenSignature("SEC003", "GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    TokenSignature("SEC004", "GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    TokenSignature("SEC005", "GitLab access token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}")),
    TokenSignature("SEC006", "Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}")),
    TokenSignature("SEC007", "Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}")),
    TokenSignature("SEC008", "Stripe live secret key", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}\b")),
    TokenSignature("SEC009", "API key with 'sk-' prefix", re.compile(r"\bsk-[A-Za-z0-9_\-]{32,}")),
)

_PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")

# ім'я  [лапка]  : або =  (але не ==)  значення в "..." або '...' або без лапок.
# Пробіли лише `[ \t]`, щоб значення не підтягувалось з наступного рядка.
_ASSIGNMENT_RE = re.compile(
    r"(?P<name>" + "|".join(SENSITIVE_NAMES) + r")"
    r"""["']?[ \t]*(?::|=)(?!=)[ \t]*"""
    r"""(?:"(?P<dq>[^"\r\n]*)"|'(?P<sq>[^'\r\n]*)'|(?P<bare>[^\s"'#;,]+))""",
    re.IGNORECASE,
)

# Літерал у лапках з «токеноподібних» символів (base64 / base64url / hex).
_TOKEN_LITERAL_RE = re.compile(r"""["'](?P<value>[A-Za-z0-9+/=_\-]+)["']""")

_YOUR_HERE_RE = re.compile(r"your[\w\- ]*here")  # your_api_key_here, YOUR-TOKEN-HERE
_IDENTIFIER_CHARS = frozenset(string.ascii_letters + string.digits + "_.-")

# ---------------------------------------------------------------------------
# Індекс рядків і бінарний пошук
# ---------------------------------------------------------------------------


def build_line_starts(text: str) -> tuple[int, ...]:
    """Зміщення початку кожного рядка: перший рядок починається з 0."""
    starts = [0]
    for index, char in enumerate(text):
        if char == "\n":
            starts.append(index + 1)
    return tuple(starts)


def line_number(line_starts: tuple[int, ...], offset: int) -> int:
    """1-based номер рядка за зміщенням символу (бінарний пошук, O(log n))."""
    return bisect_right(line_starts, offset)


# ---------------------------------------------------------------------------
# Фільтр заглушок: кожна функція відповідає за один вид пустушок
# ---------------------------------------------------------------------------


def is_empty_or_primitive(value: str) -> bool:
    """Порожнє значення або не більше двох різних символів (`********`, `00000000`)."""
    stripped = value.strip()
    return not stripped or len(set(stripped)) <= 2


def has_placeholder_marker(value: str) -> bool:
    """Містить `changeme`, `example`, `test`, `your_..._here` тощо."""
    lowered = value.lower()
    if any(marker in lowered for marker in PLACEHOLDER_MARKERS):
        return True
    return _YOUR_HERE_RE.search(lowered) is not None


def is_weak_literal(value: str) -> bool:
    """Значення це лише слово на кшталт `password` чи `null`."""
    return value.strip().lower() in WEAK_LITERALS


def is_template_reference(value: str) -> bool:
    """Посилання на змінну чи шаблон: `${VAR}`, `$VAR`, `{{ var }}`, `<token>`, `%(pw)s`."""
    return value.strip().startswith(TEMPLATE_PREFIXES)


def is_placeholder(value: str) -> bool:
    """True, якщо значення очевидно не є справжнім секретом."""
    return (
        is_empty_or_primitive(value)
        or has_placeholder_marker(value)
        or is_weak_literal(value)
        or is_template_reference(value)
    )


# ---------------------------------------------------------------------------
# Ентропія та маскування
# ---------------------------------------------------------------------------


def shannon_entropy(value: str) -> float:
    """Ентропія Шеннона в бітах на символ (0.0 для порожнього рядка)."""
    if not value:
        return 0.0
    total = len(value)
    entropy = 0.0
    for count in Counter(value).values():
        probability = count / total
        entropy -= probability * math.log2(probability)
    return entropy


def mask_secret(value: str) -> str:
    """Безпечний для виводу фрагмент: короткі значення ховаються повністю."""
    if len(value) < MASK_MIN_LENGTH:
        return "*" * 8
    return f"{value[:MASK_VISIBLE]}****{value[-MASK_VISIBLE:]}"


# ---------------------------------------------------------------------------
# Шар 1: сигнатури та чутливі присвоєння
# ---------------------------------------------------------------------------


def find_private_keys(text: str) -> list[Hit]:
    """PEM-заголовки приватних ключів. Збігається лише заголовок, не сам ключ."""
    return [
        Hit("SEC001", Severity.ERROR, "Private key block detected (value not shown)", match.start())
        for match in _PRIVATE_KEY_RE.finditer(text)
    ]


def find_token_signatures(text: str) -> list[Hit]:
    """Токени з відомими префіксами (див. `TOKEN_SIGNATURES`)."""
    hits: list[Hit] = []
    for signature in TOKEN_SIGNATURES:
        for match in signature.pattern.finditer(text):
            token = match.group()
            if is_placeholder(token):
                continue
            message = f"{signature.title} detected: {mask_secret(token)}"
            hits.append(Hit(signature.rule_id, Severity.ERROR, message, match.start()))
    return hits


def looks_like_literal(value: str) -> bool:
    """Чи схоже значення БЕЗ лапок на літерал, а не на змінну чи виклик.

    `config.db_password` або `os.getenv(` це код. `hunter2abc` чи `p@ss!word` це літерал:
    у ньому є цифра або символ поза `[A-Za-z0-9_.-]`.
    """
    if any(char in value for char in "()[]{}<>$"):
        return False
    return any(char.isdigit() for char in value) or any(char not in _IDENTIFIER_CHARS for char in value)


def _extract_value(match: re.Match[str]) -> tuple[str, int, bool]:
    """Повертає (значення, зміщення значення, чи було воно в лапках)."""
    for group in ("dq", "sq"):
        quoted_value: str | None = match.group(group)
        if quoted_value is not None:
            return quoted_value, match.start(group), True
    return match.group("bare"), match.start("bare"), False


def find_sensitive_assignments(text: str) -> list[Hit]:
    """Присвоєння на кшталт `password = "..."`, `api_key: ...`, `"token": "..."`, `SECRET=...`."""
    hits: list[Hit] = []
    for match in _ASSIGNMENT_RE.finditer(text):
        value, offset, quoted = _extract_value(match)
        if len(value) < MIN_VALUE_LENGTH or is_placeholder(value):
            continue
        if not quoted and not looks_like_literal(value):
            continue
        message = f"Hardcoded value assigned to '{match.group('name')}': {mask_secret(value)}"
        hits.append(Hit("SEC010", Severity.ERROR, message, offset))
    return hits


# ---------------------------------------------------------------------------
# Шар 2: ентропія
# ---------------------------------------------------------------------------


def _has_letters_and_digits(value: str) -> bool:
    return any(char.isalpha() for char in value) and any(char.isdigit() for char in value)


def find_high_entropy_strings(text: str) -> list[Hit]:
    """Довгі літерали в лапках із високою випадковістю (додатковий сигнал, WARNING)."""
    hits: list[Hit] = []
    for match in _TOKEN_LITERAL_RE.finditer(text):
        value = match.group("value")
        if len(value) < ENTROPY_MIN_LENGTH or not _has_letters_and_digits(value) or is_placeholder(value):
            continue
        entropy = shannon_entropy(value)
        if entropy <= ENTROPY_THRESHOLD:
            continue
        message = f"High-entropy string ({entropy:.1f} bits/char): {mask_secret(value)}"
        hits.append(Hit("SEC020", Severity.WARNING, message, match.start("value")))
    return hits


# ---------------------------------------------------------------------------
# Дедуплікація та збірка результату
# ---------------------------------------------------------------------------


def deduplicate(hits: list[Hit]) -> list[Hit]:
    """Лишає одну знахідку на місце (зміщення секрету); перемагає та, що йде раніше в списку."""
    seen: set[int] = set()
    unique: list[Hit] = []
    for hit in hits:
        if hit.offset not in seen:
            seen.add(hit.offset)
            unique.append(hit)
    return unique


def scan_text(file_path: str, text: str) -> tuple[Finding, ...]:
    """Шукає секрети в `text` і повертає знахідки в порядку появи в файлі.

    Порядок шарів у списку визначає, яке правило виграє при збігу місця:
    сигнатура токена > присвоєння > ентропія.
    """
    hits = [
        *find_private_keys(text),
        *find_token_signatures(text),
        *find_sensitive_assignments(text),
        *find_high_entropy_strings(text),
    ]
    line_starts = build_line_starts(text)
    path = Path(file_path)
    return tuple(
        Finding(
            rule_id=hit.rule_id,
            severity=hit.severity,
            message=hit.message,
            file_path=path,
            line=line_number(line_starts, hit.offset),
            suggestion=SUGGESTION,
        )
        for hit in sorted(deduplicate(hits), key=lambda hit: hit.offset)
    )
