"""Правила перевірки змінних оточення та конфігів.

Чиста логіка без I/O: на вхід іде вже прочитаний текст і шлях (рядок), на виході
`Finding`. `pathlib.Path` тут лише будує `Finding.file_path`.

Правила:
    ENV001  у файлі оточення немає активного ключа з шаблону (`.env.example` -> `.env`)
    ENV002  у шаблоні замість плейсхолдера лежить щось схоже на реальний секрет
    ENV003  у файлі оточення лишився плейсхолдер, слабке значення або порожній секрет
    ENV004  відкриті секрети чи небезпечні налаштування у конфіг-файлах

Принцип безпеки: значення змінних і секретів ніколи не потрапляють у повідомлення
чи дані, лише імена змінних. Пошук «випадкових» рядків за ентропією свідомо
залишено модулю `secrets`.

Усе рядково-орієнтоване: номер рядка дає `enumerate`.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from GitSpark.core.ModuleContracts import Finding, Severity

# ---------------------------------------------------------------------------
# Налаштування: імена, пороги й списки, які зручно міняти під себе
# ---------------------------------------------------------------------------

# `.env.example`, `.env.production.template` тощо: останній сегмент імені.
TEMPLATE_SUFFIXES: tuple[str, ...] = ("example", "template", "sample", "dist")

# Файл оточення з цим підрядком в імені вважається production (`.env.prod`, `.env.production`).
PRODUCTION_MARKER = "prod"

# Значення чутливої змінної в шаблоні, не коротше за це, вважається схожим на справжнє.
MIN_REAL_VALUE_LENGTH = 8

# Значення чутливого ключа в конфігу, коротше за це, не вважається секретом (`password: x`).
# Слабкі значення (`admin`, `root`) ловляться незалежно від довжини.
MIN_CONFIG_SECRET_LENGTH = 6

# Скільки символів ім'я ключа в конфігу може тягнутися ліворуч від ключового слова.
MAX_NAME_LENGTH = 60

# Ім'я змінної/ключа чутливе, якщо ЗАКІНЧУЄТЬСЯ на одне з цих слів
# (`DB_PASSWORD` так, `PASSWORD_FILE` чи `MAX_TOKENS` ні). Це шматки регулярного виразу.
SENSITIVE_KEYWORDS: tuple[str, ...] = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "secret[_-]?key",
    "token",
    "api[_-]?key",
    "access[_-]?key",
    "private[_-]?key",
    "encryption[_-]?key",
    "signing[_-]?key",
    "client[_-]?secret",
    "credentials?",
)

# Слабкі або «заводські» значення (порівнюємо в нижньому регістрі, `-` рахується як `_`).
# У шаблоні це допустимі приклади, у файлі оточення для чутливої змінної це проблема.
WEAK_VALUES: frozenset[str] = frozenset(
    {
        "password", "passwd", "pass", "pwd", "secret", "token", "admin", "root", "postgres",
        "mysql", "guest", "user", "test", "default", "qwerty", "123456", "12345678", "letmein",
        "welcome", "changeit", "none", "null", "nil", "undefined", "example", "sample", "dummy",
        "placeholder",
    }
)  # fmt: skip

# Значення з таких початків це посилання на змінну чи шаблон, а не літерал.
REFERENCE_PREFIXES: tuple[str, ...] = ("$", "{{", "%(")

# У конфігу значення з таких початків це не літерал-секрет (YAML-теги й псевдоніми, структури, посилання).
CONFIG_SKIP_PREFIXES: tuple[str, ...] = ("!", "*", "&", "|", ">", "{", "[", "$", "%(")
# ...а такі значення це не секрет, а прапорці.
NON_SECRET_LITERALS: frozenset[str] = frozenset({"true", "false", "yes", "no", "on", "off", "null", "none", "~"})

# Рядки конфігу, що починаються так, є коментарями.
COMMENT_PREFIXES: tuple[str, ...] = ("#", ";", "//")

SUGGESTION_MISSING = "Add the variable with a real value to this file (use the template as a guide)."
SUGGESTION_TEMPLATE = "Put a placeholder such as changeme or <your-value> in the template, never a real value."
SUGGESTION_ENV = "Set a real value (or reference it as ${NAME}) and never keep placeholders in this file."
SUGGESTION_CONFIG_SECRET = "Move the value to an environment variable or a secret manager and reference it (for example ${NAME})."

# ---------------------------------------------------------------------------
# Типи файлів
# ---------------------------------------------------------------------------


class FileKind(StrEnum):
    """Для чого файл потрібен цьому модулю. Від типу залежать і правила, і серйозність."""

    TEMPLATE = "template"  # .env.example, .env.template, ...
    ENV = "env"  # .env, .env.local, ...
    PRODUCTION_ENV = "env_prod"  # .env.prod, .env.production, ...
    CONFIG = "config"  # config.yml, settings.json, docker-compose.yml, ...


# config.yml, config.production.json, settings.json, docker-compose.override.yml, application-dev.yml...
# Після слова-початку має йти `.`, `-` чи `_`, тому `composer.json` сюди не потрапляє.
_CONFIG_NAME_RE = re.compile(
    r"(?:config|settings|appsettings|application|docker-compose|compose)"
    r"(?:[._-][\w.-]*)?\.(?:ya?ml|json|properties|toml|ini)"
)


def normalize_path(file_path: str) -> str:
    """Шлях зі слешами `/` (на Windows сесія вже дає такі, але рядок можуть передати й напряму)."""
    return file_path.replace("\\", "/")


def file_name(file_path: str) -> str:
    """Остання частина шляху."""
    return normalize_path(file_path).rsplit("/", 1)[-1]


def is_template_name(name: str) -> bool:
    """`.env.example`, `.env.production.template`: ім'я `.env.*` із суфіксом шаблону."""
    lowered = name.lower()
    return lowered.startswith(".env.") and lowered.rsplit(".", 1)[-1] in TEMPLATE_SUFFIXES


def is_env_name(name: str) -> bool:
    """`.env` або `.env.*`, крім шаблонів."""
    lowered = name.lower()
    return lowered == ".env" or (lowered.startswith(".env.") and not is_template_name(name))


def classify_file(file_path: str) -> FileKind | None:
    """Тип файлу за іменем або `None`, якщо файл цьому модулю не цікавий."""
    name = file_name(file_path)
    if is_template_name(name):
        return FileKind.TEMPLATE
    if is_env_name(name):
        return FileKind.PRODUCTION_ENV if PRODUCTION_MARKER in name.lower() else FileKind.ENV
    if _CONFIG_NAME_RE.fullmatch(name.lower()):
        return FileKind.CONFIG
    return None


def template_target(file_path: str) -> str | None:
    """Шлях файлу оточення, для якого створено шаблон: `a/.env.example` -> `a/.env`."""
    normalized = normalize_path(file_path)
    head, separator, name = normalized.rpartition("/")
    if not is_template_name(name):
        return None
    return f"{head}{separator}{name[: name.rfind('.')]}"


# ---------------------------------------------------------------------------
# Розбір .env
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EnvEntry:
    """Один рядок виду `NAME=value` (активний або закоментований).

    Значення живе лише в пам'яті під час перевірки: у звіти воно не потрапляє.
    """

    name: str
    value: str
    line: int  # 1-based
    commented: bool


_ENTRY_RE = re.compile(r"(?:export[ \t]+)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*(?P<raw>.*)")
_INLINE_COMMENT_RE = re.compile(r"\s+#")


def parse_value(raw: str) -> str:
    """Значення без лапок і без коментаря в кінці рядка."""
    raw = raw.strip()
    if raw.startswith("#"):
        return ""
    if raw[:1] in ("'", '"'):
        end = raw.find(raw[0], 1)
        return raw[1:end] if end != -1 else raw[1:]
    return _INLINE_COMMENT_RE.split(raw, maxsplit=1)[0].strip()


def parse_env_text(text: str) -> list[EnvEntry]:
    """Усі рядки `NAME=value` та `# NAME=value`; решта (порожні рядки, текст коментарів) ігнорується."""
    entries: list[EnvEntry] = []
    for number, line in enumerate(text.split("\n"), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        commented = stripped.startswith("#")
        body = stripped.lstrip("#").strip() if commented else stripped
        match = _ENTRY_RE.fullmatch(body)
        if match is None:
            continue
        entries.append(
            EnvEntry(name=match.group("name"), value=parse_value(match.group("raw")), line=number, commented=commented)
        )
    return entries


def active_names(entries: Sequence[EnvEntry]) -> frozenset[str]:
    """Імена змінних, які реально задані (незакоментовані)."""
    return frozenset(entry.name for entry in entries if not entry.commented)


# ---------------------------------------------------------------------------
# Предикати для значень
# ---------------------------------------------------------------------------

_SENSITIVE_NAME_RE = re.compile("(?:" + "|".join(SENSITIVE_KEYWORDS) + ")$", re.IGNORECASE)
_CLEAR_PLACEHOLDER_RE = re.compile(
    r"change[_ -]?me|replace[_ -]?me|fix[_ -]?me|placeholder"
    r"|(?:^|[^a-z0-9])(?:todo|tbd|x{3,})(?:[^a-z0-9]|$)"
    r"|^your[_ -]",
    re.IGNORECASE,
)


def is_sensitive_name(name: str) -> bool:
    """Чи закінчується ім'я на `password`, `secret`, `token`, `api_key` тощо."""
    return _SENSITIVE_NAME_RE.search(name) is not None


def is_reference(value: str) -> bool:
    """Посилання на іншу змінну чи шаблон: `${DB_PASSWORD}`, `$PASSWORD`, `{{ vault }}`."""
    return value.strip().startswith(REFERENCE_PREFIXES)


def is_clear_placeholder(value: str) -> bool:
    """Явна заглушка: `changeme`, `your_..._here`, `<token>`, `REPLACE_ME`, `TODO`, `xxx`, `****`."""
    stripped = value.strip()
    if not stripped:
        return False
    if stripped.startswith("<") and stripped.endswith(">"):
        return True
    if stripped.startswith("[") and stripped.endswith("]"):
        return True
    if len(stripped) >= 3 and len(set(stripped)) == 1:  # `****`, `...`, `000`
        return True
    return _CLEAR_PLACEHOLDER_RE.search(stripped) is not None


def is_weak_value(value: str) -> bool:
    """Слабке «заводське» значення: `password`, `admin`, `123456`..."""
    return value.strip().lower().replace("-", "_") in WEAK_VALUES


def is_safe_example_value(value: str) -> bool:
    """Допустиме значення для шаблону: порожнє, посилання, заглушка чи очевидний приклад."""
    return not value.strip() or is_reference(value) or is_clear_placeholder(value) or is_weak_value(value)


def url_password(value: str) -> str | None:
    """Пароль із `scheme://user:password@host/...` або `None`. Лінійний пошук без регулярок."""
    index = value.find("://")
    if index == -1:
        return None
    rest = value[index + 3 :]
    at = rest.find("@")
    if at == -1:
        return None
    user_info = rest[:at]
    if "/" in user_info:  # `@` належить шляху, а не адресі з обліковими даними
        return None
    _, separator, password = user_info.partition(":")
    return password if separator and password else None


# ---------------------------------------------------------------------------
# Знахідка до перетворення на `Finding`
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Hit:
    """Знахідка з номером рядка; `Finding` збирається в `scan_text`."""

    rule_id: str
    severity: Severity
    message: str
    line: int
    suggestion: str


# ---------------------------------------------------------------------------
# ENV002: шаблон містить схоже на справжнє значення
# ---------------------------------------------------------------------------


def check_template(entries: Sequence[EnvEntry]) -> list[Hit]:
    """Активні рядки шаблону, де замість заглушки лежить схоже на реальний секрет."""
    hits: list[Hit] = []
    for entry in entries:
        if entry.commented or is_safe_example_value(entry.value):
            continue
        password = url_password(entry.value)
        if password is not None and not is_safe_example_value(password):
            message = f"Template value of '{entry.name}' contains a real-looking password inside a URL"
        elif is_sensitive_name(entry.name) and len(entry.value) >= MIN_REAL_VALUE_LENGTH:
            message = f"Template value of '{entry.name}' looks like a real secret instead of a placeholder"
        else:
            continue
        hits.append(Hit("ENV002", Severity.ERROR, message, entry.line, SUGGESTION_TEMPLATE))
    return hits


# ---------------------------------------------------------------------------
# ENV003: файл оточення з плейсхолдером, слабким значенням чи порожнім секретом
# ---------------------------------------------------------------------------


def check_env_file(entries: Sequence[EnvEntry], production: bool) -> list[Hit]:
    """Заглушки скрізь; порожні й слабкі значення лише для чутливих змінних.

    У production-файлах це ERROR, в інших WARNING. Посилання `${VAR}` пропускаються.
    """
    severity = Severity.ERROR if production else Severity.WARNING
    hits: list[Hit] = []
    for entry in entries:
        if entry.commented or is_reference(entry.value):
            continue
        sensitive = is_sensitive_name(entry.name)
        if not entry.value.strip():
            if not sensitive:
                continue
            message = f"Sensitive variable '{entry.name}' is empty"
        elif is_clear_placeholder(entry.value):
            message = f"Variable '{entry.name}' still has a placeholder value"
        elif sensitive and is_weak_value(entry.value):
            message = f"Sensitive variable '{entry.name}' uses a weak default value"
        else:
            continue
        hits.append(Hit("ENV003", severity, message, entry.line, SUGGESTION_ENV))
    return hits


# ---------------------------------------------------------------------------
# ENV001: ключ із шаблону відсутній у файлі оточення (потрібні два файли)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MissingKey:
    """Ключ, який є в шаблоні, але не заданий у файлі оточення."""

    name: str
    template: str  # шлях шаблону, де ключ описано
    commented_line: int | None  # рядок `# NAME=...` у файлі оточення, якщо він там є


def find_missing_keys(templates: Sequence[tuple[str, str]], env_text: str) -> tuple[MissingKey, ...]:
    """Ключі шаблонів (шлях, текст), яких немає серед активних рядків `env_text`.

    Вимагаються лише активні ключі шаблону. Закоментований `# NAME=...` у файлі
    оточення ключ не задає. Якщо ключ описано в кількох шаблонах, береться перший.
    """
    env_entries = parse_env_text(env_text)
    present = active_names(env_entries)
    commented_lines: dict[str, int] = {}
    for entry in env_entries:
        if entry.commented:
            commented_lines.setdefault(entry.name, entry.line)

    required: dict[str, str] = {}
    for template_path, template_text in templates:
        for entry in parse_env_text(template_text):
            if not entry.commented:
                required.setdefault(entry.name, template_path)

    return tuple(
        MissingKey(name=name, template=template, commented_line=commented_lines.get(name))
        for name, template in sorted(required.items())
        if name not in present
    )


def missing_key_finding(env_path: str, missing: MissingKey) -> Finding:
    """`Finding` ENV001 для файлу оточення. Без закоментованого рядка `line` дорівнює `None`."""
    if missing.commented_line is None:
        message = f"Variable '{missing.name}' from template '{missing.template}' has no active value in this file"
    else:
        message = (
            f"Variable '{missing.name}' from template '{missing.template}' "
            "is only present as a commented-out line in this file"
        )
    return Finding(
        rule_id="ENV001",
        severity=Severity.WARNING,
        message=message,
        file_path=Path(normalize_path(env_path)),
        line=missing.commented_line,
        suggestion=SUGGESTION_MISSING,
    )


# ---------------------------------------------------------------------------
# ENV004: конфіг-файли
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ConfigRule:
    """Небезпечне налаштування: один рядок конфігу, фіксоване повідомлення."""

    severity: Severity
    message: str
    suggestion: str
    pattern: re.Pattern[str]


def _setting_pattern(keys: str, values: str) -> re.Pattern[str]:
    """Рядок `ключ: значення`, `ключ=значення`, `"ключ": значення` чи елемент списку `- ключ=значення`."""
    return re.compile(
        r"""^[ \t]*(?:-[ \t]+)?["']?(?:""" + keys + r""")["']?[ \t]*[:=][ \t]*\[?[ \t]*["']?(?:""" + values
        + r""")["']?[ \t]*\]?[ \t]*,?[ \t]*(?:#.*)?$""",
        re.IGNORECASE,
    )


CONFIG_RULES: tuple[ConfigRule, ...] = (
    ConfigRule(
        Severity.WARNING,
        "Debug mode is enabled in a config file",
        "Turn debug off for anything that is not local development.",
        _setting_pattern(r"debug|app_debug|flask_debug|django_debug", r"true|1|yes|on"),
    ),
    ConfigRule(
        Severity.WARNING,
        "Container runs in privileged mode",
        "Drop privileged mode and add only the capabilities the container really needs.",
        _setting_pattern("privileged", "true"),
    ),
    ConfigRule(
        Severity.WARNING,
        "Container uses the host network",
        "Use a dedicated network and publish only the ports you need.",
        _setting_pattern("network_mode", "host"),
    ),
    ConfigRule(
        Severity.WARNING,
        "Docker socket is exposed to a container (it gives full control of the host)",
        "Avoid mounting the Docker socket, or use a restricted socket proxy.",
        re.compile(r"/var/run/docker\.sock"),
    ),
    ConfigRule(
        Severity.WARNING,
        "TLS/SSL certificate checks are turned off in a config file",
        "Keep certificate verification on; trust a custom CA bundle instead.",
        _setting_pattern(
            r"verify_ssl|ssl_verify|verify_tls|tls_verify|verify_certs?|ssl_verify_peer|check_hostname"
            r"|use_ssl|use_tls|ssl|tls",
            r"false|0|no|off",
        ),
    ),
    ConfigRule(
        Severity.WARNING,
        "TLS verification is skipped in a config file",
        "Keep certificate verification on; trust a custom CA bundle instead.",
        _setting_pattern(r"insecure_skip_verify|skip_tls_verify|skip_ssl_verify|insecure_ssl", r"true|1|yes|on"),
    ),
    ConfigRule(
        Severity.WARNING,
        "CORS allows requests from every origin",
        "List the trusted origins explicitly instead of '*'.",
        _setting_pattern(r"allow_?origins?|allowed_?origins?|cors_?origins?|cors_allowed_origins?", r"\*"),
    ),
)

# `ключове_слово  [лапка]  : або =  значення`. Без префіксу перед словом: це тримає пошук лінійним.
_CONFIG_SECRET_RE = re.compile(
    r"(?P<keyword>" + "|".join(SENSITIVE_KEYWORDS) + r""")["']?[ \t]*[:=](?!=)[ \t]*"""
    r"""(?P<value>"[^"]*"|'[^']*'|[^\s#,]+)""",
    re.IGNORECASE,
)


def key_name(line: str, keyword_start: int, keyword_end: int) -> str:
    """Повне ім'я ключа: ключове слово разом із символами ліворуч (`POSTGRES_PASSWORD`)."""
    start = keyword_start
    while (
        start > 0
        and keyword_start - start < MAX_NAME_LENGTH
        and (line[start - 1].isalnum() or line[start - 1] in "_.-")
    ):
        start -= 1
    return line[start:keyword_end]


def is_config_secret_literal(value: str) -> bool:
    """Чи схоже значення з конфігу на вписаний секрет, а не на посилання, прапорець чи заглушку."""
    if not value or value.startswith(CONFIG_SKIP_PREFIXES) or value.lower() in NON_SECRET_LITERALS:
        return False
    return not is_clear_placeholder(value)


def check_config_secrets(number: int, line: str) -> list[Hit]:
    """Чутливі ключі з вписаним значенням у одному рядку конфігу."""
    hits: list[Hit] = []
    for match in _CONFIG_SECRET_RE.finditer(line):
        value = match.group("value").strip("\"'")
        if not is_config_secret_literal(value):
            continue
        name = key_name(line, match.start("keyword"), match.end("keyword"))
        if is_weak_value(value):
            severity = Severity.WARNING
            message = f"Hardcoded weak value for sensitive key '{name}' in a config file"
        elif len(value) >= MIN_CONFIG_SECRET_LENGTH:
            severity = Severity.ERROR
            message = f"Plaintext value for sensitive key '{name}' in a config file"
        else:
            continue
        hits.append(Hit("ENV004", severity, message, number, SUGGESTION_CONFIG_SECRET))
    return hits


def check_config(text: str) -> list[Hit]:
    """Вписані секрети та небезпечні налаштування. Рядки-коментарі пропускаються."""
    hits: list[Hit] = []
    for number, line in enumerate(text.split("\n"), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(COMMENT_PREFIXES):
            continue
        hits.extend(check_config_secrets(number, line))
        for rule in CONFIG_RULES:
            if rule.pattern.search(line) is not None:
                hits.append(Hit("ENV004", rule.severity, rule.message, number, rule.suggestion))
    return hits


# ---------------------------------------------------------------------------
# Нормалізація та збірка результату
# ---------------------------------------------------------------------------


def normalize_hits(hits: list[Hit]) -> list[Hit]:
    """Сортує за рядком і прибирає дублікати (те саме правило, рядок і повідомлення)."""
    seen: set[tuple[str, int, str]] = set()
    unique: list[Hit] = []
    for hit in sorted(hits, key=lambda item: item.line):
        key = (hit.rule_id, hit.line, hit.message)
        if key not in seen:
            seen.add(key)
            unique.append(hit)
    return unique


def scan_text(file_path: str, text: str) -> tuple[Finding, ...]:
    """Перевіряє один файл правилами ENV002 / ENV003 / ENV004 залежно від його типу.

    ENV001 тут немає: йому потрібні два файли (див. `find_missing_keys`).
    Для файлів, які модуль не цікавлять, повертає порожній кортеж.
    """
    normalized = normalize_path(file_path)
    kind = classify_file(normalized)
    if kind is None:
        return ()

    if kind is FileKind.CONFIG:
        hits = check_config(text)
    elif kind is FileKind.TEMPLATE:
        hits = check_template(parse_env_text(text))
    else:
        hits = check_env_file(parse_env_text(text), production=kind is FileKind.PRODUCTION_ENV)

    path = Path(normalized)
    return tuple(
        Finding(
            rule_id=hit.rule_id,
            severity=hit.severity,
            message=hit.message,
            file_path=path,
            line=hit.line,
            suggestion=hit.suggestion,
        )
        for hit in normalize_hits(hits)
    )