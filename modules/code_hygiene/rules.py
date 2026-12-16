"""Правила гігієни коду: небезпечні конструкції, ризиковані з'єднання, слабка криптографія.

Чиста логіка без I/O: на вхід іде вже прочитаний текст і назва файлу (рядок),
на виході кортеж `Finding`. `pathlib.Path` тут лише будує `Finding.file_path`.

Правила (ідентифікатори групуються за темою):
    HYG001-HYG005  небезпечні виклики: eval, exec, pickle, yaml без SafeLoader, shell=True
    HYG010-HYG013  БД-URL із паролем, вимкнений TLS/SSL, слабкі хеші
    HYG020         згадки чутливих файлів (.env, id_rsa, дампи) у Dockerfile / git / .gitignore
    HYG030         небезпечні джерела залежностей (http-індекс, trusted-host, локальні шляхи)

Знахідки мають зміщення символу; у кінці вони сортуються, дублікати
прибираються, а зміщення перетворюються на номери рядків (бінарний пошук).
Секрети в повідомленнях не друкуються (для БД-URL лише схема й хост).
"""

import re
from bisect import bisect_right
from dataclasses import dataclass
from pathlib import Path

from GitSpark.core.ModuleContracts import Finding, Severity

# ---------------------------------------------------------------------------
# Налаштування: пороги й списки, які зручно міняти під себе
# ---------------------------------------------------------------------------

# Скільки символів після `(` вважати аргументами виклику (захист від розбалансованих дужок).
MAX_CALL_LENGTH = 400

# Скільки символів по обидва боки від збігу (у межах рядка) враховувати як контекст:
# для пошуку коментаря та слів навколо md5/sha1. Обмеження тримає швидкість на гігантських рядках.
MAX_CONTEXT_CHARS = 200

# БД-URL з такими хостами це локальна розробка: знахідка стає WARNING замість ERROR.
LOCAL_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})

# Пароль у БД-URL вважається заглушкою, якщо: збігається зі словом, починається
# з маркера шаблону, містить підрядок-маркер або складається з одного символу (`****`).
DSN_PLACEHOLDER_WORDS: frozenset[str] = frozenset(
    {"pass", "password", "passwd", "pwd", "secret", "changeme", "change_me", "xxx", "xxxx"}
)
DSN_PLACEHOLDER_PREFIXES: tuple[str, ...] = ("<", "{", "$", "%", "[")
DSN_PLACEHOLDER_MARKERS: tuple[str, ...] = ("example", "changeme", "placeholder", "your", "dummy")

# Слабкий хеш (md5/sha1) тривожить лише поруч із цими словами (той самий рядок і аргументи виклику)...
HASH_CONTEXT_RE = re.compile(r"password|passwd|pwd|token|secret|signature|api_?key|credential", re.IGNORECASE)
# ...і не тривожить, якщо поруч є явний маркер некритичного використання.
HASH_SAFE_MARKER_RE = re.compile(r"usedforsecurity\s*=\s*False|nosec|checksum|etag", re.IGNORECASE)

# ---------------------------------------------------------------------------
# Структури
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Hit:
    """Знахідка до перетворення на `Finding`: ще зі зміщенням замість номера рядка."""

    rule_id: str
    severity: Severity
    message: str
    offset: int  # зміщення початку проблемного місця в тексті (0-based)
    suggestion: str


@dataclass(frozen=True)
class PatternRule:
    """Просте правило: один регулярний вираз, один рядок коду, фіксоване повідомлення."""

    rule_id: str
    severity: Severity
    message: str
    suggestion: str
    pattern: re.Pattern[str]
    skip_comments: bool = True  # пропускати збіги в закоментованому коді


# Чутливі файли (рядок-шматок регулярного виразу). Публічні варіанти не чіпаємо:
# `.env.example`, `id_rsa.pub`, сертифікати `ca.pem`.
_SENSITIVE_FILE = (
    r"(?:\.env(?:\.(?!(?:example|sample|template|dist)\b)[\w-]+)?"  # .env, .env.production
    r"|id_(?:rsa|dsa|ecdsa|ed25519)"  # приватні SSH-ключі
    r"|[\w.-]{1,100}\.(?:key|p12|pfx|jks)"  # сховища ключів
    r"|[\w.-]{0,100}(?:priv|key)[\w.-]{0,100}\.pem"  # *.pem лише з key/priv у назві
    r"|\.pgpass|\.netrc|\.htpasswd"
    r"|[\w.-]{0,100}(?:dump|backup)[\w.-]{0,100}\.(?:sql|bak))"  # дампи й бекапи БД
    r"(?![\w-]|\.\w)"
)
_FLAGS_LINES = re.MULTILINE | re.IGNORECASE

PATTERN_RULES: tuple[PatternRule, ...] = (
    # --- небезпечні виклики -------------------------------------------------
    # `(?<![\w.])` відсікає `model.eval()`, `re.exec()`, `literal_eval(`; `(?<!def )` відсікає визначення методу.
    PatternRule(
        "HYG001",
        Severity.ERROR,
        "Use of eval executes arbitrary code",
        "Use ast.literal_eval for literals or parse the input explicitly.",
        re.compile(r"(?<![\w.])(?<!def )eval\("),
    ),
    PatternRule(
        "HYG002",
        Severity.ERROR,
        "Use of exec executes arbitrary code",
        "Avoid dynamic code execution: call functions explicitly.",
        re.compile(r"(?<![\w.])(?<!def )exec\("),
    ),
    PatternRule(
        "HYG003",
        Severity.ERROR,
        "Deserializing with pickle can execute arbitrary code",
        "Use a safe format such as JSON, or load pickles only from sources you fully trust.",
        re.compile(r"\b(?:_pickle|cPickle|pickle|dill)\.loads?\("),
    ),
    # --- вимкнений TLS / SSL ------------------------------------------------
    PatternRule(
        "HYG011",
        Severity.ERROR,
        "TLS certificate or hostname verification is disabled",
        "Keep verification on; trust a custom CA bundle instead of disabling checks.",
        re.compile(
            r"\bverify\s*=\s*False\b|\bcheck_hostname\s*=\s*False\b"
            r"|\bssl\.CERT_NONE\b|\b_create_unverified_context\b"
        ),
    ),
    PatternRule(
        "HYG011",
        Severity.ERROR,
        "TLS certificate verification is disabled (Node.js)",
        "Keep verification on; trust a custom CA bundle instead of disabling checks.",
        re.compile(r"\brejectUnauthorized\s*[:=]\s*false\b|\bNODE_TLS_REJECT_UNAUTHORIZED[\"']?\s*[:=]\s*[\"']?0\b"),
    ),
    PatternRule(
        "HYG012",
        Severity.WARNING,
        "Database connection with SSL disabled (sslmode=disable)",
        "Use sslmode=require (or verify-full) for any non-local database.",
        re.compile(r"\bsslmode\s*[=:]\s*[\"']?disable\b"),
    ),
    # --- чутливі файли: згадки, які їх публікують ---------------------------
    PatternRule(
        "HYG020",
        Severity.ERROR,
        "Dockerfile copies a sensitive file into the image",
        "Do not bake secrets into the image: pass them at runtime or use build secrets.",
        re.compile(r"^[ \t]*(?:COPY|ADD)\b[^\n]*(?<![\w-])" + _SENSITIVE_FILE, _FLAGS_LINES),
        skip_comments=False,
    ),
    PatternRule(
        "HYG020",
        Severity.WARNING,
        "git add of a sensitive file",
        "Do not commit this file: add it to .gitignore and keep a template such as .env.example.",
        re.compile(r"\bgit[ \t]+add\b[^\n]*(?<![\w-])" + _SENSITIVE_FILE, _FLAGS_LINES),
    ),
    PatternRule(
        "HYG020",
        Severity.WARNING,
        ".gitignore negation re-includes a sensitive file",
        "Keep sensitive files ignored and commit only a template version.",
        re.compile(r"^![ \t]*" + _SENSITIVE_FILE, _FLAGS_LINES),
        skip_comments=False,
    ),
    # --- джерела залежностей ------------------------------------------------
    PatternRule(
        "HYG030",
        Severity.ERROR,
        "Package index is used over plain HTTP",
        "Use an https:// package index.",
        re.compile(
            r"(?:--index-url|--extra-index-url|--find-links|\bindex-url[ \t]*=)"
            r"[ \t=]*http://(?!localhost|127\.0\.0\.1)"
        ),
    ),
    PatternRule(
        "HYG030",
        Severity.WARNING,
        "pip --trusted-host disables TLS checks for that host",
        "Remove --trusted-host and fix the index certificate instead.",
        re.compile(r"--trusted-host\b"),
    ),
    PatternRule(
        "HYG030",
        Severity.ERROR,
        "VCS dependency is fetched over plain HTTP",
        "Use git+https:// or ssh.",
        re.compile(r"\bgit\+http://"),
    ),
    PatternRule(
        "HYG030",
        Severity.WARNING,
        "Dependency points to a path on a local machine",
        "Depend on a published package or a repository URL, not a path on your machine.",
        re.compile(r"(?:file:(?://)?|-e[ \t]+)(?:/home/|/Users/|/?[A-Za-z]:[\\/])"),
    ),
)

# Правила, яким потрібні аргументи виклику або контекст (див. функції `find_*` нижче).
_YAML_LOAD_RE = re.compile(r"\byaml\.(?P<kind>unsafe_load(?:_all)?|load(?:_all)?)\(")
_SUBPROCESS_RE = re.compile(r"\bsubprocess\.(?:run|call|check_call|check_output|Popen)\(")
_SHELL_TRUE_RE = re.compile(r"\bshell\s*=\s*True\b")
_WEAK_HASH_RE = re.compile(r"\b(?:hashlib\.)?(?P<algo>md5|sha1)\(")
_DB_URL_RE = re.compile(
    r"""\b(?P<scheme>(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver)(?:\+\w+)?)://"""
    r"""(?P<user>[^\s:/@'"]*):(?P<password>[^\s/@'"]+)@"""
    r"""(?P<host>\[[^\]]+\]|[^\s/:?#'"@]+)"""
)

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
# Допоміжні функції: рядок, коментар, аргументи виклику
# ---------------------------------------------------------------------------


def line_bounds(text: str, line_starts: tuple[int, ...], offset: int) -> tuple[int, int]:
    """Початок і кінець (без `\\n`) рядка, у якому лежить `offset` (через індекс рядків, O(log n))."""
    index = line_number(line_starts, offset) - 1
    start = line_starts[index]
    end = line_starts[index + 1] - 1 if index + 1 < len(line_starts) else len(text)
    return start, end


def is_commented_out(text: str, line_starts: tuple[int, ...], offset: int) -> bool:
    """Чи стоїть місце після `#` або в рядку-коментарі (`//`, `/*`, `*`).

    Груба евристика: `#` у рядковому літералі перед збігом теж зарахується до коментаря.
    Дивиться не далі `MAX_CONTEXT_CHARS` символів перед збігом.
    """
    start, _ = line_bounds(text, line_starts, offset)
    nearby = text[max(start, offset - MAX_CONTEXT_CHARS) : offset]
    line_head = text[start : min(offset, start + MAX_CONTEXT_CHARS)].lstrip()
    return "#" in nearby or line_head.startswith(("//", "/*", "*"))


def extract_call_arguments(text: str, open_paren: int) -> str:
    """Текст між дужками виклику; `open_paren` це зміщення `(`.

    Рахує вкладені дужки, але не розуміє рядкові літерали. Читає не більше
    `MAX_CALL_LENGTH` символів: якщо дужки не збалансувались, повертає те, що встигла.
    """
    depth = 0
    end = min(len(text), open_paren + MAX_CALL_LENGTH)
    for index in range(open_paren, end):
        char = text[index]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren + 1 : index]
    return text[open_paren + 1 : end]


# ---------------------------------------------------------------------------
# Правила з таблиці PATTERN_RULES
# ---------------------------------------------------------------------------


def find_pattern_matches(text: str, line_starts: tuple[int, ...]) -> list[Hit]:
    """Застосовує всі правила з `PATTERN_RULES`."""
    hits: list[Hit] = []
    for rule in PATTERN_RULES:
        for match in rule.pattern.finditer(text):
            if rule.skip_comments and is_commented_out(text, line_starts, match.start()):
                continue
            hits.append(Hit(rule.rule_id, rule.severity, rule.message, match.start(), rule.suggestion))
    return hits


# ---------------------------------------------------------------------------
# Правила, яким потрібні аргументи виклику або контекст
# ---------------------------------------------------------------------------


def find_unsafe_yaml(text: str, line_starts: tuple[int, ...]) -> list[Hit]:
    """HYG004: `yaml.unsafe_load` завжди; `yaml.load` якщо в аргументах немає `SafeLoader`.

    Файли з `ruamel` пропускаються для `yaml.load`: там цей виклик безпечний за замовчуванням.
    """
    uses_ruamel = "ruamel" in text
    hits: list[Hit] = []
    for match in _YAML_LOAD_RE.finditer(text):
        if is_commented_out(text, line_starts, match.start()):
            continue
        if not match.group("kind").startswith("unsafe"):
            if uses_ruamel or "SafeLoader" in extract_call_arguments(text, match.end() - 1):
                continue
            message = "yaml.load without SafeLoader can construct arbitrary Python objects"
        else:
            message = "yaml.unsafe_load can construct arbitrary Python objects"
        hits.append(Hit("HYG004", Severity.ERROR, message, match.start(), "Use yaml.safe_load (or Loader=yaml.SafeLoader)."))
    return hits


def find_shell_true(text: str, line_starts: tuple[int, ...]) -> list[Hit]:
    """HYG005: виклики `subprocess` з `shell=True` (знахідка стоїть на самому `shell=True`)."""
    hits: list[Hit] = []
    for match in _SUBPROCESS_RE.finditer(text):
        if is_commented_out(text, line_starts, match.start()):
            continue
        open_paren = match.end() - 1
        shell = _SHELL_TRUE_RE.search(extract_call_arguments(text, open_paren))
        if shell is None:
            continue
        hits.append(
            Hit(
                "HYG005",
                Severity.ERROR,
                "subprocess call with shell=True is open to command injection",
                open_paren + 1 + shell.start(),
                "Pass the command as a list of arguments and drop shell=True.",
            )
        )
    return hits


def is_placeholder_password(password: str) -> bool:
    """Чи схожий пароль із БД-URL на заглушку (`password`, `${DB_PASS}`, `****`)."""
    lowered = password.lower()
    return (
        lowered in DSN_PLACEHOLDER_WORDS
        or lowered.startswith(DSN_PLACEHOLDER_PREFIXES)
        or any(marker in lowered for marker in DSN_PLACEHOLDER_MARKERS)
        or len(set(password)) == 1
    )


def find_db_urls(text: str) -> list[Hit]:
    """HYG010: БД-URL з відкритим паролем. Локальний хост дає WARNING, інакше ERROR.

    У повідомлення потрапляють лише схема й хост, ніколи користувач чи пароль.
    """
    hits: list[Hit] = []
    for match in _DB_URL_RE.finditer(text):
        if is_placeholder_password(match.group("password")):
            continue
        host = match.group("host").strip("[]").lower()
        severity = Severity.WARNING if host in LOCAL_HOSTS else Severity.ERROR
        message = f"Database URL ({match.group('scheme')}) with an embedded password for host '{host}'"
        suggestion = "Read the password from an environment variable or a secret manager and build the URL at runtime."
        hits.append(Hit("HYG010", severity, message, match.start(), suggestion))
    return hits


def find_weak_hashes(text: str, line_starts: tuple[int, ...]) -> list[Hit]:
    """HYG013: md5/sha1 у рядку або аргументах поруч із password/token/signature, без маркера безпечного використання."""
    hits: list[Hit] = []
    for match in _WEAK_HASH_RE.finditer(text):
        if is_commented_out(text, line_starts, match.start()):
            continue
        start, end = line_bounds(text, line_starts, match.start())
        around = text[max(start, match.start() - MAX_CONTEXT_CHARS) : min(end, match.end() + MAX_CONTEXT_CHARS)]
        scope = around + " " + extract_call_arguments(text, match.end() - 1)
        if HASH_SAFE_MARKER_RE.search(scope) or HASH_CONTEXT_RE.search(scope) is None:
            continue
        hits.append(
            Hit(
                "HYG013",
                Severity.WARNING,
                f"Weak hash ({match.group('algo')}) used in a password/token/signature context",
                match.start(),
                "Use a password hashing function (bcrypt, scrypt, argon2) or HMAC-SHA256 for tokens and signatures.",
            )
        )
    return hits


# ---------------------------------------------------------------------------
# Нормалізація та збірка результату
# ---------------------------------------------------------------------------


def normalize_hits(hits: list[Hit], line_starts: tuple[int, ...]) -> list[Hit]:
    """Сортує за позицією й прибирає дублікати.

    Дублікат це те саме правило, той самий рядок і те саме повідомлення: у `Finding`
    є лише номер рядка, тож такі знахідки для користувача невідрізнювані.
    """
    seen: set[tuple[str, int, str]] = set()
    unique: list[Hit] = []
    for hit in sorted(hits, key=lambda item: item.offset):
        key = (hit.rule_id, line_number(line_starts, hit.offset), hit.message)
        if key not in seen:
            seen.add(key)
            unique.append(hit)
    return unique


def scan_text(file_path: str, text: str) -> tuple[Finding, ...]:
    """Перевіряє `text` усіма правилами й повертає знахідки в порядку появи в файлі."""
    line_starts = build_line_starts(text)
    hits = [
        *find_pattern_matches(text, line_starts),
        *find_unsafe_yaml(text, line_starts),
        *find_shell_true(text, line_starts),
        *find_db_urls(text),
        *find_weak_hashes(text, line_starts),
    ]
    path = Path(file_path)
    return tuple(
        Finding(
            rule_id=hit.rule_id,
            severity=hit.severity,
            message=hit.message,
            file_path=path,
            line=line_number(line_starts, hit.offset),
            suggestion=hit.suggestion,
        )
        for hit in normalize_hits(hits, line_starts)
    )