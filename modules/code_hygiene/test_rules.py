from pathlib import Path

import pytest

from GitSpark.core.ModuleContracts import Severity
from GitSpark.modules.code_hygiene.rules import (
    MAX_CALL_LENGTH,
    Hit,
    build_line_starts,
    extract_call_arguments,
    is_placeholder_password,
    line_number,
    normalize_hits,
    scan_text,
)

DB_PASSWORD = "Xv8Qm2LpR7wZ"


def _ids(text: str) -> list[str]:
    return [finding.rule_id for finding in scan_text("f.py", text)]


# --- індекс рядків і бінарний пошук ---------------------------------------


def test_line_starts_and_line_number() -> None:
    starts = build_line_starts("ab\ncd\n\nef")

    assert starts == (0, 3, 6, 7)
    assert [line_number(starts, offset) for offset in (0, 2, 3, 5, 6, 7, 8)] == [1, 1, 2, 2, 3, 4, 4]


# --- аргументи виклику -----------------------------------------------------


@pytest.mark.parametrize(
    "text, expected",
    [
        ("run(a, b)", "a, b"),
        ("run(a, f(b, c), d) + other(x)", "a, f(b, c), d"),
        ("run(\n    a,\n    shell=True,\n)", "\n    a,\n    shell=True,\n"),
        ("run()", ""),
    ],
)
def test_extract_call_arguments(text: str, expected: str) -> None:
    assert extract_call_arguments(text, text.index("(")) == expected


def test_extract_call_arguments_is_capped_when_parens_are_unbalanced() -> None:
    text = "run(" + "x" * (MAX_CALL_LENGTH * 3)

    assert len(extract_call_arguments(text, 3)) == MAX_CALL_LENGTH - 1


# --- небезпечні виклики ----------------------------------------------------


@pytest.mark.parametrize(
    "line, rule_id",
    [
        ("x = eval(user_input)", "HYG001"),
        ("exec(code)", "HYG002"),
        ("data = pickle.loads(blob)", "HYG003"),
        ("data = pickle.load(handle)", "HYG003"),
        ("data = cPickle.loads(blob)", "HYG003"),
        ("data = dill.load(handle)", "HYG003"),
        ("cfg = yaml.unsafe_load(stream)", "HYG004"),
        ("cfg = yaml.load(stream)", "HYG004"),
        ("cfg = yaml.load(stream, Loader=yaml.FullLoader)", "HYG004"),
        ("cfgs = yaml.load_all(stream)", "HYG004"),
        ("subprocess.run(cmd, shell=True)", "HYG005"),
        ("subprocess.Popen(cmd, shell = True, stdout=PIPE)", "HYG005"),
    ],
)
def test_dangerous_calls_detected(line: str, rule_id: str) -> None:
    findings = scan_text("f.py", line + "\n")

    assert [f.rule_id for f in findings] == [rule_id]
    assert findings[0].severity is Severity.ERROR
    assert findings[0].suggestion


@pytest.mark.parametrize(
    "line",
    [
        "model.eval()",
        "value = ast.literal_eval(text)",
        "def eval(self):",
        "match = pattern.exec(text)",
        "# eval(old_code)",
        "    // exec(code)",
        "x = 1  # pickle.loads(blob)",
        "payload = pickle.dumps(obj)",
        "cfg = yaml.safe_load(stream)",
        "cfg = yaml.load(stream, Loader=yaml.SafeLoader)",
        "cfg = yaml.load(stream, Loader=yaml.CSafeLoader)",
        "subprocess.run(cmd)",
        "subprocess.run(cmd, shell=False)",
        "subprocess.run(cmd, shell=use_shell)",
    ],
)
def test_safe_lookalikes_ignored(line: str) -> None:
    assert _ids(line + "\n") == []


def test_ruamel_yaml_load_is_not_flagged() -> None:
    assert _ids("from ruamel.yaml import YAML\nyaml = YAML()\ndata = yaml.load(stream)\n") == []


def test_shell_true_in_multiline_call_points_to_its_own_line() -> None:
    text = 'import subprocess\nsubprocess.run(\n    ["ls"],\n    shell=True,\n)\n'

    assert [(f.rule_id, f.line) for f in scan_text("f.py", text)] == [("HYG005", 4)]


def test_yaml_safeloader_in_multiline_call_is_recognised() -> None:
    assert _ids("cfg = yaml.load(\n    stream,\n    Loader=yaml.SafeLoader,\n)\n") == []


# --- БД-URL з паролем ------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        f"postgres://app:{DB_PASSWORD}@db.prod.internal:5432/app",
        f"postgresql+psycopg2://app:{DB_PASSWORD}@db.prod.internal/app",
        f"mysql://app:{DB_PASSWORD}@10.0.0.5/app",
        f"mongodb+srv://app:{DB_PASSWORD}@cluster0.mongodb.net/app",
        f"redis://:{DB_PASSWORD}@cache.prod.internal:6379/0",
    ],
)
def test_db_url_with_password_is_error_and_does_not_leak(url: str) -> None:
    findings = scan_text("settings.py", f'DATABASE_URL = "{url}"\n')

    assert [(f.rule_id, f.severity) for f in findings] == [("HYG010", Severity.ERROR)]
    assert DB_PASSWORD not in findings[0].message
    assert "app:" not in findings[0].message


def test_db_url_on_local_host_is_warning() -> None:
    findings = scan_text("settings.py", f'url = "postgres://app:{DB_PASSWORD}@localhost/dev"\n')

    assert [(f.rule_id, f.severity) for f in findings] == [("HYG010", Severity.WARNING)]


@pytest.mark.parametrize(
    "url",
    [
        "postgres://user:password@host/db",
        "postgres://user:pass@host/db",
        "postgres://user:${DB_PASSWORD}@host/db",
        "postgres://user:$DB_PASSWORD@host/db",
        "postgres://user:<password>@host/db",
        "postgres://user:{password}@host/db",
        "postgres://user:[YOUR-PASSWORD]@host/db",
        "postgres://user:%s@host/db",
        "postgres://user:********@host/db",
        "postgres://user:changeme@host/db",
        "postgres://user@host/db",
        "postgres://host:5432/db",
    ],
)
def test_db_url_placeholders_and_passwordless_urls_ignored(url: str) -> None:
    assert _ids(f'url = "{url}"\n') == []


def test_db_url_in_comment_is_still_reported() -> None:
    assert _ids(f"# postgres://app:{DB_PASSWORD}@db.prod.internal/app\n") == ["HYG010"]


@pytest.mark.parametrize("password", ["password", "PASS", "${X}", "<pw>", "xxxx", "****", "my-example-1", "yourpass"])
def test_is_placeholder_password_true(password: str) -> None:
    assert is_placeholder_password(password)


def test_is_placeholder_password_false_for_real_looking() -> None:
    assert not is_placeholder_password(DB_PASSWORD)


# --- вимкнений TLS / SSL ---------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "requests.get(url, verify=False)",
        "ctx.check_hostname = False",
        "ctx.verify_mode = ssl.CERT_NONE",
        "ctx = ssl._create_unverified_context()",
        "const agent = new https.Agent({ rejectUnauthorized: false });",
        'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";',
    ],
)
def test_disabled_tls_is_error(line: str) -> None:
    findings = scan_text("f.py", line + "\n")

    assert [(f.rule_id, f.severity) for f in findings] == [("HYG011", Severity.ERROR)]


def test_sslmode_disable_is_warning() -> None:
    findings = scan_text("f.py", 'conn = connect(host=h, sslmode="disable")\n')

    assert [(f.rule_id, f.severity) for f in findings] == [("HYG012", Severity.WARNING)]


@pytest.mark.parametrize(
    "line",
    [
        "requests.get(url, verify=True)",
        "requests.get(url, verify=ca_bundle)",
        "ctx.verify_mode = ssl.CERT_REQUIRED",
        "const agent = { rejectUnauthorized: true };",
        'conn = connect(sslmode="require")',
        "# requests.get(url, verify=False)",
    ],
)
def test_enabled_tls_ignored(line: str) -> None:
    assert _ids(line + "\n") == []


# --- слабкі хеші -----------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "password_hash = hashlib.md5(pw.encode()).hexdigest()",
        "token = sha1(raw).hexdigest()",
        "signature = hashlib.sha1(secret + message).hexdigest()",
        "digest = hashlib.md5(password.encode()).hexdigest()",
    ],
)
def test_weak_hash_in_sensitive_context_is_warning(line: str) -> None:
    findings = scan_text("f.py", line + "\n")

    assert [(f.rule_id, f.severity) for f in findings] == [("HYG013", Severity.WARNING)]


@pytest.mark.parametrize(
    "line",
    [
        "etag = hashlib.md5(body).hexdigest()",
        "key = hashlib.sha1(url.encode()).hexdigest()",
        "digest = hashlib.md5(password.encode(), usedforsecurity=False).hexdigest()",
        "checksum = hashlib.md5(token_file_bytes).hexdigest()",
        "digest = hashlib.sha256(password.encode()).hexdigest()",
        "value = my_md5(password)",
        "digest = hashlib.md5(password.encode())  # nosec",
        "# password_hash = hashlib.md5(pw)",
    ],
)
def test_weak_hash_without_context_or_with_safe_marker_ignored(line: str) -> None:
    assert _ids(line + "\n") == []


def test_weak_hash_safe_marker_in_multiline_arguments() -> None:
    text = "digest = hashlib.md5(\n    password.encode(),\n    usedforsecurity=False,\n)\n"

    assert _ids(text) == []


# --- чутливі файли ---------------------------------------------------------


@pytest.mark.parametrize(
    "line, severity",
    [
        ("COPY .env /app/.env", Severity.ERROR),
        ("ADD id_rsa /root/.ssh/", Severity.ERROR),
        ("COPY certs/server.key /etc/ssl/", Severity.ERROR),
        ("copy backup/db_backup.sql /tmp/", Severity.ERROR),
        ("git add .env", Severity.WARNING),
        ("git add -f db_dump.sql", Severity.WARNING),
        ("git add .env.production", Severity.WARNING),
        ("!.env", Severity.WARNING),
    ],
)
def test_sensitive_file_references_detected(line: str, severity: Severity) -> None:
    findings = scan_text("Dockerfile", line + "\n")

    assert [(f.rule_id, f.severity) for f in findings] == [("HYG020", severity)]


@pytest.mark.parametrize(
    "line",
    [
        "COPY . .",
        "COPY .env.example /app/",
        "COPY id_rsa.pub /root/.ssh/",
        "COPY ca.pem /etc/ssl/",
        "COPY config.env /app/",
        "# COPY .env /app/",
        "git add .",
        "git add src/app.py",
        "git add .env.example",
        "!.env.example",
        "load_dotenv('.env')",
    ],
)
def test_harmless_file_mentions_ignored(line: str) -> None:
    assert _ids(line + "\n") == []


# --- джерела залежностей ---------------------------------------------------


@pytest.mark.parametrize(
    "line, severity",
    [
        ("--index-url http://pypi.corp/simple", Severity.ERROR),
        ("pip install --extra-index-url=http://10.0.0.5/simple pkg", Severity.ERROR),
        ("index-url = http://mirror.corp/simple", Severity.ERROR),
        ("-e git+http://github.com/org/lib.git#egg=lib", Severity.ERROR),
        ("--trusted-host pypi.corp", Severity.WARNING),
        ("-e /home/alice/projects/lib", Severity.WARNING),
        ("mylib @ file:///Users/bob/mylib", Severity.WARNING),
        ("-e C:\\work\\lib", Severity.WARNING),
    ],
)
def test_insecure_dependency_sources_detected(line: str, severity: Severity) -> None:
    findings = scan_text("requirements.txt", line + "\n")

    assert [(f.rule_id, f.severity) for f in findings] == [("HYG030", severity)]


@pytest.mark.parametrize(
    "line",
    [
        "--index-url https://pypi.org/simple",
        "--index-url http://localhost:8080/simple",
        "# --index-url http://pypi.corp/simple",
        "curl -f http://example.com/install.sh",
        "-e git+https://github.com/org/lib.git#egg=lib",
        "-e .",
        "mylib @ file:./vendor/mylib",
    ],
)
def test_safe_dependency_lines_ignored(line: str) -> None:
    assert _ids(line + "\n") == []


# --- нормалізація та збірка ------------------------------------------------


def test_normalize_sorts_by_offset_and_drops_duplicates() -> None:
    starts = build_line_starts("aaa\nbbb\nccc")
    late = Hit("R1", Severity.ERROR, "late", 9, "s")
    early = Hit("R1", Severity.ERROR, "early", 1, "s")
    same_line_dup = Hit("R1", Severity.ERROR, "early", 2, "s")  # той самий рядок, правило й текст
    other_rule = Hit("R2", Severity.ERROR, "early", 2, "s")

    assert normalize_hits([late, same_line_dup, early, other_rule], starts) == [early, other_rule, late]


def test_two_identical_calls_on_one_line_give_one_finding() -> None:
    assert _ids("x = eval(a) + eval(b)\n") == ["HYG001"]


def test_scan_text_fills_finding_fields_and_orders_by_position() -> None:
    text = (
        "import yaml\n"
        "cfg = yaml.load(stream)\n"
        "\n"
        "x = eval(text)\n"
        "requests.get(url, verify=False)\n"
    )

    findings = scan_text("src/app.py", text)

    assert [(f.line, f.rule_id) for f in findings] == [(2, "HYG004"), (4, "HYG001"), (5, "HYG011")]
    assert all(f.file_path == Path("src/app.py") for f in findings)
    assert all(f.message and f.suggestion for f in findings)


def test_clean_and_empty_text_give_no_findings() -> None:
    assert scan_text("f.py", "") == ()
    assert scan_text("f.py", "def add(a: int, b: int) -> int:\n    return a + b\n") == ()