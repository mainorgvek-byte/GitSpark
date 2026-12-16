from pathlib import Path

import pytest

from GitSpark.core.ModuleContracts import Severity
from GitSpark.modules.secrets.rules import (
    Hit,
    build_line_starts,
    deduplicate,
    is_placeholder,
    line_number,
    mask_secret,
    scan_text,
    shannon_entropy,
)

# «Секрети» зібрані з частин, щоб у репозиторії не лежали готові токени для сканерів.
GITHUB_TOKEN = "ghp_" + "Zk3Jd9Qw2LmN8vXc5RtYb7HgF1sPa4UeKo6i"
AWS_KEY = "AKIA" + "Q3ZP7LN2XW5RT8MV"
HIGH_ENTROPY = "Zk3Jd9Qw2LmN8vXc5RtYb7HgF1sPa4Ue"  # 32 різні символи
PASSWORD = "Hunter2Hunter2"
SHORT_SECRET = "Xv8Qm2LpR7wZ"


def _rule_ids(text: str) -> list[str]:
    return [finding.rule_id for finding in scan_text("f.py", text)]


# --- індекс рядків і бінарний пошук ---------------------------------------


def test_line_starts_and_line_number() -> None:
    text = "ab\ncd\n\nef"
    starts = build_line_starts(text)

    assert starts == (0, 3, 6, 7)
    assert [line_number(starts, offset) for offset in (0, 2, 3, 5, 6, 7, 8)] == [1, 1, 2, 2, 3, 4, 4]


def test_line_number_with_crlf_and_empty_text() -> None:
    assert line_number(build_line_starts("a\r\nb"), 3) == 2
    assert build_line_starts("") == (0,)


# --- ентропія і маска ------------------------------------------------------


def test_shannon_entropy_basic_values() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("ab") == pytest.approx(1.0)
    assert shannon_entropy("abcd") == pytest.approx(2.0)


def test_mask_secret_hides_value() -> None:
    masked = mask_secret(GITHUB_TOKEN)
    assert masked == "gh****6i"
    assert GITHUB_TOKEN not in masked
    assert mask_secret("short") == "********"
    assert mask_secret(PASSWORD) == "********"  # коротше за MASK_MIN_LENGTH: не світимо нічого


# --- фільтр заглушок -------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "", "   ", "changeme", "CHANGE_ME_please", "example", "your_api_key_here", "YOUR-TOKEN-HERE",
        "dummy123", "placeholder", "sample-token", "test-secret", "TODO", "xxxxxxxx", "********",
        "00000000", "password", "null", "${DB_PASSWORD}", "$DB_PASSWORD", "{{ vault_pw }}",
        "<password>", "%(pw)s",
    ],
)
def test_placeholders_are_detected(value: str) -> None:
    assert is_placeholder(value)


@pytest.mark.parametrize("value", [GITHUB_TOKEN, PASSWORD, "s3cr3tValue9", HIGH_ENTROPY])
def test_real_looking_values_are_not_placeholders(value: str) -> None:
    assert not is_placeholder(value)


# --- шар 1: сигнатури ------------------------------------------------------


def test_private_key_header_detected_without_leaking_key() -> None:
    header = "-----BEGIN " + "RSA PRIVATE KEY-----"
    findings = scan_text("id_rsa", f"{header}\nMIIEowIBAAKCAQEA\n")

    assert [(f.rule_id, f.line, f.severity) for f in findings] == [("SEC001", 1, Severity.ERROR)]
    assert "MIIEow" not in findings[0].message


@pytest.mark.parametrize(
    "token, rule_id",
    [(GITHUB_TOKEN, "SEC003"), (AWS_KEY, "SEC002")],
)
def test_known_token_prefixes(token: str, rule_id: str) -> None:
    findings = scan_text("f.py", f'key = "{token}"\n')

    assert [f.rule_id for f in findings] == [rule_id]
    assert token not in findings[0].message


def test_aws_documentation_key_is_ignored() -> None:
    assert _rule_ids('key = "' + "AKIA" + 'IOSFODNN7EXAMPLE"') == []


# --- шар 1: присвоєння -----------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        f'password = "{PASSWORD}"',
        f"password = '{PASSWORD}'",
        f'connect(host, password="{PASSWORD}")',
        f"db_password: {PASSWORD}",
        f'"api_key": "{SHORT_SECRET}"',
        f"API_KEY={SHORT_SECRET}",
        f'SECRET_KEY = "{SHORT_SECRET}"',
        f"client_secret: '{SHORT_SECRET}'",
    ],
)
def test_sensitive_assignments_detected(line: str) -> None:
    findings = scan_text("f.py", line + "\n")

    assert [f.rule_id for f in findings] == ["SEC010"]
    assert findings[0].severity is Severity.ERROR
    assert PASSWORD not in findings[0].message
    assert SHORT_SECRET not in findings[0].message


@pytest.mark.parametrize(
    "line",
    [
        'password = "changeme"',
        'password = ""',
        'password = "short"',
        'password = os.getenv("DB_PASSWORD")',
        'password = "${DB_PASSWORD}"',
        'password = "$DB_PASSWORD"',
        "password = config.db_password",
        f'if password == "{PASSWORD}":',
        f'password_hash = "{PASSWORD}"',
        "max_tokens = 4096",
        'token_type = "Bearer"',
        "password: Optional[str] = None",
    ],
)
def test_harmless_assignments_ignored(line: str) -> None:
    assert _rule_ids(line + "\n") == []


def test_unquoted_value_does_not_leak_from_next_line() -> None:
    assert _rule_ids(f"password:\n    {PASSWORD}\n") == []


# --- шар 2: ентропія -------------------------------------------------------


def test_high_entropy_literal_is_warning() -> None:
    findings = scan_text("f.py", f'blob = "{HIGH_ENTROPY}"\n')

    assert [(f.rule_id, f.severity) for f in findings] == [("SEC020", Severity.WARNING)]
    assert HIGH_ENTROPY not in findings[0].message


@pytest.mark.parametrize(
    "literal",
    [
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",       # hex (sha1): ентропія < 4.0
        "src/components/layout/Header2/index/page",       # шлях
        "internationalization_settings_default_value",    # слова без цифр
        "a1" * 20,                                        # примітив
    ],
)
def test_ordinary_long_literals_are_ignored(literal: str) -> None:
    assert _rule_ids(f'value = "{literal}"\n') == []


def test_short_high_entropy_literal_is_ignored() -> None:
    assert _rule_ids('value = "Zk3Jd9Qw2LmN8vXc"\n') == []


# --- дедуплікація та збірка ------------------------------------------------


def test_one_secret_matched_by_three_layers_gives_one_finding() -> None:
    # Сигнатура + присвоєння + ентропія б'ють у те саме місце: виграє сигнатура.
    findings = scan_text("f.py", f'token = "{GITHUB_TOKEN}"\n')

    assert [f.rule_id for f in findings] == ["SEC003"]


def test_deduplicate_keeps_first_hit_per_offset() -> None:
    first = Hit("A", Severity.ERROR, "first", 5)
    second = Hit("B", Severity.WARNING, "second", 5)
    other = Hit("C", Severity.INFO, "other", 9)

    assert deduplicate([first, second, other]) == [first, other]


def test_scan_text_fills_finding_fields_and_orders_by_position() -> None:
    text = f'x = 1\nblob = "{HIGH_ENTROPY}"\n\npassword = "{PASSWORD}"\nkey = "{AWS_KEY}"\n'

    findings = scan_text("src/app.py", text)

    assert [(f.line, f.rule_id) for f in findings] == [(2, "SEC020"), (4, "SEC010"), (5, "SEC002")]
    assert all(f.file_path == Path("src/app.py") for f in findings)
    assert all(f.suggestion for f in findings)


def test_clean_and_empty_text_give_no_findings() -> None:
    assert scan_text("f.py", "") == ()
    assert scan_text("f.py", "def add(a: int, b: int) -> int:\n    return a + b\n") == ()