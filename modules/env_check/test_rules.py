from pathlib import Path

import pytest

from GitSpark.core.ModuleContracts import Severity
from GitSpark.modules.env_check.rules import (
    EnvEntry,
    FileKind,
    MissingKey,
    active_names,
    classify_file,
    find_missing_keys,
    is_clear_placeholder,
    is_sensitive_name,
    missing_key_finding,
    parse_env_text,
    parse_value,
    scan_text,
    template_target,
    url_password,
)

REAL = "Xv8Qm2LpR7wZ"  # схоже на справжній секрет


def _ids(file_path: str, text: str) -> list[tuple[str, Severity]]:
    return [(f.rule_id, f.severity) for f in scan_text(file_path, text)]


# --- типи файлів -----------------------------------------------------------


@pytest.mark.parametrize(
    "name, kind",
    [
        (".env", FileKind.ENV),
        (".env.local", FileKind.ENV),
        (".env.development", FileKind.ENV),
        (".env.prod", FileKind.PRODUCTION_ENV),
        (".env.production", FileKind.PRODUCTION_ENV),
        (".env.example", FileKind.TEMPLATE),
        (".env.template", FileKind.TEMPLATE),
        (".env.sample", FileKind.TEMPLATE),
        (".env.dist", FileKind.TEMPLATE),
        (".env.production.template", FileKind.TEMPLATE),
        (".ENV.EXAMPLE", FileKind.TEMPLATE),
        ("config.yml", FileKind.CONFIG),
        ("config.production.json", FileKind.CONFIG),
        ("settings.json", FileKind.CONFIG),
        ("appsettings.Development.json", FileKind.CONFIG),
        ("application-dev.properties", FileKind.CONFIG),
        ("docker-compose.yml", FileKind.CONFIG),
        ("docker-compose.override.yaml", FileKind.CONFIG),
        ("compose.yaml", FileKind.CONFIG),
        ("deploy/config.toml", FileKind.CONFIG),
        ("sub\\dir\\.env.sample", FileKind.TEMPLATE),
    ],
)
def test_classify_file(name: str, kind: FileKind) -> None:
    assert classify_file(name) is kind


@pytest.mark.parametrize("name", ["app.py", "composer.json", "tsconfig.json", "package.json", "env.py", "my.env", "README.md"])
def test_classify_file_ignores_other_files(name: str) -> None:
    assert classify_file(name) is None


@pytest.mark.parametrize(
    "template, target",
    [
        (".env.example", ".env"),
        ("app/.env.sample", "app/.env"),
        (".env.production.template", ".env.production"),
        ("a\\b\\.env.dist", "a/b/.env"),
    ],
)
def test_template_target(template: str, target: str) -> None:
    assert template_target(template) == target


def test_template_target_for_non_template_is_none() -> None:
    assert template_target(".env") is None
    assert template_target("config.yml") is None


# --- розбір .env -----------------------------------------------------------


@pytest.mark.parametrize(
    "raw, value",
    [
        ("plain", "plain"),
        ('"quoted value"', "quoted value"),
        ("'single'", "single"),
        ('"with # hash"', "with # hash"),
        ("value # comment", "value"),
        ("a#b", "a#b"),
        ("", ""),
        ("# only comment", ""),
        ('"unterminated', "unterminated"),
    ],
)
def test_parse_value(raw: str, value: str) -> None:
    assert parse_value(raw) == value


def test_parse_env_text_reads_active_and_commented_entries() -> None:
    text = "# Database\nDB_HOST=localhost\n\n# DB_PASSWORD=secret\nexport API_KEY = 'abc'\nnot a variable\n"

    assert parse_env_text(text) == [
        EnvEntry("DB_HOST", "localhost", 2, False),
        EnvEntry("DB_PASSWORD", "secret", 4, True),
        EnvEntry("API_KEY", "abc", 5, False),
    ]
    assert active_names(parse_env_text(text)) == frozenset({"DB_HOST", "API_KEY"})


def test_parse_env_text_handles_crlf() -> None:
    assert parse_env_text("A=1\r\nB=2\r\n") == [EnvEntry("A", "1", 1, False), EnvEntry("B", "2", 2, False)]


# --- предикати -------------------------------------------------------------


@pytest.mark.parametrize("name", ["PASSWORD", "DB_PASSWORD", "db_pwd", "JWT_SECRET", "SECRET_KEY", "GITHUB_TOKEN", "STRIPE_API_KEY", "AWS_ACCESS_KEY", "OAUTH_CLIENT_SECRET", "GCP_CREDENTIALS"])
def test_sensitive_names(name: str) -> None:
    assert is_sensitive_name(name)


@pytest.mark.parametrize("name", ["DB_HOST", "PORT", "PASSWORD_FILE", "MAX_TOKENS", "TOKEN_TTL", "SECRET_PATH", "DEBUG"])
def test_not_sensitive_names(name: str) -> None:
    assert not is_sensitive_name(name)


@pytest.mark.parametrize(
    "value",
    ["changeme", "CHANGE_ME", "replace-me", "REPLACE_ME", "your_api_key_here", "your-token", "<secret>", "[YOUR KEY]", "TODO", "xxx", "****", "placeholder", "fixme"],
)
def test_clear_placeholders(value: str) -> None:
    assert is_clear_placeholder(value)


@pytest.mark.parametrize("value", ["", REAL, "localhost", "production", "mytodolist", "8080"])
def test_not_clear_placeholders(value: str) -> None:
    assert not is_clear_placeholder(value)


@pytest.mark.parametrize(
    "value, password",
    [
        (f"postgres://app:{REAL}@db/app", REAL),
        ("redis://:pw123456@cache:6379", "pw123456"),
        ("postgres://app@db/app", None),
        ("https://example.com/a@b", None),
        ("plain", None),
    ],
)
def test_url_password(value: str, password: str | None) -> None:
    assert url_password(value) == password


# --- ENV002: шаблони -------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        f"DB_PASSWORD={REAL}",
        f'API_KEY="{REAL}"',
        f"JWT_SECRET='{REAL}'",
        f"DATABASE_URL=postgres://app:{REAL}@db.internal/app",
    ],
)
def test_template_with_real_looking_value_is_error(line: str) -> None:
    findings = scan_text(".env.example", line + "\n")

    assert [(f.rule_id, f.severity) for f in findings] == [("ENV002", Severity.ERROR)]
    assert REAL not in findings[0].message


@pytest.mark.parametrize(
    "line",
    [
        "DB_PASSWORD=",
        "DB_PASSWORD=changeme",
        "DB_PASSWORD=<your-password>",
        "DB_PASSWORD=your_password_here",
        "DB_PASSWORD=REPLACE_ME",
        "DB_PASSWORD=${VAULT_DB_PASSWORD}",
        "DB_PASSWORD=password",
        "DB_PASSWORD=short",
        "DB_HOST=db.internal.example",
        "DATABASE_URL=postgres://user:password@localhost/db",
        "DATABASE_URL=postgres://user:<password>@localhost/db",
        f"# DB_PASSWORD={REAL}",
    ],
)
def test_template_placeholders_and_non_secrets_are_ok(line: str) -> None:
    assert _ids(".env.example", line + "\n") == []


# --- ENV003: файли оточення ------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "API_TOKEN=changeme",
        "SERVICE_URL=<your-service-url>",
        "DB_PASSWORD=password",
        "DB_PASSWORD=admin",
        "JWT_SECRET=",
        'JWT_SECRET=""',
    ],
)
def test_env_file_placeholders_and_weak_secrets(line: str) -> None:
    assert _ids(".env", line + "\n") == [("ENV003", Severity.WARNING)]
    assert _ids(".env.production", line + "\n") == [("ENV003", Severity.ERROR)]


@pytest.mark.parametrize(
    "line",
    [
        f"DB_PASSWORD={REAL}",
        "DB_PASSWORD=${VAULT_DB_PASSWORD}",
        "OPTIONAL_FEATURE=",
        "DB_USER=admin",
        "PORT=8080",
        "# JWT_SECRET=changeme",
    ],
)
def test_env_file_real_values_and_optional_empties_are_ok(line: str) -> None:
    assert _ids(".env.production", line + "\n") == []


def test_env_file_messages_do_not_contain_values() -> None:
    findings = scan_text(".env", "DB_PASSWORD=password\n")

    assert "'DB_PASSWORD'" in findings[0].message
    assert "=password" not in findings[0].message


# --- ENV001: відсутні ключі ------------------------------------------------


def test_find_missing_keys() -> None:
    template = "DB_HOST=localhost\nDB_PASSWORD=changeme\nAPI_KEY=\n# OPTIONAL_FLAG=1\n"
    env = "DB_HOST=db\n# DB_PASSWORD=old\n"

    missing = find_missing_keys([(".env.example", template)], env)

    assert missing == (
        MissingKey("API_KEY", ".env.example", None),
        MissingKey("DB_PASSWORD", ".env.example", 2),
    )


def test_find_missing_keys_merges_templates_and_keeps_first_source() -> None:
    missing = find_missing_keys([(".env.example", "A=1\n"), (".env.sample", "A=1\nB=2\n")], "")

    assert missing == (MissingKey("A", ".env.example", None), MissingKey("B", ".env.sample", None))


def test_find_missing_keys_nothing_missing() -> None:
    assert find_missing_keys([(".env.example", "A=\nB=\n")], "B=2\nexport A=1\n") == ()


def test_missing_key_finding() -> None:
    plain = missing_key_finding("app\\.env", MissingKey("API_KEY", "app/.env.example", None))
    commented = missing_key_finding(".env", MissingKey("DB_PASSWORD", ".env.example", 2))

    assert (plain.rule_id, plain.severity, plain.file_path, plain.line) == ("ENV001", Severity.WARNING, Path("app/.env"), None)
    assert "commented-out" in commented.message
    assert commented.line == 2
    assert plain.suggestion and commented.suggestion


# --- ENV004: конфіги -------------------------------------------------------


@pytest.mark.parametrize(
    "file_path, line, severity",
    [
        ("config.yml", f"  password: {REAL}", Severity.ERROR),
        ("config.yml", f'  api_key: "{REAL}"', Severity.ERROR),
        ("docker-compose.yml", f"      - POSTGRES_PASSWORD={REAL}", Severity.ERROR),
        ("docker-compose.yml", "      MYSQL_ROOT_PASSWORD: root", Severity.WARNING),
        ("settings.json", f'    "clientSecret": "{REAL}",', Severity.ERROR),
        ("application.properties", f"spring.datasource.password={REAL}", Severity.ERROR),
        ("config.yml", "debug: true", Severity.WARNING),
        ("docker-compose.yml", "      - DEBUG=1", Severity.WARNING),
        ("settings.json", '  "debug": true,', Severity.WARNING),
        ("docker-compose.yml", "    privileged: true", Severity.WARNING),
        ("docker-compose.yml", "    network_mode: host", Severity.WARNING),
        ("docker-compose.yml", "      - /var/run/docker.sock:/var/run/docker.sock", Severity.WARNING),
        ("config.yml", "verify_ssl: false", Severity.WARNING),
        ("settings.json", '  "insecure_skip_verify": true', Severity.WARNING),
        ("config.yml", 'cors_origins: "*"', Severity.WARNING),
        ("settings.json", '  "allowed_origins": ["*"],', Severity.WARNING),
    ],
)
def test_config_issues_detected(file_path: str, line: str, severity: Severity) -> None:
    findings = scan_text(file_path, line + "\n")

    assert [(f.rule_id, f.severity) for f in findings] == [("ENV004", severity)]
    assert REAL not in findings[0].message


@pytest.mark.parametrize(
    "line",
    [
        "password: ${DB_PASSWORD}",
        'password: "${DB_PASSWORD}"',
        "password: changeme",
        "password: <your-password>",
        "password: ''",
        "password: x",
        "secret_key: !vault |",
        "password: *default_password",
        "password_file: /run/secrets/db",
        "password_min_length: 12",
        "max_tokens: 4096",
        "token_required: true",
        f"# password: {REAL}",
        f"// password: {REAL}",
        "debug: false",
        "privileged: false",
        "verify_ssl: true",
        "cors_origins: https://app.example.com",
        "debug_toolbar_enabled: true",
    ],
)
def test_config_safe_lines_ignored(line: str) -> None:
    assert _ids("config.yml", line + "\n") == []


def test_config_finding_names_full_key_without_value() -> None:
    findings = scan_text("docker-compose.yml", f"      - POSTGRES_PASSWORD={REAL}\n")

    assert "'POSTGRES_PASSWORD'" in findings[0].message


# --- збірка результату -----------------------------------------------------


def test_scan_text_fills_finding_fields_and_orders_by_line() -> None:
    text = f"debug: true\n\nauth:\n  password: {REAL}\n  privileged: true\n"

    findings = scan_text("deploy/config.yml", text)

    assert [(f.line, f.rule_id) for f in findings] == [(1, "ENV004"), (4, "ENV004"), (5, "ENV004")]
    assert all(f.file_path == Path("deploy/config.yml") for f in findings)
    assert all(f.suggestion for f in findings)


def test_scan_text_normalizes_windows_path() -> None:
    findings = scan_text("app\\.env", "API_TOKEN=changeme\n")

    assert findings[0].file_path is not None
    assert findings[0].file_path.as_posix() == "app/.env"


def test_scan_text_ignores_unrelated_files() -> None:
    assert scan_text("app.py", "DB_PASSWORD=changeme\n") == ()


def test_clean_and_empty_files_give_no_findings() -> None:
    for name in (".env", ".env.example", "config.yml"):
        assert scan_text(name, "") == ()
    assert scan_text(".env", "PORT=8080\nDB_HOST=db\n") == ()