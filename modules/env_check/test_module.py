from pathlib import Path
from unittest import mock
from GitSpark.core.ScanSession import (
    SESSION_OPTION,
    FileContent,
    FileReadError,
    FileSkipped,
    ScanSession,
)

import pytest

from GitSpark.core.ExecutionPlanner import build_plan
from GitSpark.core.Executor import execute_plan
from GitSpark.core.ModuleContracts import Finding, ModuleReport, ModuleStatus, RunContext, Severity
from GitSpark.core.ModuleRegistry import ModuleRegistry
from GitSpark.core.RunSummary import build_summary
from GitSpark.core.ScanSession import SESSION_OPTION, ScanSession
from GitSpark.modules.env_check.module import (
    MODULE_NAME,
    cache_namespace,
    decide_status,
    partner_paths,
    run,
)
from GitSpark.modules.env_check.rules import FileKind

REAL = "Xv8Qm2LpR7wZ"  # схоже на справжній секрет
TEMPLATE = "DB_HOST=localhost\nDB_PASSWORD=changeme\nAPI_KEY=\n"


def _context(repo: Path, targets: tuple[Path, ...] = ()) -> RunContext:
    return RunContext(repo_path=repo, mode="ci", target_files=targets)


def _write(root: Path, relative: str, content: str | bytes) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    return path


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    return repo


def _rules(report: ModuleReport) -> list[tuple[str, str, str]]:
    return [(f.file_path.as_posix() if f.file_path else "", f.rule_id, f.severity.value) for f in report.findings]


# --- ENV001 та дані звіту --------------------------------------------------


def test_missing_keys_are_reported_and_data_has_no_values(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, ".env.example", TEMPLATE)
    _write(repo, ".env", f"DB_HOST=db\n# DB_PASSWORD={REAL}\n")

    report = run(_context(repo), ())

    assert report.module_name == MODULE_NAME
    assert _rules(report) == [(".env", "ENV001", "warning"), (".env", "ENV001", "warning")]
    commented = next(f for f in report.findings if "DB_PASSWORD" in f.message)
    assert commented.line == 2
    assert report.status is ModuleStatus.WARNING
    assert report.data["missing_vars"] == ["API_KEY", "DB_PASSWORD"]
    assert report.data["env_vars"] == ["API_KEY", "DB_HOST", "DB_PASSWORD"]
    assert report.data["template_files"] == [".env.example"]
    assert report.data["env_files"] == [".env"]
    assert REAL not in repr(report.data)
    assert all(REAL not in f.message for f in report.findings)


def test_complete_env_file_is_ok(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, ".env.example", TEMPLATE)
    _write(repo, ".env", f"DB_HOST=db\nDB_PASSWORD={REAL}\nAPI_KEY={REAL}\n")

    report = run(_context(repo), ())

    assert report.findings == ()
    assert report.status is ModuleStatus.OK
    assert report.data["missing_vars"] == []
    assert report.data["files_scanned"] == 2


def test_template_without_env_file_gives_no_missing_keys(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, ".env.example", TEMPLATE)

    report = run(_context(repo), ())

    assert report.findings == ()
    assert report.data["env_files"] == []
    assert report.data["missing_vars"] == []


def test_templates_are_matched_per_directory_and_per_variant(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "api/.env.example", "API_KEY=\n")
    _write(repo, "api/.env", "API_KEY=x1\n")
    _write(repo, "web/.env.example", "WEB_URL=\n")
    _write(repo, "web/.env", "OTHER=1\n")
    _write(repo, ".env.production.template", "PROD_ONLY=\n")
    _write(repo, ".env.production", "X=1\n")

    report = run(_context(repo), ())

    assert sorted((f.file_path.as_posix() if f.file_path else "", f.rule_id) for f in report.findings) == [
        (".env.production", "ENV001"),
        ("web/.env", "ENV001"),
    ]
    assert report.data["missing_vars"] == ["PROD_ONLY", "WEB_URL"]


# --- ENV002 / ENV003 / ENV004 через модуль ---------------------------------


def test_each_rule_reaches_the_report(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, ".env.example", f"DB_PASSWORD={REAL}\n")
    _write(repo, ".env.production", "DB_PASSWORD=changeme\n")
    _write(repo, "docker-compose.yml", f"services:\n  db:\n    environment:\n      - POSTGRES_PASSWORD={REAL}\n")

    report = run(_context(repo), ())

    assert sorted(_rules(report)) == [
        (".env.example", "ENV002", "error"),
        (".env.production", "ENV003", "error"),
        ("docker-compose.yml", "ENV004", "error"),
    ]
    assert report.status is ModuleStatus.ERROR


def test_only_relevant_files_are_scanned(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "config.yml", "debug: false\n")
    for relative in ("app.py", "README.md", "package.json", "node_modules/pkg/.env", ".venv/config.yml"):
        _write(repo, relative, "DB_PASSWORD=changeme\ndebug: true\n")

    report = run(_context(repo), ())

    assert report.findings == ()
    assert report.data["files_scanned"] == 1


# --- target_files і пари файлів --------------------------------------------


def test_staged_template_is_compared_with_local_env_file(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, ".env.example", "OLD=\nNEW_KEY=\n")
    _write(repo, ".env", "OLD=1\n")  # локальний, не в коміті

    report = run(_context(repo, (Path(".env.example"),)), ())

    assert _rules(report) == [(".env", "ENV001", "warning")]
    assert report.data["files_scanned"] == 1  # пару прочитано, але не скановано правилами
    assert report.data["env_files"] == [".env"]


def test_partner_files_are_not_checked_by_file_rules(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, ".env.example", "A=\n")
    _write(repo, ".env", "A=changeme\n")  # ENV003, але цей файл лише пара

    report = run(_context(repo, (Path(".env.example"),)), ())

    assert report.findings == ()


def test_partner_paths() -> None:
    assert partner_paths([".env.example"]) == [".env"]
    assert partner_paths(["app/.env"]) == [
        "app/.env.example",
        "app/.env.template",
        "app/.env.sample",
        "app/.env.dist",
    ]
    assert partner_paths([".env", ".env.example"]) == [".env.template", ".env.sample", ".env.dist"]


def test_targets_outside_repo_are_skipped(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    outside = _write(tmp_path, "outside/.env", "API_TOKEN=changeme\n")

    report = run(_context(repo, (outside, Path("../outside/.env"))), ())

    assert report.findings == ()
    assert report.data["files_scanned"] == 0


def test_symlink_pointing_outside_repo_is_skipped(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    outside = _write(tmp_path, "outside/real.env", "API_TOKEN=changeme\n")
    try:
        (repo / ".env").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not supported here")

    report = run(_context(repo), ())

    assert report.findings == ()
    assert report.data["files_scanned"] == 0


# --- збої та пропуски ------------------------------------------------------


def test_binary_and_large_files_are_skipped(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, ".env", b"\x00API_TOKEN=changeme\n")
    _write(repo, "config.yml", "a: b\n" * 10)
    session = ScanSession(repo_root=repo, max_file_size_bytes=20)
    context = RunContext(repo_path=repo, mode="ci", options={SESSION_OPTION: session})

    report = run(context, ())

    assert report.findings == ()
    assert report.data["files_skipped"] == 2
    assert report.status is ModuleStatus.OK


def test_read_error_goes_to_errors_and_others_still_scanned(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, ".env", "API_TOKEN=changeme\n")
    _write(repo, "config.yml", f"password: {REAL}\n")
    real_read = ScanSession.read

    def flaky_read(path: Path) -> FileReadError | FileContent | FileSkipped:
        if path.name == ".env":
            return FileReadError(relative_path=".env", message="Permission denied")
        return real_read(session, path)

    session = ScanSession(repo_root=repo)
    context = RunContext(repo_path=repo, mode="ci", options={SESSION_OPTION: session})

    with mock.patch.object(session, "read", side_effect=flaky_read):
        report = run(context, ())

    assert report.errors == (".env: Permission denied",)
    assert _rules(report) == [("config.yml", "ENV004", "error")]
    assert report.status is ModuleStatus.ERROR


def test_invalid_utf8_does_not_break_the_scan(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, ".env", b"# caf\xe9\nAPI_TOKEN=changeme\n")

    report = run(_context(repo), ())

    assert [(f.rule_id, f.line) for f in report.findings] == [("ENV003", 2)]


def test_missing_repo_path_gives_error_report(tmp_path: Path) -> None:
    report = run(_context(tmp_path / "nope"), ())

    assert report.status is ModuleStatus.ERROR
    assert len(report.errors) == 1


# --- ScanSession і кеш -----------------------------------------------------


def test_cache_namespace_depends_on_file_kind() -> None:
    assert cache_namespace(FileKind.TEMPLATE) == "env_check:template"
    assert cache_namespace(FileKind.ENV) != cache_namespace(FileKind.TEMPLATE)


def test_env_copied_from_template_is_not_served_from_template_cache(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    same = "API_TOKEN=changeme\n"  # у шаблоні це нормально, у файлі оточення ENV003
    _write(repo, ".env.example", same)
    _write(repo, ".env", same)

    report = run(_context(repo), ())

    assert _rules(report) == [(".env", "ENV003", "warning")]
    assert report.data["cache_hits"] == 0


def test_identical_env_files_hit_the_cache(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "a/.env", "API_TOKEN=changeme\n")
    _write(repo, "b/.env", "API_TOKEN=changeme\n")

    report = run(_context(repo), ())

    assert [f.file_path.as_posix() if f.file_path else "" for f in report.findings] == ["a/.env", "b/.env"]
    assert report.data["cache_hits"] == 1


def test_shared_session_reads_each_file_once(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, ".env.example", TEMPLATE)
    _write(repo, ".env", "DB_HOST=db\n")
    session = ScanSession(repo_root=repo)
    context = RunContext(repo_path=repo, mode="ci", options={SESSION_OPTION: session})

    first = run(context, ())
    second = run(context, ())

    assert session.disk_reads == 2
    assert second.findings == first.findings
    assert second.data["cache_hits"] == 2


# --- статус ----------------------------------------------------------------


@pytest.mark.parametrize(
    "severities, has_errors, expected",
    [
        ((), False, ModuleStatus.OK),
        ((Severity.INFO,), False, ModuleStatus.OK),
        ((Severity.WARNING,), False, ModuleStatus.WARNING),
        ((Severity.ERROR,), False, ModuleStatus.ERROR),
        ((Severity.WARNING, Severity.ERROR), False, ModuleStatus.ERROR),
        ((), True, ModuleStatus.WARNING),
        ((Severity.ERROR,), True, ModuleStatus.ERROR),
    ],
)
def test_decide_status(severities: tuple[Severity, ...], has_errors: bool, expected: ModuleStatus) -> None:
    findings = [Finding(rule_id="R", severity=s, message="m") for s in severities]
    errors = ["boom"] if has_errors else []

    assert decide_status(findings, errors) is expected


# --- інтеграція з ядром ----------------------------------------------------


def test_module_works_through_core_pipeline(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, ".env.production", "API_TOKEN=changeme\n")
    registry = ModuleRegistry()
    registry.register(MODULE_NAME, run)

    result = execute_plan(build_plan(registry, _context(repo)))
    summary = build_summary(result)

    assert [r.module_name for r in result.reports] == [MODULE_NAME]
    assert summary.status is ModuleStatus.ERROR
    assert summary.exit_code == 1
    assert [f.rule_id for f in summary.all_findings()] == ["ENV003"]


def test_module_does_not_import_other_scanner_modules() -> None:
    import ast

    import GitSpark.modules.env_check.module as env_module

    assert env_module.__file__ is not None
    tree = ast.parse(Path(env_module.__file__).read_text(encoding="utf-8"))
    imported = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module}

    assert not any(name.startswith(("GitSpark.modules.secrets", "GitSpark.modules.code_hygiene")) for name in imported)
    assert "GitSpark.core.ScanSession" in imported


def test_bom_does_not_hide_the_first_variable(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, ".env.example", "API_KEY=\n")
    _write(repo, ".env", "\ufeffAPI_KEY=Zk9vQ2mX7pLw4Rt\n")

    assert run(_context(repo), ()).findings == ()




def test_target_in_build_is_checked_but_full_scan_ignores_it(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "build/.env", "API_KEY=changeme\n")

    full = run(_context(repo), ())
    target = run(_context(repo, (Path("build/.env"),)), ())

    assert full.findings == ()
    assert [finding.rule_id for finding in target.findings] == ["ENV003"]