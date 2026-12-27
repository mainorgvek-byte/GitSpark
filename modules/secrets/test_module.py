from pathlib import Path
from unittest import mock

import pytest

from GitSpark.core.ExecutionPlanner import build_plan
from GitSpark.core.Executor import execute_plan
from GitSpark.core.ModuleContracts import Finding, ModuleStatus, RunContext, Severity
from GitSpark.core.ModuleRegistry import ModuleRegistry
from GitSpark.core.RunSummary import build_summary
from GitSpark.core.ScanSession import MAX_FILE_SIZE_BYTES, SESSION_OPTION, ScanSession
from GitSpark.modules.secrets.module import MODULE_NAME, decide_status, run

PASSWORD = "Hunter2Hunter2"
SECRET_LINE = f'password = "{PASSWORD}"\n'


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


# --- обхід репозиторію та звіт ---------------------------------------------


def test_scans_repo_and_reports_secret(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "src/app.py", "import os\n" + SECRET_LINE)
    _write(repo, "README.md", "# Title\n")

    report = run(_context(repo), ())

    assert report.module_name == MODULE_NAME
    assert report.status is ModuleStatus.ERROR
    assert [(f.rule_id, f.file_path, f.line) for f in report.findings] == [("SEC010", Path("src/app.py"), 2)]
    assert report.data["files_scanned"] == 2
    assert report.errors == ()


def test_clean_repo_is_ok(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "main.py", "print('hi')\n")

    report = run(_context(repo), ())

    assert report.status is ModuleStatus.OK
    assert report.findings == ()


def test_dotenv_files_are_scanned(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, ".env", "API_KEY=Xv8Qm2LpR7wZ\n")

    assert [f.file_path for f in run(_context(repo), ()).findings] == [Path(".env")]


# --- target_files ----------------------------------------------------------


def test_target_files_limit_the_scan(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "a.py", SECRET_LINE)
    _write(repo, "b.py", SECRET_LINE)

    relative = run(_context(repo, (Path("a.py"),)), ())
    absolute = run(_context(repo, (repo / "a.py",)), ())

    for report in (relative, absolute):
        assert [f.file_path for f in report.findings] == [Path("a.py")]
        assert report.data["files_scanned"] == 1


def test_duplicate_targets_are_scanned_once(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "a.py", SECRET_LINE)

    report = run(_context(repo, (Path("a.py"), Path("./a.py"))), ())

    assert len(report.findings) == 1


def test_missing_and_directory_targets_are_skipped(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "src/a.py", SECRET_LINE)

    report = run(_context(repo, (Path("src"), Path("gone.py"))), ())

    assert report.findings == ()
    assert report.data["files_scanned"] == 0
    assert report.data["files_skipped"] == 2
    assert report.errors == ()


# --- фільтри ---------------------------------------------------------------


def test_ignored_directories_and_files_are_not_scanned(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "src/ok.py", "x = 1\n")
    for relative in (
        "node_modules/pkg/index.js", ".git/config", "dist/bundle.js", ".venv/lib/x.py",
        "__pycache__/m.py", "package-lock.json", "yarn.lock", "logo.png", "app.min.js", "bundle.js.map",
    ):  # fmt: skip
        _write(repo, relative, SECRET_LINE)

    report = run(_context(repo), ())

    assert report.findings == ()
    assert report.data["files_scanned"] == 1


def test_ignore_rules_apply_to_target_files_too(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "node_modules/x.py", SECRET_LINE)

    report = run(_context(repo, (Path("node_modules/x.py"),)), ())

    assert report.findings == ()
    assert report.data["files_scanned"] == 0


def test_large_and_binary_files_are_skipped(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "huge.txt", SECRET_LINE + "a" * MAX_FILE_SIZE_BYTES)
    _write(repo, "blob.dat", b"\x00\x01" + SECRET_LINE.encode())

    report = run(_context(repo), ())

    assert report.findings == ()
    assert report.status is ModuleStatus.OK
    assert report.data["files_scanned"] == 0
    assert report.data["files_skipped"] == 2


# --- безпечне читання ------------------------------------------------------


def test_invalid_utf8_does_not_break_the_scan(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "latin.txt", b"caf\xe9 \xff\n" + SECRET_LINE.encode())

    report = run(_context(repo), ())

    assert [(f.rule_id, f.line) for f in report.findings] == [("SEC010", 2)]


def test_unreadable_file_is_reported_and_others_still_scanned(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "a.py", SECRET_LINE)
    _write(repo, "b.py", SECRET_LINE)
    real_read_bytes = Path.read_bytes

    def flaky_read_bytes(self: Path) -> bytes:
        if self.name == "a.py":
            raise PermissionError(13, "Permission denied")
        return real_read_bytes(self)

    with mock.patch.object(Path, "read_bytes", autospec=True, side_effect=flaky_read_bytes):
        report = run(_context(repo), ())

    assert report.errors == ("a.py: Permission denied",)
    assert [f.file_path for f in report.findings] == [Path("b.py")]
    assert report.status is ModuleStatus.ERROR  # знахідка важить більше за збій читання
    assert report.data["files_scanned"] == 1


def test_read_error_alone_gives_warning(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "a.py", "x = 1\n")

    with mock.patch.object(Path, "read_bytes", side_effect=PermissionError(13, "Permission denied")):
        report = run(_context(repo), ())

    assert report.status is ModuleStatus.WARNING
    assert report.errors == ("a.py: Permission denied",)


def test_error_while_checking_file_is_reported(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "a.py", "x = 1\n")

    with mock.patch.object(Path, "is_file", side_effect=PermissionError(13, "Permission denied")):
        report = run(_context(repo), ())

    assert report.errors == ("a.py: Permission denied",)
    assert report.status is ModuleStatus.WARNING
    assert report.data["files_scanned"] == 0
    assert report.data["files_skipped"] == 0


def test_missing_repo_path_gives_error_report(tmp_path: Path) -> None:
    report = run(_context(tmp_path / "nope"), ())

    assert report.status is ModuleStatus.ERROR
    assert report.findings == ()
    assert len(report.errors) == 1


# --- безпека шляхів --------------------------------------------------------


def test_targets_outside_repo_are_skipped(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    outside = _write(tmp_path, "outside/leak.py", SECRET_LINE)

    report = run(_context(repo, (outside, Path("../outside/leak.py"))), ())

    assert report.findings == ()
    assert report.data["files_scanned"] == 0


def test_symlink_pointing_outside_repo_is_skipped(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    outside = _write(tmp_path, "outside/leak.py", SECRET_LINE)
    try:
        (repo / "link.py").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not supported here")

    report = run(_context(repo), ())

    assert report.findings == ()
    assert report.data["files_scanned"] == 0


# --- кеш за вмістом --------------------------------------------------------


def test_identical_files_are_scanned_once_but_reported_separately(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "a/x.py", SECRET_LINE)
    _write(repo, "b/y.py", SECRET_LINE)

    report = run(_context(repo), ())

    assert [(f.file_path, f.line) for f in report.findings] == [(Path("a/x.py"), 1), (Path("b/y.py"), 1)]
    assert report.data["files_scanned"] == 2
    assert report.data["cache_hits"] == 1


# --- ScanSession: спільна й приватна сесія ---------------------------------


def test_shared_session_reads_each_file_once_across_runs(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "a.py", SECRET_LINE)
    _write(repo, "b.py", "x = 1\n")
    session = ScanSession(repo_root=repo)
    context = RunContext(repo_path=repo, mode="ci", options={SESSION_OPTION: session})

    first = run(context, ())
    second = run(context, ())

    assert session.disk_reads == 2  # кожен файл прочитано з диска один раз за обидва виклики
    assert (first.data["cache_hits"], second.data["cache_hits"]) == (0, 2)
    assert second.findings == first.findings


def test_each_run_without_shared_session_starts_fresh(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "a.py", SECRET_LINE)
    _write(repo, "b.py", "x = 1\n")

    first = run(_context(repo), ())
    second = run(_context(repo), ())

    assert second.data["cache_hits"] == 0  # приватна сесія не переходить між викликами
    assert second.findings == first.findings


def test_module_honours_limits_of_the_given_session(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "big.txt", SECRET_LINE)
    session = ScanSession(repo_root=repo, max_file_size_bytes=10)
    context = RunContext(repo_path=repo, mode="ci", options={SESSION_OPTION: session})

    report = run(context, ())

    assert report.findings == ()
    assert report.data["files_skipped"] == 1
    assert session.disk_reads == 0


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
    _write(repo, "app.py", SECRET_LINE)
    registry = ModuleRegistry()
    registry.register(MODULE_NAME, run)

    result = execute_plan(build_plan(registry, _context(repo)))
    summary = build_summary(result)

    assert [r.module_name for r in result.reports] == [MODULE_NAME]
    assert summary.status is ModuleStatus.ERROR
    assert summary.exit_code == 1
    assert [f.rule_id for f in summary.all_findings()] == ["SEC010"]



def test_target_in_dist_is_checked_but_full_scan_ignores_it(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "dist/a.py", SECRET_LINE)

    full = run(_context(repo), ())
    target = run(_context(repo, (Path("dist/a.py"),)), ())

    assert full.findings == ()
    assert [finding.rule_id for finding in target.findings] == ["SEC010"]