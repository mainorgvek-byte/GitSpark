from dataclasses import FrozenInstanceError
from pathlib import Path
from unittest import mock

import pytest

from GitSpark.core.ModuleContracts import ModuleStatus, RunSummary
from GitSpark.core.ModuleContracts import Finding, ModuleReport, ModuleStatus, Severity
from GitSpark.core.ScanSession import SESSION_OPTION, ScanSession
from GitSpark.runner import (
    ScanRequest,
    ScanRequestError,
    available_module_names,
    build_context,
    run_scan,
)
PASSWORD_LINE = 'password = "Hunter2Hunter2"\n'  # secrets: SEC010
EVAL_LINE = "result = eval(user_input)\n"  # code_hygiene: HYG001


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    return repo


def _write(root: Path, relative: str, content: str) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


# --- модулі та порядок -----------------------------------------------------


def test_available_modules_have_stable_order() -> None:
    assert available_module_names() == ("secrets", "code_hygiene", "env_check")


def test_runs_all_modules_by_default_in_stable_order(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "app.py", PASSWORD_LINE + EVAL_LINE)
    _write(repo, ".env.production", "API_TOKEN=changeme\n")

    result = run_scan(ScanRequest(repo_path=repo))

    assert [r.module_name for r in result.reports] == ["secrets", "code_hygiene", "env_check"]
    assert sorted(f.rule_id for f in result.findings()) == ["ENV003", "HYG001", "SEC010"]
    assert result.status is ModuleStatus.ERROR
    assert result.exit_code == 1
    assert result.skipped_modules == ()
    assert result.repo_root == repo.resolve()


def test_selected_modules_run_in_stable_order_regardless_of_request_order(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "app.py", PASSWORD_LINE + EVAL_LINE)

    result = run_scan(ScanRequest(repo_path=repo, modules=("env_check", "secrets", "secrets")))

    assert [r.module_name for r in result.reports] == ["secrets", "env_check"]
    assert result.skipped_modules == ("code_hygiene",)
    assert result.report("code_hygiene") is None
    assert [f.rule_id for f in result.findings()] == ["SEC010"]


def test_clean_repo_is_ok(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "app.py", "print('hi')\n")

    result = run_scan(ScanRequest(repo_path=repo))

    assert result.status is ModuleStatus.OK
    assert result.exit_code == 0
    assert result.findings() == ()
    assert result.errors() == ()


def test_fail_on_warning_changes_exit_code(tmp_path: Path) -> None:
    repo = _repo(tmp_path)

    def _fake_summary(_exec_result: object, *, fail_on_warning: bool = False) -> RunSummary:
        return RunSummary(
            reports=(),
            status=ModuleStatus.WARNING,
            exit_code=1 if fail_on_warning else 0,
        )

    with mock.patch("GitSpark.runner.build_summary", side_effect=_fake_summary):
        lenient = run_scan(ScanRequest(repo_path=repo))
        strict = run_scan(ScanRequest(repo_path=repo, fail_on_warning=True))

    assert lenient.status is strict.status is ModuleStatus.WARNING
    assert (lenient.exit_code, strict.exit_code) == (0, 1)
def test_target_files_are_passed_to_modules(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "a.py", EVAL_LINE)
    _write(repo, "b.py", EVAL_LINE)

    result = run_scan(ScanRequest(repo_path=repo, modules=("code_hygiene",), target_files=(Path("a.py"),)))

    assert [f.file_path for f in result.findings()] == [Path("a.py")]


# --- валідація запиту ------------------------------------------------------


def test_unknown_modules_are_rejected_with_available_list(tmp_path: Path) -> None:
    with pytest.raises(ScanRequestError, match=r"unknown module\(s\): 'nope', 'ghost'; available: secrets"):
        run_scan(ScanRequest(repo_path=_repo(tmp_path), modules=("secrets", "nope", "ghost", "nope")))


def test_empty_module_selection_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ScanRequestError, match="no modules selected"):
        run_scan(ScanRequest(repo_path=_repo(tmp_path), modules=()))


def test_missing_repo_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ScanRequestError, match="not a directory"):
        run_scan(ScanRequest(repo_path=tmp_path / "nope"))


def test_file_instead_of_repo_is_rejected(tmp_path: Path) -> None:
    file_path = _write(tmp_path, "file.txt", "x")

    with pytest.raises(ScanRequestError, match="not a directory"):
        run_scan(ScanRequest(repo_path=file_path))


# --- ScanSession -----------------------------------------------------------


def test_one_session_for_all_modules_reads_each_file_once(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "app.py", PASSWORD_LINE)
    _write(repo, "config.yml", "debug: false\n")
    _write(repo, ".env", "PORT=8080\n")

    result = run_scan(ScanRequest(repo_path=repo))

    # secrets читає всі 3 файли, інші модулі ті самі файли беруть із сесії
    assert result.disk_reads == 3


def test_given_session_for_same_root_is_reused(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "app.py", EVAL_LINE)
    session = ScanSession(repo_root=repo)

    first = run_scan(ScanRequest(repo_path=repo, options={SESSION_OPTION: session}))
    second = run_scan(ScanRequest(repo_path=repo, options={SESSION_OPTION: session}))

    assert first.disk_reads == 1
    assert second.disk_reads == 0  # уже в пам'яті переданої сесії
    assert session.disk_reads == 1
    assert second.findings() == first.findings()


def test_session_for_another_root_is_replaced(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "app.py", EVAL_LINE)
    other = tmp_path / "other"
    other.mkdir()
    foreign = ScanSession(repo_root=other)

    result = run_scan(ScanRequest(repo_path=repo, options={SESSION_OPTION: foreign}))

    assert foreign.disk_reads == 0
    assert result.disk_reads == 1
    assert [f.rule_id for f in result.findings()] == ["HYG001"]


def test_context_keeps_request_options_and_adds_session(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    session = ScanSession(repo_root=repo)
    request = ScanRequest(repo_path=repo, mode="pre-commit", target_files=(Path("a.py"),), options={"strict": True})

    context = build_context(repo.resolve(), request, session)

    assert context.options["strict"] is True
    assert context.options[SESSION_OPTION] is session
    assert context.mode == "pre-commit"
    assert context.target_files == (Path("a.py"),)
    assert SESSION_OPTION not in request.options


# --- результат -------------------------------------------------------------


def test_errors_are_prefixed_with_module_name(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "app.py", "x = 1\n")

    with mock.patch.object(Path, "read_bytes", side_effect=PermissionError(13, "Permission denied")):
        result = run_scan(ScanRequest(repo_path=repo, modules=("secrets", "code_hygiene")))

    assert result.errors() == ("secrets: app.py: Permission denied", "code_hygiene: app.py: Permission denied")
    assert result.status is ModuleStatus.WARNING


def test_report_lookup_and_duration(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, ".env.example", "API_KEY=\n")
    _write(repo, ".env", "OTHER=1\n")

    result = run_scan(ScanRequest(repo_path=repo, modules=("env_check",)))

    env_report = result.report("env_check")
    assert env_report is not None
    assert env_report.data["missing_vars"] == ["API_KEY"]
    assert result.duration_ms >= 0


def test_result_and_request_are_frozen(tmp_path: Path) -> None:
    request = ScanRequest(repo_path=_repo(tmp_path))
    result = run_scan(request)

    with pytest.raises(FrozenInstanceError):
        setattr(result, "disk_reads", 0)    # перевіряємо саме заборону зміни
    with pytest.raises(FrozenInstanceError):
        setattr(request, "mode", "ci")    # перевіряємо саме заборону зміни


# --- явно вказані файли й файли з коміту -----------------------------------


@pytest.mark.parametrize(
    "target, reason", [("gone.py", "not found"), ("src", "is a directory"), ("../x.py", "outside the repository")]
)
def test_bad_target_file_is_a_request_error(tmp_path: Path, target: str, reason: str) -> None:
    repo = _repo(tmp_path)
    _write(repo, "src/a.py", "x = 1\n")

    with pytest.raises(ScanRequestError, match=reason):
        run_scan(ScanRequest(repo_path=repo, target_files=(Path("src/a.py"), Path(target))))


@pytest.mark.parametrize("relative", ["src/build/s.py", "dist/s.js", ".vscode/settings.json"])
def test_committable_dirs_are_checked_only_for_commits_and_targets(tmp_path: Path, relative: str) -> None:
    repo = _repo(tmp_path)
    _write(repo, relative, PASSWORD_LINE)

    def rules(request: ScanRequest) -> list[str]:
        return [finding.rule_id for finding in run_scan(request).findings()]

    assert "SEC010" in rules(ScanRequest(repo_path=repo, mode="pre-commit"))
    assert "SEC010" in rules(ScanRequest(repo_path=repo, target_files=(Path(relative),)))
    assert rules(ScanRequest(repo_path=repo)) == []


def test_node_modules_stay_ignored_in_commits(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _write(repo, "node_modules/x.js", PASSWORD_LINE)

    assert run_scan(ScanRequest(repo_path=repo, mode="pre-commit")).findings() == ()



@pytest.mark.parametrize(
    "target, reason", [("gone.py", "not found"), ("src", "is a directory"), ("../x.py", "outside the repository")]
)
def test_bad_target_file_is_a_request_error(tmp_path: Path, target: str, reason: str) -> None:
    repo = _repo(tmp_path)
    _write(repo, "src/a.py", "x = 1\n")

    with pytest.raises(ScanRequestError, match=reason):
        run_scan(ScanRequest(repo_path=repo, target_files=(Path("src/a.py"), Path(target))))