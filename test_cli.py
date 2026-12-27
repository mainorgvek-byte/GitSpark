import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from GitSpark.cli import HOOK_MARKER, SCHEMA_VERSION, VERSION, main, read_hook_template, split_modules, to_json_value
from GitSpark.runner import available_module_names

EVAL_LINE = "result = eval(user_input)\n"  # code_hygiene: HYG001, ERROR
WARNING_CONFIG = "debug: true\n"  # env_check: ENV004, WARNING


def _repo(tmp_path: Path, files: dict[str, str] | None = None) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    for relative, content in (files or {}).items():
        path = repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return repo


def _json_stdout(capsys: pytest.CaptureFixture[str]) -> dict[str, object]:
    out = capsys.readouterr().out
    document = json.loads(out)  # увесь stdout має бути одним JSON-документом
    assert isinstance(document, dict)
    return document


def _as_dict(value: object) -> dict[str, object]:
    """Звужує тип значення з JSON до словника (з перевіркою)."""
    assert isinstance(value, dict)
    return value


def _records(value: object) -> list[dict[str, object]]:
    """Звужує тип значення з JSON до списку словників (з перевіркою)."""
    assert isinstance(value, list)
    return [_as_dict(item) for item in value]


# --- scan / check: коди виходу ---------------------------------------------


@pytest.mark.parametrize("command", ["scan", "check"])
def test_clean_repo_exits_0(tmp_path: Path, capsys: pytest.CaptureFixture[str], command: str) -> None:
    repo = _repo(tmp_path, {"app.py": "print('hi')\n"})

    code = main([command, str(repo)])

    out = capsys.readouterr().out
    assert code == 0
    assert "Status: OK (exit code 0)" in out


@pytest.mark.parametrize("command", ["scan", "check"])
def test_findings_exit_1_with_text_report(tmp_path: Path, capsys: pytest.CaptureFixture[str], command: str) -> None:
    repo = _repo(tmp_path, {"src/app.py": "import os\n" + EVAL_LINE})

    code = main([command, str(repo)])

    out = capsys.readouterr().out
    assert code == 1
    assert "Status: ERROR (exit code 1)" in out
    assert "HYG001" in out
    assert "src/app.py:2" in out
    assert "[code_hygiene]" in out


def test_fail_on_warning(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = _repo(tmp_path, {".env.example": "API_KEY=\n", ".env": "OTHER=1\n"})

    lenient = main(["scan", str(repo)])
    strict = main(["scan", str(repo), "--fail-on-warning"])

    capsys.readouterr()
    assert (lenient, strict) == (0, 1)


def test_default_path_is_current_directory(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path, {"app.py": EVAL_LINE})
    monkeypatch.chdir(repo)

    code = main(["scan", "--format", "json"])

    assert code == 1
    assert _json_stdout(capsys)["repo_root"] == repo.resolve().as_posix()


# --- JSON ------------------------------------------------------------------


def test_json_stdout_is_pure_json_with_schema_fields(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = _repo(tmp_path, {"src/app.py": EVAL_LINE, ".env.example": "API_KEY=\n", ".env": "OTHER=1\n"})

    code = main(["scan", str(repo), "--format", "json"])

    document = _json_stdout(capsys)
    assert code == 1
    assert set(document) >= {
        "schema_version", "repo_root", "status", "exit_code", "skipped_modules",
        "disk_reads", "duration_ms", "findings", "errors", "modules",
    }  # fmt: skip
    assert document["schema_version"] == SCHEMA_VERSION
    assert document["status"] == "error"
    assert document["exit_code"] == 1
    assert document["skipped_modules"] == []
    assert document["errors"] == []
    assert isinstance(document["disk_reads"], int)

    findings = _records(document["findings"])
    hygiene = [f for f in findings if f["rule_id"] == "HYG001"]
    assert hygiene == [
        {
            "module": "code_hygiene",
            "rule_id": "HYG001",
            "severity": "error",
            "file_path": "src/app.py",
            "line": 1,
            "message": "Use of eval executes arbitrary code",
            "suggestion": hygiene[0]["suggestion"],
        }
    ]
    env_missing = [f for f in findings if f["rule_id"] == "ENV001"]
    assert env_missing[0]["line"] is None  # ключа взагалі немає у файлі


def test_json_modules_section(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = _repo(tmp_path, {".env.example": "API_KEY=\n", ".env": "OTHER=1\n"})

    main(["scan", str(repo), "--format", "json", "--modules", "env_check"])

    modules = _records(_json_stdout(capsys)["modules"])
    assert [m["name"] for m in modules] == ["env_check"]
    env = modules[0]
    assert env["status"] == "warning"
    assert env["finding_count"] == 1
    data = _as_dict(env["data"])
    assert data["missing_vars"] == ["API_KEY"]
    assert data["env_files"] == [".env"]


def test_json_stderr_carries_errors_not_stdout(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["scan", str(tmp_path / "missing"), "--format", "json"])

    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "not a directory" in captured.err


def test_json_stdout_is_ascii_safe(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = _repo(tmp_path, {"папка/app.py": EVAL_LINE})

    main(["scan", str(repo), "--format", "json", "--modules", "code_hygiene"])

    out = capsys.readouterr().out
    assert out.isascii()
    findings = _records(json.loads(out)["findings"])
    assert findings[0]["file_path"] == "папка/app.py"


# --- --modules і --files ---------------------------------------------------


@pytest.mark.parametrize(
    "module_args",
    [["--modules", "env_check", "secrets"], ["--modules", "secrets,env_check"], ["--modules=secrets,env_check"]],
)
def test_modules_option(tmp_path: Path, capsys: pytest.CaptureFixture[str], module_args: list[str]) -> None:
    repo = _repo(tmp_path, {"app.py": EVAL_LINE})

    code = main(["scan", str(repo), "--format", "json", *module_args])

    document = _json_stdout(capsys)
    assert code == 0  # code_hygiene не запускався, тож eval не знайдено
    assert [m["name"] for m in _records(document["modules"])] == ["secrets", "env_check"]
    assert document["skipped_modules"] == ["code_hygiene"]


def test_path_after_multi_value_option_needs_double_dash(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = _repo(tmp_path, {"app.py": EVAL_LINE})

    code = main(["scan", "--format", "json", "--modules", "code_hygiene", "--", str(repo)])

    assert code == 1
    assert _json_stdout(capsys)["repo_root"] == repo.resolve().as_posix()


def test_scan_help_explains_path_placement(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", "--help"]) == 0
    assert "--modules secrets,env_check -- path/to/repo" in capsys.readouterr().out


def test_unknown_module_exits_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = _repo(tmp_path)

    code = main(["scan", str(repo), "--modules", "secrets,nope"])

    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "unknown module(s): 'nope'" in captured.err
    assert "available: secrets, code_hygiene, env_check" in captured.err


def test_empty_modules_value_exits_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["scan", str(_repo(tmp_path)), "--modules", ","])

    assert code == 2
    assert "no modules selected" in capsys.readouterr().err


@pytest.mark.parametrize("option", ["--files", "--target-files"])
def test_files_option_limits_scan(tmp_path: Path, capsys: pytest.CaptureFixture[str], option: str) -> None:
    repo = _repo(tmp_path, {"a.py": EVAL_LINE, "b.py": EVAL_LINE, "c.py": EVAL_LINE})

    main(["scan", str(repo), "--format", "json", "--modules", "code_hygiene", option, "a.py", "c.py"])

    findings = _records(_json_stdout(capsys)["findings"])
    assert [f["file_path"] for f in findings] == ["a.py", "c.py"]


# --- --output --------------------------------------------------------------


def test_output_writes_json_file_and_keeps_stdout_empty(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = _repo(tmp_path, {"папка/app.py": EVAL_LINE})
    report = tmp_path / "report.json"

    code = main(["scan", str(repo), "--format", "json", "--output", str(report)])

    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert "report written to" in captured.err
    text = report.read_text(encoding="utf-8")
    assert "папка/app.py" in text  # у файлі повний UTF-8, без \u-екранування
    assert json.loads(text)["status"] == "error"


def test_output_writes_text_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = _repo(tmp_path, {"app.py": "x = 1\n"})
    report = tmp_path / "report.txt"

    code = main(["scan", str(repo), "--output", str(report)])

    assert code == 0
    assert capsys.readouterr().out == ""
    assert report.read_text(encoding="utf-8").startswith("GitSpark scan:")


def test_output_write_error_exits_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = _repo(tmp_path, {"app.py": "x = 1\n"})

    code = main(["scan", str(repo), "--output", str(tmp_path / "no_such_dir" / "report.txt")])

    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "cannot write report" in captured.err


# --- аргументи -------------------------------------------------------------


def test_invalid_format_exits_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["scan", str(_repo(tmp_path)), "--format", "xml"])

    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "invalid choice" in captured.err


def test_no_command_prints_help_to_stderr_and_exits_2(capsys: pytest.CaptureFixture[str]) -> None:
    code = main([])

    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "usage: gitspark" in captured.err


def test_help_exits_0(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--help"]) == 0
    assert "scan" in capsys.readouterr().out


def test_mode_is_accepted(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", str(_repo(tmp_path)), "--mode", "pre-commit"]) == 0
    capsys.readouterr()


# --- list-modules, --version, explain --------------------------------------


def test_list_modules_text(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["list-modules"]) == 0
    assert capsys.readouterr().out.split() == list(available_module_names())


def test_list_modules_json(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["list-modules", "--format", "json"]) == 0
    assert _json_stdout(capsys) == {"schema_version": SCHEMA_VERSION, "modules": ["secrets", "code_hygiene", "env_check"]}


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--version"]) == 0
    out = capsys.readouterr().out
    assert VERSION in out
    assert f"schema {SCHEMA_VERSION}" in out


def test_explain_is_not_available_yet(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["explain", "SEC010"])

    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "not available yet" in captured.err


# --- допоміжні функції -----------------------------------------------------


def test_split_modules() -> None:
    assert split_modules(None) is None
    assert split_modules(["a, b", "c", ","]) == ("a", "b", "c")
    assert split_modules([","]) == ()


def test_to_json_value() -> None:
    assert to_json_value({"p": Path("a") / "b", "t": (1, "x"), "s": frozenset({"b", "a"}), "n": None}) == {
        "p": "a/b",
        "t": [1, "x"],
        "s": ["a", "b"],
        "n": None,
    }
    fallback = to_json_value(object())
    assert isinstance(fallback, str)
    assert fallback.startswith("<object")


# --- init-hooks ------------------------------------------------------------
# Глобальний конфіг git підміняємо через GIT_CONFIG_GLOBAL, а HOME/USERPROFILE ведуть
# у tmp_path: справжній ~/.gitconfig і ~/.config користувача тести не чіпають.

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


@pytest.fixture
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    gitconfig = home / "gitconfig"
    gitconfig.write_text("", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(gitconfig))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    return home


def _global_hooks_path() -> str:
    done = subprocess.run(
        ["git", "config", "--global", "--get", "core.hooksPath"], capture_output=True, text=True, check=False
    )
    return done.stdout.strip()


def test_hook_template_is_packaged_lf_without_bom() -> None:
    template = read_hook_template()
    assert template.startswith("#!/bin/sh\n")
    assert "\r" not in template
    assert HOOK_MARKER in template


@needs_git
def test_init_hooks_default_dir(isolated_home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["init-hooks"])

    hooks_dir = (isolated_home / ".config" / "gitspark" / "hooks").resolve()
    hook = hooks_dir / "pre-commit"
    out = capsys.readouterr().out
    assert code == 0
    assert hook.read_bytes() == read_hook_template().encode("utf-8")  # UTF-8 без BOM, LF
    assert not hook.read_bytes().startswith(b"\xef\xbb\xbf")
    if os.name != "nt":
        assert hook.stat().st_mode & 0o777 == 0o755
    assert _global_hooks_path() == hooks_dir.as_posix()
    assert "core.hooksPath" in out


@needs_git
def test_init_hooks_custom_dir_and_previous_value(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    subprocess.run(["git", "config", "--global", "core.hooksPath", "/old/hooks"], check=True)
    hooks_dir = tmp_path / "custom hooks"

    code = main(["init-hooks", "--dir", str(hooks_dir)])

    assert code == 0
    assert (hooks_dir / "pre-commit").is_file()
    assert _global_hooks_path() == hooks_dir.resolve().as_posix()
    assert "Replaced previous core.hooksPath: /old/hooks" in capsys.readouterr().out


@needs_git
def test_init_hooks_is_idempotent(isolated_home: Path, tmp_path: Path) -> None:
    hooks_dir = tmp_path / "hooks"
    assert main(["init-hooks", "--dir", str(hooks_dir)]) == 0
    assert main(["init-hooks", "--dir", str(hooks_dir)]) == 0  # свій хук оновлюється без --force


@needs_git
def test_init_hooks_keeps_foreign_hook_without_force(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    hooks_dir = tmp_path / "hooks"
    hooks_dir.mkdir()
    foreign = hooks_dir / "pre-commit"
    foreign.write_text("#!/bin/sh\necho mine\n", encoding="utf-8")

    code = main(["init-hooks", "--dir", str(hooks_dir)])

    assert code == 2
    assert foreign.read_text(encoding="utf-8") == "#!/bin/sh\necho mine\n"
    assert "--force" in capsys.readouterr().err
    assert _global_hooks_path() == ""  # git config не чіпали

    assert main(["init-hooks", "--dir", str(hooks_dir), "--force"]) == 0
    assert HOOK_MARKER in foreign.read_text(encoding="utf-8")


def test_init_hooks_without_git_exits_2(
    isolated_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    empty_bin = tmp_path / "empty-bin"
    empty_bin.mkdir()
    monkeypatch.setenv("PATH", str(empty_bin))

    code = main(["init-hooks", "--dir", str(tmp_path / "hooks")])

    assert code == 2
    assert "git was not found" in capsys.readouterr().err


@needs_git
def test_init_hooks_git_config_failure_exits_2(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (isolated_home / "gitconfig").write_text("[broken", encoding="utf-8")  # git відмовиться писати

    code = main(["init-hooks", "--dir", str(tmp_path / "hooks")])

    assert code == 2
    assert "core.hooksPath failed" in capsys.readouterr().err


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, check=False)


@needs_git
@pytest.mark.skipif(os.name == "nt" or shutil.which("sh") is None, reason="needs a POSIX shell")
def test_installed_hook_blocks_commit_with_findings(
    isolated_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Шим `gitspark` у PATH запускає CLI з цього checkout-у тим самим інтерпретатором.
    project_root = Path(__file__).resolve().parent.parent
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    shim = bin_dir / "gitspark"
    shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" -m GitSpark.cli "$@"\n', encoding="utf-8")
    shim.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("PYTHONPATH", str(project_root))
    assert main(["init-hooks", "--dir", str(tmp_path / "hooks")]) == 0

    repo = _repo(tmp_path, {"clean.py": "print('ok')\n", "bad file.py": EVAL_LINE})
    for args in (["init", "-q"], ["config", "user.email", "t@example.com"], ["config", "user.name", "t"]):
        assert _git(repo, *args).returncode == 0

    _git(repo, "add", "clean.py")
    assert _git(repo, "commit", "-q", "-m", "clean").returncode == 0  # незастейджений bad file.py не заважає

    _git(repo, "add", "bad file.py")
    blocked = _git(repo, "commit", "-q", "-m", "bad")
    assert blocked.returncode != 0
    assert "HYG001" in blocked.stdout + blocked.stderr


def test_unchecked_files_are_reported(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = _repo(tmp_path, {"big.py": "x" * (1024 * 1024 + 1)})

    assert main(["scan", str(repo)]) == 0
    text = capsys.readouterr().out

    assert "Not checked (1):" in text
    assert "big.py: too large" in text



# --- init-hooks --repo -----------------------------------------------------


def _git_repo(tmp_path: Path, files: dict[str, str]) -> Path:
    repo = _repo(tmp_path, files)
    for args in (["init", "-q"], ["config", "user.email", "t@example.com"], ["config", "user.name", "t"]):
        assert _git(repo, *args).returncode == 0
    return repo


@needs_git
def test_init_hooks_repo_does_not_touch_global_config(isolated_home: Path, tmp_path: Path) -> None:
    repo = _git_repo(tmp_path, {})

    assert main(["init-hooks", "--repo", str(repo)]) == 0

    assert (repo / ".git" / "hooks" / "pre-commit").is_file()
    assert _git(repo, "config", "--local", "core.hooksPath").stdout.strip().endswith(".git/hooks")
    assert _global_hooks_path() == ""


@needs_git
def test_init_hooks_repo_keeps_foreign_hooks_path(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _git_repo(tmp_path, {})
    _git(repo, "config", "core.hooksPath", ".husky")

    assert main(["init-hooks", "--repo", str(repo)]) == 2
    assert ".husky" in capsys.readouterr().err
    assert _git(repo, "config", "core.hooksPath").stdout.strip() == ".husky"


@needs_git
def test_init_hooks_repo_requires_a_repository(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["init-hooks", "--repo", str(tmp_path)]) == 2
    assert "is not a git repository" in capsys.readouterr().err


@needs_git
def test_repo_hook_blocks_commit(isolated_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PYTHONPATH", str(Path(__file__).resolve().parent.parent))
    repo = _git_repo(tmp_path, {"bad.py": EVAL_LINE})
    assert main(["init-hooks", "--repo", str(repo)]) == 0

    _git(repo, "add", "bad.py")
    blocked = _git(repo, "commit", "-q", "-m", "bad")

    assert blocked.returncode != 0
    assert "HYG001" in blocked.stdout + blocked.stderr