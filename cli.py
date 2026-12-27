"""Інтерфейс командного рядка GitSpark у стилі Git.

Тонкий шар над `GitSpark.runner`: розбирає аргументи (`argparse`), викликає
`run_scan` і форматує результат як текст або JSON. Логіки сканування тут немає.

Команди:
    gitspark scan [PATH]           сканувати репозиторій (аліас: check)
    gitspark list-modules          доступні модулі в порядку запуску
    gitspark explain RULE_ID       місце під пояснення правил (поки недоступне)
    gitspark init-hooks [--dir D]  глобальний pre-commit хук через `core.hooksPath`
    gitspark --version             версія та версія схеми JSON-звіту

Потоки: у `stdout` лише звіт (у JSON-режимі виключно валідний JSON), а повідомлення
про помилки й логи йдуть у `stderr`.

Коди виходу: 0 успіх, 1 знайдено проблеми (як `ScanRunResult.exit_code`),
2 некоректний запит, аргументи, помилка запису звіту чи встановлення хука.

Запуск: `python -m GitSpark.cli scan .`
"""

import argparse
import json
import os
import shlex
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import TextIO

from GitSpark.core.ModuleContracts import Finding, ModuleReport, Severity
from GitSpark.runner import (
    DEFAULT_MODE,
    ScanRequest,
    ScanRequestError,
    ScanRunResult,
    available_module_names,
    run_scan,
)

# ---------------------------------------------------------------------------
# Налаштування
# ---------------------------------------------------------------------------

PROG = "gitspark"
VERSION = "0.1.0"
SCHEMA_VERSION = "1.0"

EXIT_OK = 0
EXIT_USAGE = 2  # некоректний запит, аргументи, помилка запису

FORMATS = ("text", "json")

MAX_SKIPPED_SHOWN = 10  # скільки пропущених файлів перелічити в тексті (у JSON завжди всі)
HOOK_TEMPLATE = "assets/pre-commit"  # відносно пакета `GitSpark`
HOOK_NAME = "pre-commit"
HOOK_MARKER = "Installed by `gitspark init-hooks`"  # рядок у шаблоні: «цей хук наш»
HOOK_MODE = 0o755
HOOK_PYTHON_PLACEHOLDER = "@PYTHON@"  # у шаблоні: шлях до Python, з якого виконано init-hooks

# Значення, яке можна покласти в JSON. Рекурсивний тип: список/словник із таких самих значень.
JsonValue = None | bool | int | float | str | list["JsonValue"] | dict[str, "JsonValue"]

# ---------------------------------------------------------------------------
# Розібрані аргументи (типізовано, без `Any` з `argparse.Namespace`)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ScanArgs:
    """Аргументи команди `scan` / `check` після розбору."""

    path: Path
    modules: tuple[str, ...] | None
    target_files: tuple[Path, ...]
    output_format: str
    output: Path | None
    fail_on_warning: bool
    mode: str


def split_modules(values: Sequence[str] | None) -> tuple[str, ...] | None:
    """`["secrets,env_check", "code_hygiene"]` -> `("secrets", "env_check", "code_hygiene")`.

    `None` (опцію не передано) означає всі модулі. Порожній результат лишається
    порожнім: його відхилить `runner` як «не вибрано жодного модуля».
    """
    if values is None:
        return None
    names: list[str] = []
    for value in values:
        names.extend(part.strip() for part in value.split(",") if part.strip())
    return tuple(names)


def scan_args_from(namespace: argparse.Namespace) -> ScanArgs:
    """Перетворює `Namespace` на типізований `ScanArgs`."""
    modules: list[str] | None = namespace.modules
    files: list[str] | None = namespace.target_files
    output: str | None = namespace.output
    return ScanArgs(
        path=Path(str(namespace.path)),
        modules=split_modules(modules),
        target_files=tuple(Path(item) for item in files or ()),
        output_format=str(namespace.format),
        output=None if output is None else Path(output),
        fail_on_warning=bool(namespace.fail_on_warning),
        mode=str(namespace.mode),
    )


# ---------------------------------------------------------------------------
# Парсер
# ---------------------------------------------------------------------------


def add_format_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--format", choices=FORMATS, default="text", help="output format (default: text)")


def build_parser() -> argparse.ArgumentParser:
    """Парсер з усіма командами. Новий на кожен виклик: без глобального стану."""
    parser = argparse.ArgumentParser(prog=PROG, description="GitSpark: DevSecOps scanner for git repositories.")
    parser.add_argument(
        "--version", action="version", version=f"{PROG} {VERSION} (report schema {SCHEMA_VERSION})"
    )
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")

    scan = commands.add_parser(
        "scan",
        aliases=["check"],
        help="scan a repository",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "PATH goes before --modules/--files, or after a `--` separator:\n"
            "  gitspark scan . --modules secrets env_check\n"
            "  gitspark scan --modules secrets,env_check -- path/to/repo"
        ),
    )
    scan.add_argument("path", nargs="?", default=".", help="repository path (default: .)")
    scan.add_argument(
        "--modules",
        nargs="+",
        metavar="NAME",
        help="modules to run, space- or comma-separated (default: all)",
    )
    scan.add_argument(
        "--files",
        "--target-files",
        dest="target_files",
        nargs="+",
        metavar="PATH",
        help="files to check, relative to the repository (default: whole repository)",
    )
    add_format_option(scan)
    scan.add_argument("--output", metavar="FILE", help="write the report to FILE (UTF-8) instead of stdout")
    scan.add_argument("--fail-on-warning", action="store_true", help="exit with code 1 on warnings too")
    scan.add_argument("--mode", default=DEFAULT_MODE, help=f"run mode (default: {DEFAULT_MODE})")

    list_modules = commands.add_parser("list-modules", help="list available modules")
    add_format_option(list_modules)

    explain = commands.add_parser("explain", help="explain a rule (not available yet)")
    explain.add_argument("rule_id", metavar="RULE_ID", help="rule identifier, for example SEC010")

    init_hooks = commands.add_parser(
        "init-hooks",
        help="install the pre-commit hook for all repositories, or for one with --repo",
        description=(
            "Write the GitSpark pre-commit hook and point git's core.hooksPath at it: "
            "globally by default, or only for one repository with --repo."
        ),
    )
    where = init_hooks.add_mutually_exclusive_group()
    where.add_argument(
        "--repo",
        nargs="?",
        const=".",
        metavar="PATH",
        help="install only for this repository (default PATH: .)",
    )
    where.add_argument(
        "--dir",
        dest="hooks_dir",
        metavar="DIR",
        help="directory for the global hook (default: ~/.config/gitspark/hooks)",
    )
    init_hooks.add_argument(
        "--force",
        action="store_true",
        help="overwrite an existing pre-commit hook that was not installed by GitSpark",
    )
    return parser


# ---------------------------------------------------------------------------
# Серіалізація в JSON
# ---------------------------------------------------------------------------


def to_json_value(value: object) -> JsonValue:
    """Перетворює дані з `ModuleReport.data` на значення для JSON."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Path):
        return value.as_posix()
    if isinstance(value, Mapping):
        return {str(key): to_json_value(item) for key, item in value.items()}
    if isinstance(value, (set, frozenset)):
        return [to_json_value(item) for item in sorted(value, key=str)]
    if isinstance(value, (list, tuple)):
        return [to_json_value(item) for item in value]
    return str(value)


def finding_to_json(module_name: str, finding: Finding) -> dict[str, JsonValue]:
    return {
        "module": module_name,
        "rule_id": finding.rule_id,
        "severity": finding.severity.value,
        "file_path": None if finding.file_path is None else finding.file_path.as_posix(),
        "line": finding.line,
        "message": finding.message,
        "suggestion": finding.suggestion,
    }


def module_to_json(report: ModuleReport) -> dict[str, JsonValue]:
    return {
        "name": report.module_name,
        "status": report.status.value,
        "finding_count": len(report.findings),
        "errors": list(report.errors),
        "duration_ms": None if report.duration_ms is None else round(report.duration_ms, 1),
        "data": to_json_value(report.data),
    }


def result_to_json(result: ScanRunResult) -> dict[str, JsonValue]:
    """JSON-звіт прогону (схема `SCHEMA_VERSION`)."""
    findings: list[JsonValue] = [
        finding_to_json(report.module_name, finding) for report in result.reports for finding in report.findings
    ]
    modules: list[JsonValue] = [module_to_json(report) for report in result.reports]
    return {
        "schema_version": SCHEMA_VERSION,
        "gitspark_version": VERSION,
        "repo_root": result.repo_root.as_posix(),
        "status": result.status.value,
        "exit_code": result.exit_code,
        "skipped_modules": list(result.skipped_modules),
        "skipped_files": [{"file_path": item.relative_path, "reason": item.reason} for item in result.skipped_files],
        "disk_reads": result.disk_reads,
        "duration_ms": round(result.duration_ms, 1),
        "findings": findings,
        "errors": list(result.errors()),
        "modules": modules,
    }


def dump_json(document: Mapping[str, JsonValue], *, ascii_only: bool) -> str:
    """JSON з відступами. `ascii_only=True` дає чистий ASCII (безпечно для будь-якої консолі)."""
    return json.dumps(document, ensure_ascii=ascii_only, indent=2) + "\n"


# ---------------------------------------------------------------------------
# Текстовий формат
# ---------------------------------------------------------------------------


def finding_location(finding: Finding) -> str:
    if finding.file_path is None:
        return "-"
    location = finding.file_path.as_posix()
    return location if finding.line is None else f"{location}:{finding.line}"


def severity_counts(findings: Sequence[Finding]) -> str:
    """`2 error, 1 warning` (лише ненульові)."""
    parts = [
        f"{count} {severity.value}"
        for severity in (Severity.ERROR, Severity.WARNING, Severity.INFO)
        if (count := sum(1 for f in findings if f.severity is severity))
    ]
    return ", ".join(parts) if parts else "none"


def result_to_text(result: ScanRunResult) -> str:
    """Людиночитний звіт."""
    lines = [
        f"GitSpark scan: {result.repo_root.as_posix()}",
        f"Status: {result.status.value.upper()} (exit code {result.exit_code})",
        "",
        "Modules:",
    ]
    for report in result.reports:
        duration = "" if report.duration_ms is None else f"  {report.duration_ms:.0f} ms"
        lines.append(f"  {report.module_name:<14} {report.status.value:<8} {len(report.findings)} findings{duration}")
    if result.skipped_modules:
        lines.append(f"  skipped: {', '.join(result.skipped_modules)}")

    findings = [(report.module_name, finding) for report in result.reports for finding in report.findings]
    if findings:
        lines += ["", "Findings:"]
        for module_name, finding in findings:
            lines.append(
                f"  {finding.severity.value.upper():<7} {finding.rule_id:<7} {finding_location(finding)}"
                f"  [{module_name}]"
            )
            lines.append(f"          {finding.message}")
            if finding.suggestion:
                lines.append(f"          fix: {finding.suggestion}")

    errors = result.errors()
    if errors:
        lines += ["", "Errors:"]
        lines += [f"  {error}" for error in errors]
    skipped = result.skipped_files
    if skipped:
        lines += ["", f"Not checked ({len(skipped)}):"]
        lines += [f"  {item.relative_path}: {item.reason}" for item in skipped[:MAX_SKIPPED_SHOWN]]
        if len(skipped) > MAX_SKIPPED_SHOWN:
            lines.append(f"  ... and {len(skipped) - MAX_SKIPPED_SHOWN} more")

    all_findings = result.findings()
    lines += [
        "",
        f"Summary: {len(all_findings)} findings ({severity_counts(all_findings)}), "
        f"{result.disk_reads} files read, {result.duration_ms:.0f} ms",
    ]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Команди
# ---------------------------------------------------------------------------


def write_report(text: str, output: Path | None, stdout: TextIO) -> None:
    """Звіт у файл (UTF-8) або в `stdout`. `OSError` запису передається викликачеві."""
    if output is None:
        stdout.write(text)
        return
    output.write_text(text, encoding="utf-8")


def run_scan_command(args: ScanArgs, stdout: TextIO, stderr: TextIO) -> int:
    request = ScanRequest(
        repo_path=args.path,
        mode=args.mode,
        target_files=args.target_files,
        modules=args.modules,
        fail_on_warning=args.fail_on_warning,
    )
    try:
        result = run_scan(request)
    except ScanRequestError as exc:
        stderr.write(f"{PROG}: error: {exc}\n")
        return EXIT_USAGE

    if args.output_format == "json":
        report = dump_json(result_to_json(result), ascii_only=args.output is None)
    else:
        report = result_to_text(result)

    try:
        write_report(report, args.output, stdout)
    except OSError as exc:
        stderr.write(f"{PROG}: error: cannot write report to {args.output}: {exc.strerror or exc}\n")
        return EXIT_USAGE
    if args.output is not None:
        stderr.write(f"{PROG}: report written to {args.output.as_posix()}\n")
    return result.exit_code


def run_list_modules(output_format: str, stdout: TextIO) -> int:
    names = available_module_names()
    if output_format == "json":
        stdout.write(dump_json({"schema_version": SCHEMA_VERSION, "modules": list(names)}, ascii_only=True))
    else:
        stdout.write("".join(f"{name}\n" for name in names))
    return EXIT_OK


def run_explain(rule_id: str, stderr: TextIO) -> int:
    stderr.write(f"{PROG}: explain is not available yet (no rule catalog in {VERSION}): {rule_id}\n")
    return EXIT_USAGE


# ---------------------------------------------------------------------------
# init-hooks
# ---------------------------------------------------------------------------


class HookInstallError(Exception):
    """Хук не встановлено: повідомлення англійською, для користувача."""


def default_hooks_dir() -> Path:
    return Path.home() / ".config" / "gitspark" / "hooks"


def read_hook_template() -> str:
    """Шаблон хука з пакета: без BOM і з переносами `\\n` (CRLF ламає shebang)."""
    text = resources.files("GitSpark").joinpath(HOOK_TEMPLATE).read_text(encoding="utf-8")
    text = text.removeprefix("\ufeff").replace("\r\n", "\n")
    return text.replace(HOOK_PYTHON_PLACEHOLDER, shlex.quote(Path(sys.executable).as_posix()))


def write_hook(hooks_dir: Path, template: str, *, force: bool) -> Path:
    """Записує `pre-commit` у `hooks_dir` (UTF-8 без BOM, LF) і робить його виконуваним."""
    hook = hooks_dir / HOOK_NAME
    if hook.is_file() and not force:
        existing = hook.read_text(encoding="utf-8", errors="replace")
        if HOOK_MARKER not in existing:
            raise HookInstallError(
                f"{hook.as_posix()} already exists and was not installed by GitSpark; "
                "use --force to overwrite it or --dir to pick another directory"
            )
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook.write_bytes(template.encode("utf-8"))
    if os.name != "nt":
        hook.chmod(HOOK_MODE)
    return hook


def run_git_config(args: Sequence[str], *, check: bool, repo: Path | None = None) -> subprocess.CompletedProcess[str]:
    """`git config` для одного репозиторію (`repo`) або глобально (`None`)."""
    scope = ["config", "--global"] if repo is None else ["-C", str(repo), "config", "--local"]
    return subprocess.run(
        ["git", *scope, *args],
        check=check,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


def get_hooks_path(repo: Path | None) -> str | None:
    return run_git_config(["--get", "core.hooksPath"], check=False, repo=repo).stdout.strip() or None


def set_hooks_path(hooks_dir: Path, repo: Path | None) -> str | None:
    previous = get_hooks_path(repo)
    run_git_config(["core.hooksPath", hooks_dir.as_posix()], check=True, repo=repo)
    return previous


def repo_hooks_dir(repo: Path, *, force: bool) -> Path:
    """Папка `.git/hooks` репозиторію. Чужий локальний `core.hooksPath` (husky) без `force` не чіпаємо."""
    done = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--path-format=absolute", "--git-common-dir"],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if done.returncode != 0:
        raise HookInstallError(f"{repo.as_posix()} is not a git repository")
    hooks_dir = Path(done.stdout.strip()).resolve() / "hooks"
    current = get_hooks_path(repo)
    if current is not None and Path(current) != hooks_dir and not force:
        raise HookInstallError(f"this repository already uses core.hooksPath {current}; use --force to replace it")
    return hooks_dir


def run_init_hooks(
    hooks_dir: Path | None, force: bool, stdout: TextIO, stderr: TextIO, repo: Path | None = None
) -> int:
    if repo is not None:
        repo = repo.expanduser().resolve()
        try:
            hooks_dir = repo_hooks_dir(repo, force=force)
        except HookInstallError as exc:
            stderr.write(f"{PROG}: error: {exc}\n")
            return EXIT_USAGE
        except FileNotFoundError:
            stderr.write(f"{PROG}: error: git was not found on PATH; install git and run init-hooks again\n")
            return EXIT_USAGE
    scope = "--global" if repo is None else "--local"
    target = (hooks_dir or default_hooks_dir()).expanduser().resolve()
    try:
        hook = write_hook(target, read_hook_template(), force=force)
    except HookInstallError as exc:
        stderr.write(f"{PROG}: error: {exc}\n")
        return EXIT_USAGE
    except OSError as exc:
        stderr.write(f"{PROG}: error: cannot install the hook in {target.as_posix()}: {exc.strerror or exc}\n")
        return EXIT_USAGE

    try:
        previous = set_hooks_path(target, repo)
    except FileNotFoundError:
        stderr.write(f"{PROG}: error: git was not found on PATH; install git and run init-hooks again\n")
        return EXIT_USAGE
    except subprocess.CalledProcessError as exc:
        details = (exc.stderr or "").strip() or f"exit code {exc.returncode}"
        stderr.write(f"{PROG}: error: git config {scope} core.hooksPath failed: {details}\n")
        return EXIT_USAGE
    except OSError as exc:
        stderr.write(f"{PROG}: error: cannot run git: {exc.strerror or exc}\n")
        return EXIT_USAGE

    stdout.write(f"Installed pre-commit hook: {hook.as_posix()}\n")
    stdout.write(f"Set git config {scope} core.hooksPath {target.as_posix()}\n")
    if previous is not None and Path(previous).expanduser() != target:
        stdout.write(f"Replaced previous core.hooksPath: {previous}\n")
    commits = "Every `git commit`" if repo is None else f"Every `git commit` in {repo.as_posix()}"
    stdout.write(f"{commits} now scans the staged files with GitSpark (skip once: git commit --no-verify).\n")
    return EXIT_OK


# ---------------------------------------------------------------------------
# Точка входу
# ---------------------------------------------------------------------------


def exit_code_of(exc: SystemExit) -> int:
    if exc.code is None:
        return EXIT_OK
    if isinstance(exc.code, int):
        return exc.code
    return EXIT_USAGE


def main(argv: Sequence[str] | None = None) -> int:
    stdout, stderr = sys.stdout, sys.stderr
    parser = build_parser()
    try:
        namespace = parser.parse_args(argv)
    except SystemExit as exc:
        return exit_code_of(exc)

    command: str | None = namespace.command
    if command in ("scan", "check"):
        return run_scan_command(scan_args_from(namespace), stdout, stderr)
    if command == "list-modules":
        return run_list_modules(str(namespace.format), stdout)
    if command == "explain":
        return run_explain(str(namespace.rule_id), stderr)
    if command == "init-hooks":
        hooks_dir: str | None = namespace.hooks_dir
        repo: str | None = namespace.repo
        return run_init_hooks(
            None if hooks_dir is None else Path(hooks_dir),
            bool(namespace.force),
            stdout,
            stderr,
            repo=None if repo is None else Path(repo),
        )

    parser.print_help(stderr)
    return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())