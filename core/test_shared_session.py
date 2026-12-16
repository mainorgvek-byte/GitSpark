"""Інтеграційні перевірки над обома модулями: незалежність і спільна сесія."""

import ast
from pathlib import Path
from unittest import mock

from GitSpark.core.ModuleContracts import RunContext
from GitSpark.core.ScanSession import SESSION_OPTION, ScanSession
from GitSpark.modules.code_hygiene import module as hygiene_module
from GitSpark.modules.secrets import module as secrets_module

# Один файл, який зачіпає правила обох модулів: пароль (secrets) і eval (code_hygiene).
BAD_CODE = 'password = "Hunter2Hunter2"\nresult = eval(user_input)\n'


def _imported_modules(module_file: str | None) -> set[str]:
    """Імена всіх модулів, які імпортує файл (за синтаксичним деревом, без виконання)."""
    assert module_file is not None
    tree = ast.parse(Path(module_file).read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module is not None:
            names.add(node.module)
        elif isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
    return names


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(BAD_CODE, encoding="utf-8")
    (repo / "util.py").write_text("x = 1\n", encoding="utf-8")
    return repo


def test_modules_do_not_import_each_other_but_both_use_scan_session() -> None:
    secrets_imports = _imported_modules(secrets_module.__file__)
    hygiene_imports = _imported_modules(hygiene_module.__file__)

    assert not any(name.startswith("GitSpark.modules.code_hygiene") for name in secrets_imports)
    assert not any(name.startswith("GitSpark.modules.secrets") for name in hygiene_imports)
    assert "GitSpark.core.ScanSession" in secrets_imports
    assert "GitSpark.core.ScanSession" in hygiene_imports


def test_two_modules_with_one_session_read_each_file_once(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    session = ScanSession(repo_root=repo)
    context = RunContext(repo_path=repo, mode="ci", options={SESSION_OPTION: session})

    secrets_report = secrets_module.run(context, ())
    hygiene_report = hygiene_module.run(context, (secrets_report,))

    assert session.disk_reads == 2  # app.py і util.py: по одному читанню на файл
    assert [f.rule_id for f in secrets_report.findings] == ["SEC010"]
    assert [f.rule_id for f in hygiene_report.findings] == ["HYG001"]


def test_without_shared_session_each_module_reads_files_itself(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    context = RunContext(repo_path=repo, mode="ci")
    real_read_bytes = Path.read_bytes
    reads: list[str] = []

    def counting_read_bytes(self: Path) -> bytes:
        reads.append(self.name)
        return real_read_bytes(self)

    with mock.patch.object(Path, "read_bytes", autospec=True, side_effect=counting_read_bytes):
        secrets_module.run(context, ())
        hygiene_module.run(context, ())

    assert len(reads) == 4  # 2 файли × 2 модулі: сесії приватні