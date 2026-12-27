from dataclasses import FrozenInstanceError
from pathlib import Path
from unittest import mock

import pytest

from GitSpark.core.ModuleContracts import Finding, RunContext, Severity
from GitSpark.core.ScanSession import (
    BINARY_CHECK_BYTES,
    MAX_CACHED_BYTES,
    MAX_FILE_SIZE_BYTES,
    SESSION_OPTION,
    FileContent,
    FileReadError,
    FileSkipped,
    ScanSession,
    Scanner,
    get_scan_session,
    looks_binary,
    skip_reason,
)


def _write(path: Path, content: str | bytes = "x = 1\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8", newline="\n")
    return path

def _session(
    tmp_path: Path,
    max_file_size_bytes: int = MAX_FILE_SIZE_BYTES,
    max_cached_bytes: int = MAX_CACHED_BYTES,
) -> ScanSession:
    repo = tmp_path / "repo"
    repo.mkdir()
    return ScanSession(repo_root=repo, max_file_size_bytes=max_file_size_bytes, max_cached_bytes=max_cached_bytes)


def _read_content(session: ScanSession, path: Path) -> FileContent:
    outcome = session.read(path)
    assert isinstance(outcome, FileContent)
    return outcome


def _counting_scanner(calls: list[str]) -> Scanner:
    def scanner(relative_path: str, text: str) -> tuple[Finding, ...]:
        calls.append(relative_path)
        finding = Finding(
            rule_id="R", severity=Severity.ERROR, message="m", file_path=Path(relative_path), line=1
        )
        return (finding,)

    return scanner


# --- чисті перевірки -------------------------------------------------------


@pytest.mark.parametrize(
    "data, expected",
    [
        (b"", False),
        (b"plain text", False),
        (b"a\x00b", True),
        ("key=1".encode("utf-16"), False),  # UTF-16 з BOM це текст, хоч у ньому й нулі
        (b"a" * BINARY_CHECK_BYTES + b"\x00", False),  # нуль за межею перевірки не рахується
    ],
)
def test_looks_binary(data: bytes, expected: bool) -> None:
    assert looks_binary(data) is expected


def test_skip_reason(tmp_path: Path) -> None:
    regular = _write(tmp_path / "a.py", "abcd")

    assert skip_reason(regular, max_file_size_bytes=10) is None
    assert skip_reason(regular, max_file_size_bytes=3) == "too large (4 bytes)"
    assert skip_reason(tmp_path, max_file_size_bytes=10) == "not a regular file"
    assert skip_reason(tmp_path / "missing.py", max_file_size_bytes=10) == "not a regular file"


# --- шляхи й межі репозиторію ----------------------------------------------


def test_repo_root_is_resolved(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()

    session = ScanSession(repo_root=repo / "sub" / "..")

    assert session.repo_root == repo.resolve()


def test_resolve_normalizes_paths_inside_repo(tmp_path: Path) -> None:
    session = _session(tmp_path)
    _write(session.repo_root / "a.py")

    assert session.resolve(session.repo_root / "sub" / ".." / "a.py") == session.repo_root / "a.py"
    assert session.resolve(session.repo_root / "missing.py") == session.repo_root / "missing.py"


def test_resolve_rejects_paths_outside_repo(tmp_path: Path) -> None:
    session = _session(tmp_path)
    outside = _write(tmp_path / "outside" / "leak.py")
    lookalike = _write(tmp_path / "repo2" / "x.py")  # ім'я починається з імені репозиторію

    assert session.resolve(outside) is None
    assert session.resolve(session.repo_root / ".." / "outside" / "leak.py") is None
    assert session.resolve(lookalike) is None


def test_resolve_follows_symlinks_before_checking(tmp_path: Path) -> None:
    session = _session(tmp_path)
    outside = _write(tmp_path / "outside" / "leak.py")
    inside = _write(session.repo_root / "real.py")
    try:
        (session.repo_root / "to_outside.py").symlink_to(outside)
        (session.repo_root / "to_inside.py").symlink_to(inside)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not supported here")

    assert session.resolve(session.repo_root / "to_outside.py") is None
    assert session.resolve(session.repo_root / "to_inside.py") == inside.resolve()


def test_relative_path_uses_forward_slashes(tmp_path: Path) -> None:
    session = _session(tmp_path)

    assert session.relative_path(session.repo_root / "src" / "app.py") == "src/app.py"


# --- читання: один раз за прогін -------------------------------------------


def test_read_returns_content_and_hits_disk_once(tmp_path: Path) -> None:
    session = _session(tmp_path)
    path = _write(session.repo_root / "src" / "app.py", "print('hi')\n")

    first = _read_content(session, path)
    second = _read_content(session, path)

    assert first.relative_path == "src/app.py"
    assert first.data == b"print('hi')\n"
    assert first.text() == "print('hi')\n"
    assert len(first.sha256) == 64
    assert second is first
    assert session.disk_reads == 1


def test_read_normalizes_path_before_caching(tmp_path: Path) -> None:
    session = _session(tmp_path)
    path = _write(session.repo_root / "a.py")

    _read_content(session, path)
    _read_content(session, session.repo_root / "sub" / ".." / "a.py")

    assert session.disk_reads == 1


def test_identical_files_have_identical_hash_but_separate_reads(tmp_path: Path) -> None:
    session = _session(tmp_path)
    one = _read_content(session, _write(session.repo_root / "a.py", "same"))
    two = _read_content(session, _write(session.repo_root / "b.py", "same"))

    assert one.sha256 == two.sha256
    assert (one.relative_path, two.relative_path) == ("a.py", "b.py")
    assert session.disk_reads == 2


# --- читання: пропуски -----------------------------------------------------


def test_read_skips_missing_files_and_directories_without_reading(tmp_path: Path) -> None:
    session = _session(tmp_path)
    (session.repo_root / "src").mkdir()

    assert session.read(session.repo_root / "gone.py") == FileSkipped("gone.py", "not a regular file")
    assert session.read(session.repo_root / "src") == FileSkipped("src", "not a regular file")
    assert session.disk_reads == 0


def test_read_skips_large_files_without_reading(tmp_path: Path) -> None:
    session = _session(tmp_path, max_file_size_bytes=10)
    path = _write(session.repo_root / "huge.py", "a" * 11)

    assert session.read(path) == FileSkipped("huge.py", "too large (11 bytes)")
    assert session.disk_reads == 0


def test_read_accepts_file_exactly_at_size_limit(tmp_path: Path) -> None:
    session = _session(tmp_path, max_file_size_bytes=10)

    assert isinstance(session.read(_write(session.repo_root / "ok.py", "a" * 10)), FileContent)


def test_read_skips_binary_files_and_remembers_it(tmp_path: Path) -> None:
    session = _session(tmp_path)
    path = _write(session.repo_root / "blob.dat", b"\x00\x01\x02")

    assert session.read(path) == FileSkipped("blob.dat", "binary content")
    assert session.read(path) == FileSkipped("blob.dat", "binary content")
    assert session.disk_reads == 1


def test_read_outside_repo_is_skipped_without_disk_access(tmp_path: Path) -> None:
    session = _session(tmp_path)
    outside = _write(tmp_path / "outside" / "leak.py")

    outcome = session.read(outside)

    assert isinstance(outcome, FileSkipped)
    assert outcome.reason == "outside the repository"
    assert session.disk_reads == 0


def test_read_symlink_pointing_outside_is_skipped(tmp_path: Path) -> None:
    session = _session(tmp_path)
    outside = _write(tmp_path / "outside" / "leak.py")
    try:
        (session.repo_root / "link.py").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not supported here")

    outcome = session.read(session.repo_root / "link.py")

    assert isinstance(outcome, FileSkipped)
    assert outcome.reason == "outside the repository"
    assert session.disk_reads == 0


# --- читання: помилки ------------------------------------------------------


def test_oserror_becomes_read_error_and_is_cached(tmp_path: Path) -> None:
    session = _session(tmp_path)
    path = _write(session.repo_root / "a.py")

    with mock.patch.object(Path, "read_bytes", side_effect=PermissionError(13, "Permission denied")) as fake:
        first = session.read(path)
        second = session.read(path)

    assert first == FileReadError("a.py", "Permission denied")
    assert second is first
    assert fake.call_count == 1  # збій теж «прочитано» один раз


def test_oserror_without_message_uses_exception_name(tmp_path: Path) -> None:
    session = _session(tmp_path)
    path = _write(session.repo_root / "a.py")

    with mock.patch.object(Path, "read_bytes", side_effect=OSError()):
        outcome = session.read(path)

    assert outcome == FileReadError("a.py", "OSError")


def test_oserror_while_checking_file_is_also_a_read_error(tmp_path: Path) -> None:
    session = _session(tmp_path)
    path = _write(session.repo_root / "a.py")

    with mock.patch.object(Path, "is_file", side_effect=PermissionError(13, "Permission denied")):
        outcome = session.read(path)

    assert outcome == FileReadError("a.py", "Permission denied")
    assert session.disk_reads == 0


def test_one_failing_file_does_not_affect_others(tmp_path: Path) -> None:
    session = _session(tmp_path)
    bad = _write(session.repo_root / "bad.py")
    good = _write(session.repo_root / "good.py", "ok\n")
    real_read_bytes = Path.read_bytes

    def flaky(self: Path) -> bytes:
        if self.name == "bad.py":
            raise PermissionError(13, "Permission denied")
        return real_read_bytes(self)

    with mock.patch.object(Path, "read_bytes", autospec=True, side_effect=flaky):
        assert isinstance(session.read(bad), FileReadError)
        assert isinstance(session.read(good), FileContent)


def test_invalid_utf8_is_replaced_not_raised(tmp_path: Path) -> None:
    session = _session(tmp_path)
    content = _read_content(session, _write(session.repo_root / "latin.txt", b"caf\xe9\n"))

    assert content.text() == "caf\ufffd\n"


# --- ліміт пам'яті ---------------------------------------------------------


def test_zero_cache_limit_rereads_but_returns_equal_content(tmp_path: Path) -> None:
    session = _session(tmp_path, max_cached_bytes=0)
    path = _write(session.repo_root / "a.py", "abc")

    first = session.read(path)
    second = session.read(path)

    assert first == second
    assert session.disk_reads == 2


def test_cache_limit_keeps_only_what_fits(tmp_path: Path) -> None:
    session = _session(tmp_path, max_cached_bytes=10)
    a = _write(session.repo_root / "a.py", "a" * 6)
    b = _write(session.repo_root / "b.py", "b" * 6)  # разом 12 байтів: не вміщається

    session.read(a)
    session.read(b)
    session.read(a)  # з кешу
    session.read(b)  # знову з диска

    assert session.disk_reads == 3


# --- кеш результатів сканування --------------------------------------------


def test_same_module_and_content_is_scanned_once(tmp_path: Path) -> None:
    session = _session(tmp_path)
    one = _read_content(session, _write(session.repo_root / "a.py", "same"))
    two = _read_content(session, _write(session.repo_root / "b.py", "same"))
    calls: list[str] = []
    scanner = _counting_scanner(calls)

    first = session.scan("secrets", one, scanner)
    second = session.scan("secrets", two, scanner)

    assert calls == ["a.py"]
    assert (first.from_cache, second.from_cache) == (False, True)


def test_cache_hit_gets_the_current_file_path(tmp_path: Path) -> None:
    session = _session(tmp_path)
    one = _read_content(session, _write(session.repo_root / "a" / "x.py", "same"))
    two = _read_content(session, _write(session.repo_root / "b" / "y.py", "same"))
    scanner = _counting_scanner([])

    first = session.scan("secrets", one, scanner)
    second = session.scan("secrets", two, scanner)

    assert [f.file_path for f in first.findings] == [Path("a/x.py")]
    assert [f.file_path for f in second.findings] == [Path("b/y.py")]
    assert second.findings[0].line == first.findings[0].line


def test_scan_cache_is_separate_for_each_module(tmp_path: Path) -> None:
    session = _session(tmp_path)
    content = _read_content(session, _write(session.repo_root / "a.py", "same"))
    calls: list[str] = []
    scanner = _counting_scanner(calls)

    results = [
        session.scan("secrets", content, scanner),
        session.scan("code_hygiene", content, scanner),
        session.scan("secrets", content, scanner),
    ]

    assert len(calls) == 2
    assert [r.from_cache for r in results] == [False, False, True]


def test_different_content_is_scanned_separately(tmp_path: Path) -> None:
    session = _session(tmp_path)
    one = _read_content(session, _write(session.repo_root / "a.py", "one"))
    two = _read_content(session, _write(session.repo_root / "b.py", "two"))
    calls: list[str] = []
    scanner = _counting_scanner(calls)

    session.scan("secrets", one, scanner)
    session.scan("secrets", two, scanner)

    assert calls == ["a.py", "b.py"]


def test_scan_cache_works_even_when_content_is_not_kept_in_memory(tmp_path: Path) -> None:
    session = _session(tmp_path, max_cached_bytes=0)
    path = _write(session.repo_root / "a.py", "same")
    calls: list[str] = []
    scanner = _counting_scanner(calls)

    first = session.scan("secrets", _read_content(session, path), scanner)
    second = session.scan("secrets", _read_content(session, path), scanner)  # файл прочитано знову

    assert session.disk_reads == 2
    assert len(calls) == 1
    assert (first.from_cache, second.from_cache) == (False, True)


def test_scanner_receives_decoded_text(tmp_path: Path) -> None:
    session = _session(tmp_path)
    content = _read_content(session, _write(session.repo_root / "a.py", "hello"))
    seen: list[str] = []

    def scanner(relative_path: str, text: str) -> tuple[Finding, ...]:
        seen.append(text)
        return ()

    result = session.scan("secrets", content, scanner)

    assert seen == ["hello"]
    assert result.findings == ()


# --- отримання сесії з контексту -------------------------------------------


def _context(repo: Path, options: dict[str, object] | None = None) -> RunContext:
    return RunContext(repo_path=repo, mode="ci", options=options or {})


def test_get_scan_session_returns_shared_session_from_options(tmp_path: Path) -> None:
    session = _session(tmp_path)
    context = _context(session.repo_root, {SESSION_OPTION: session})

    assert get_scan_session(context) is session


def test_get_scan_session_creates_private_session_when_missing(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    context = _context(repo)

    one = get_scan_session(context)
    two = get_scan_session(context)

    assert one.repo_root == repo.resolve()
    assert one is not two


def test_get_scan_session_ignores_session_of_another_repo(tmp_path: Path) -> None:
    session = _session(tmp_path)
    other = tmp_path / "other"
    other.mkdir()

    result = get_scan_session(_context(other, {SESSION_OPTION: session}))

    assert result is not session
    assert result.repo_root == other.resolve()


def test_get_scan_session_ignores_foreign_option_value(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()

    result = get_scan_session(_context(repo, {SESSION_OPTION: "not a session"}))

    assert isinstance(result, ScanSession)


def test_read_outcomes_are_frozen() -> None:
    skipped = FileSkipped("a.py", "binary content")

    with pytest.raises(FrozenInstanceError):
        skipped.reason = "other"  # type: ignore[misc]


# --- кодування за BOM і перелік пропущених ---------------------------------


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16", "utf-32"])
def test_text_is_decoded_by_bom(tmp_path: Path, encoding: str) -> None:
    session = _session(tmp_path)
    path = _write(session.repo_root / ".env", "ПАРОЛЬ=1\n".encode(encoding))

    assert _read_content(session, path).text() == "ПАРОЛЬ=1\n"


def test_skipped_files_lists_unchecked_but_not_missing(tmp_path: Path) -> None:
    session = _session(tmp_path, max_file_size_bytes=10)
    _write(session.repo_root / "huge.py", "x" * 11)
    _write(session.repo_root / "blob.dat", b"\x00")
    for name in ("huge.py", "blob.dat", "gone.py"):
        session.read(session.repo_root / name)

    assert session.skipped_files() == (
        FileSkipped("blob.dat", "binary content"),
        FileSkipped("huge.py", "too large (11 bytes)"),
    )
