import pytest

from GitSpark.core.ModuleContracts import ModuleReport, ModuleStatus, RunContext
from GitSpark.core.ModuleRegistry import ModuleRegistry, RegistryError


def _noop(ctx: RunContext, previous: tuple[ModuleReport, ...]) -> ModuleReport:
    return ModuleReport(module_name="noop", status=ModuleStatus.OK)


def _other(ctx: RunContext, previous: tuple[ModuleReport, ...]) -> ModuleReport:
    return ModuleReport(module_name="other", status=ModuleStatus.OK)


def _names(registry: ModuleRegistry, *, only_enabled: bool = False) -> list[str]:
    return [m.name for m in registry.list_modules(only_enabled=only_enabled)]


def test_register_and_get() -> None:
    registry = ModuleRegistry()
    registry.register("git", _noop)

    entry = registry.get("git")
    assert entry.name == "git"
    assert entry.module is _noop
    assert entry.enabled is True


def test_register_disabled() -> None:
    registry = ModuleRegistry()
    registry.register("env", _noop, enabled=False)
    assert registry.get("env").enabled is False


def test_list_keeps_registration_order() -> None:
    registry = ModuleRegistry()
    for name in ("security", "git", "env", "output"):
        registry.register(name, _noop)
    assert _names(registry) == ["security", "git", "env", "output"]


def test_empty_registry() -> None:
    assert ModuleRegistry().list_modules() == ()


def test_disable_and_enable() -> None:
    registry = ModuleRegistry()
    registry.register("git", _noop)

    registry.disable("git")
    assert registry.get("git").enabled is False

    registry.enable("git")
    assert registry.get("git").enabled is True


def test_toggle_keeps_order_and_module() -> None:
    registry = ModuleRegistry()
    registry.register("a", _noop)
    registry.register("b", _other)
    registry.register("c", _noop)

    registry.disable("b")
    registry.enable("b")

    assert _names(registry) == ["a", "b", "c"]
    assert registry.get("b").module is _other


def test_only_enabled_filter() -> None:
    registry = ModuleRegistry()
    registry.register("a", _noop)
    registry.register("b", _noop, enabled=False)
    registry.register("c", _noop)

    assert _names(registry, only_enabled=True) == ["a", "c"]
    assert _names(registry) == ["a", "b", "c"]

    registry.disable("a")
    assert _names(registry, only_enabled=True) == ["c"]


def test_duplicate_name_rejected_and_original_kept() -> None:
    registry = ModuleRegistry()
    registry.register("git", _noop)

    with pytest.raises(RegistryError, match="already registered"):
        registry.register("git", _other, enabled=False)

    entry = registry.get("git")
    assert entry.module is _noop
    assert entry.enabled is True
    assert _names(registry) == ["git"]


@pytest.mark.parametrize(
    "name",
    ["", " ", "Git", "1git", "_git", "git-x", " git", "git ", "git\n", "git.", ".git", "git..x", "гіт"],
)
def test_invalid_names_rejected(name: str) -> None:
    registry = ModuleRegistry()
    with pytest.raises(RegistryError, match="invalid module name"):
        registry.register(name, _noop)
    assert registry.list_modules() == ()


@pytest.mark.parametrize("name", ["git", "security", "security.secrets", "env_check", "a1.b2.c3"])
def test_valid_names_accepted(name: str) -> None:
    registry = ModuleRegistry()
    registry.register(name, _noop)
    assert registry.get(name).name == name


def test_unknown_module_errors() -> None:
    registry = ModuleRegistry()
    with pytest.raises(RegistryError, match="unknown module"):
        registry.get("nope")
    with pytest.raises(RegistryError, match="unknown module"):
        registry.enable("nope")
    with pytest.raises(RegistryError, match="unknown module"):
        registry.disable("nope")