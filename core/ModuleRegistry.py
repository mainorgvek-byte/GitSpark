"""Реєстр модулів ядра.

Лише зберігає модулі та їхній стан «увімкнено/вимкнено» зі збереженням порядку
реєстрації. Не запускає модулі і не будує план виконання: це задачі
наступних блоків ядра.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass, replace

from GitSpark.core.ModuleContracts import ModuleReport, RunContext

# Модуль: приймає контекст запуску та звіти попередніх модулів, повертає свій звіт.
ModuleFunc = Callable[[RunContext, tuple[ModuleReport, ...]], ModuleReport]

# Нижній регістр, цифри, `_`; підмодулі через крапку: "security", "security.secrets".
_NAME_RE = re.compile(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*")


class RegistryError(Exception):
    """Дублікат імені, некоректне ім'я або невідомий модуль."""


@dataclass(frozen=True)
class RegisteredModule:
    """Знімок запису реєстру. `enabled` відображає стан на момент виклику."""

    name: str
    module: ModuleFunc
    enabled: bool


class ModuleRegistry:
    """Зберігає модулі за унікальними іменами в порядку реєстрації."""

    def __init__(self) -> None:
        self._modules: dict[str, RegisteredModule] = {}

    def register(self, name: str, module: ModuleFunc, *, enabled: bool = True) -> None:
        if _NAME_RE.fullmatch(name) is None:
            raise RegistryError(f"invalid module name: {name!r}")
        if name in self._modules:
            raise RegistryError(f"module already registered: {name!r}")
        self._modules[name] = RegisteredModule(name, module, enabled)

    def enable(self, name: str) -> None:
        self._set_enabled(name, True)

    def disable(self, name: str) -> None:
        self._set_enabled(name, False)

    def get(self, name: str) -> RegisteredModule:
        try:
            return self._modules[name]
        except KeyError:
            raise RegistryError(f"unknown module: {name!r}") from None

    def list_modules(self, *, only_enabled: bool = False) -> tuple[RegisteredModule, ...]:
        return tuple(m for m in self._modules.values() if m.enabled or not only_enabled)

    def _set_enabled(self, name: str, enabled: bool) -> None:
        # Присвоєння існуючому ключу не змінює позицію в dict, тож порядок зберігається.
        self._modules[name] = replace(self.get(name), enabled=enabled)