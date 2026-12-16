"""Портативний GUI GitSpark на tkinter.

Тонкий шар над `GitSpark.runner`: вибір папки, вибір модулів, запуск сканування у
фоновому потоці й показ текстового звіту (того самого, що друкує CLI:
`GitSpark.cli.result_to_text`). Логіки сканування тут немає.

Запуск:
    python GitSpark/gitspark_gui.py        (напряму; корінь проєкту додається в sys.path)
    python -m GitSpark.gitspark_gui        (як модуль, з кореня проєкту)

Збірка в один .exe (з кореня проєкту, де лежить папка GitSpark):
    pyinstaller --onefile --windowed --name GitSpark --paths . GitSpark/gitspark_gui.py

Потоки: сканування йде в `threading.Thread`, а віджети змінює лише головний потік.
Фоновий потік лише передає йому функцію через `root.after(0, ...)`.
"""

import sys
import threading
import time
import traceback
import tkinter as tk
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from tkinter import font as tkfont
from tkinter.scrolledtext import ScrolledText


def _ensure_package_importable() -> None:
    """Дає змогу запускати файл напряму: `python GitSpark/gitspark_gui.py`.

    Тоді Python бачить лише папку `GitSpark/`, а не її батька, і `import GitSpark` не
    знайшовся б. Додаємо корінь проєкту в `sys.path`. У зібраному .exe (PyInstaller
    ставить `sys.frozen`) і при `python -m` це не потрібно.
    """
    if getattr(sys, "frozen", False) or __package__:
        return
    project_root = str(Path(__file__).resolve().parent.parent)
    if project_root not in sys.path:
        sys.path.insert(0, project_root)


_ensure_package_importable()

from GitSpark.cli import VERSION, result_to_text  # noqa: E402  (після налаштування sys.path)
from GitSpark.runner import (  # noqa: E402
    ScanRequest,
    ScanRequestError,
    available_module_names,
    run_scan,
)

# ---------------------------------------------------------------------------
# Налаштування
# ---------------------------------------------------------------------------

WINDOW_TITLE = f"GitSpark {VERSION}"
WINDOW_SIZE = "900x640"

# Іконка вікна. Шляхи відносно папки `GitSpark/` (у .exe відносно `sys._MEIPASS`).
# УТОЧНИ імена під свої файли в `GitSpark/assets/`.
ICON_ICO = "png/b3012c75-1fa1-46ab-aa95-5968d50d1e65.ico"  # Windows: `iconbitmap`
ICON_PNG = "png/gitspark.png"  # запасний варіант і Linux/macOS: `iconphoto` (необов'язковий)

# Ідентифікатор програми для панелі задач Windows: без нього при запуску зі
# скрипта там показується іконка python.exe, а не іконка вікна.
WINDOWS_APP_ID = "GitSpark.Scanner"
GUI_MODE = "gui"  # `RunContext.mode` для запусків із GUI

# Колір індикатора для кожного стану.
STATUS_COLORS: dict[str, str] = {
    "OK": "#1a7f37",
    "WARNING": "#9a6700",
    "ERROR": "#cf222e",
    "BUSY": "#0969da",
    "IDLE": "#57606a",
}

# ---------------------------------------------------------------------------
# Сканування (без tkinter: виконується у фоновому потоці)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ScanOutcome:
    """Те, що фоновий потік передає вікну: статус, текст звіту й час."""

    status: str  # "OK" / "WARNING" / "ERROR"
    report: str
    duration_ms: float


def elapsed_ms(started: float) -> float:
    return (time.perf_counter() - started) * 1000


def run_scan_job(repo_path: Path, modules: tuple[str, ...]) -> ScanOutcome:
    """Сканує репозиторій вибраними модулями. Ніколи не кидає винятків.

    Некоректний запит (немає папки тощо) і будь-який непередбачений збій стають
    звітом зі статусом ERROR: інакше фоновий потік упав би мовчки, а вікно
    назавжди лишилось би в стані «Сканування...».
    """
    started = time.perf_counter()
    try:
        result = run_scan(ScanRequest(repo_path=repo_path, mode=GUI_MODE, modules=modules))
    except ScanRequestError as exc:
        return ScanOutcome("ERROR", f"Не вдалося запустити сканування:\n{exc}\n", elapsed_ms(started))
    except Exception:  # останній рубіж: показати збій у вікні, а не загубити його
        details = traceback.format_exc()
        return ScanOutcome("ERROR", f"Непередбачена помилка під час сканування:\n\n{details}", elapsed_ms(started))
    return ScanOutcome(result.status.value.upper(), result_to_text(result), result.duration_ms)


def format_duration(duration_ms: float) -> str:
    """`850 мс` або `2.4 с`."""
    if duration_ms < 1000:
        return f"{duration_ms:.0f} мс"
    return f"{duration_ms / 1000:.1f} с"


# ---------------------------------------------------------------------------
# Вікно
# ---------------------------------------------------------------------------


class GitSparkApp:
    """Головне вікно. Усі віджети змінюються лише в головному потоці."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.path_var = tk.StringVar(value=str(Path.cwd()))
        self.module_vars: dict[str, tk.BooleanVar] = {
            name: tk.BooleanVar(value=True) for name in available_module_names()
        }
        self.status_var = tk.StringVar()
        self.time_var = tk.StringVar()
        self.scanning = False
        # Віджети, які вимикаються на час сканування.
        self.inputs: list[ttk.Entry | ttk.Button | ttk.Checkbutton] = []

        root.title(WINDOW_TITLE)
        root.geometry(WINDOW_SIZE)
        root.minsize(640, 420)
        self._build_widgets()
        self._set_status("IDLE", "Готово")

    # --- побудова інтерфейсу ---

    def _build_widgets(self) -> None:
        main = ttk.Frame(self.root, padding=10)
        main.pack(fill="both", expand=True)
        main.columnconfigure(1, weight=1)
        main.rowconfigure(3, weight=1)

        # Рядок 0: шлях до репозиторію.
        ttk.Label(main, text="Репозиторій:").grid(row=0, column=0, sticky="w", padx=(0, 8))
        path_entry = ttk.Entry(main, textvariable=self.path_var)
        path_entry.grid(row=0, column=1, sticky="ew")
        browse = ttk.Button(main, text="Огляд...", command=self.browse)
        browse.grid(row=0, column=2, padx=(8, 0))

        # Рядок 1: модулі.
        ttk.Label(main, text="Модулі:").grid(row=1, column=0, sticky="w", padx=(0, 8), pady=(8, 0))
        modules_frame = ttk.Frame(main)
        modules_frame.grid(row=1, column=1, columnspan=2, sticky="w", pady=(8, 0))
        checkboxes = [
            ttk.Checkbutton(modules_frame, text=name, variable=variable) for name, variable in self.module_vars.items()
        ]
        for checkbox in checkboxes:
            checkbox.pack(side="left", padx=(0, 16))

        # Рядок 2: кнопка, статус і час.
        controls = ttk.Frame(main)
        controls.grid(row=2, column=0, columnspan=3, sticky="ew", pady=10)
        self.scan_button = ttk.Button(controls, text="Сканувати", command=self.start_scan)
        self.scan_button.pack(side="left")
        bold = tkfont.nametofont("TkDefaultFont").copy()
        bold.configure(weight="bold")
        self.status_label = tk.Label(controls, textvariable=self.status_var, font=bold)
        self.status_label.pack(side="left", padx=(16, 0))
        ttk.Label(controls, textvariable=self.time_var).pack(side="left", padx=(16, 0))

        # Рядок 3: звіт (лише для читання, моноширинний шрифт).
        self.output = ScrolledText(main, wrap="word", font=tkfont.nametofont("TkFixedFont"), height=20)
        self.output.grid(row=3, column=0, columnspan=3, sticky="nsew")
        self.output.configure(state="disabled")

        # Рядок 4: версія та дії зі звітом.
        bottom = ttk.Frame(main)
        bottom.grid(row=4, column=0, columnspan=3, sticky="ew", pady=(10, 0))
        ttk.Label(bottom, text=f"GitSpark {VERSION}", foreground=STATUS_COLORS["IDLE"]).pack(side="left")
        ttk.Button(bottom, text="Очистити", command=self.clear).pack(side="right")
        ttk.Button(bottom, text="Копіювати звіт", command=self.copy_report).pack(side="right", padx=(0, 8))

        self.inputs = [path_entry, browse, self.scan_button, *checkboxes]

    # --- дії користувача ---

    def browse(self) -> None:
        """Вибір папки репозиторію."""
        current = Path(self.path_var.get().strip() or ".")
        chosen = filedialog.askdirectory(
            parent=self.root,
            title="Виберіть папку репозиторію",
            initialdir=str(current if current.is_dir() else Path.cwd()),
            mustexist=True,
        )
        if chosen:  # порожній рядок означає «Скасувати»
            self.path_var.set(str(Path(chosen)))

    def selected_modules(self) -> tuple[str, ...]:
        """Імена увімкнених модулів у порядку `available_module_names()`."""
        return tuple(name for name, variable in self.module_vars.items() if variable.get())

    def start_scan(self) -> None:
        """Перевіряє ввід і запускає сканування у фоновому потоці."""
        if self.scanning:
            return
        raw_path = self.path_var.get().strip()
        modules = self.selected_modules()
        if not raw_path:
            messagebox.showwarning(WINDOW_TITLE, "Вкажіть папку репозиторію.", parent=self.root)
            return
        if not modules:
            messagebox.showwarning(WINDOW_TITLE, "Увімкніть хоча б один модуль.", parent=self.root)
            return

        self._set_busy(True)
        self._set_status("BUSY", "Сканування...")
        self.time_var.set("")
        worker = threading.Thread(target=self._scan_worker, args=(Path(raw_path), modules), daemon=True)
        worker.start()

    def copy_report(self) -> None:
        """Копіює текст звіту в буфер обміну."""
        text = self.output.get("1.0", "end-1c")
        if not text.strip():
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.time_var.set("Звіт скопійовано")

    def clear(self) -> None:
        """Очищує звіт і скидає індикатор (крім часу, поки йде сканування)."""
        self._show_report("")
        if not self.scanning:
            self._set_status("IDLE", "Готово")
            self.time_var.set("")

    # --- фоновий потік і повернення в головний ---

    def _scan_worker(self, repo_path: Path, modules: tuple[str, ...]) -> None:
        """Виконується у фоновому потоці: жодних звернень до віджетів."""
        outcome = run_scan_job(repo_path, modules)
        self._call_in_ui(lambda: self._finish_scan(outcome))

    def _call_in_ui(self, callback: Callable[[], None]) -> None:
        """Передає функцію в головний потік через `root.after(0, ...)`.

        Якщо вікно вже закрили, поки йшло сканування, tkinter кидає виняток:
        тоді показувати нічого й нікому, тож результат просто відкидаємо.
        """
        try:
            self.root.after(0, callback)
        except (RuntimeError, tk.TclError):
            pass

    def _finish_scan(self, outcome: ScanOutcome) -> None:
        """Головний потік: показати звіт, статус і час."""
        self._show_report(outcome.report)
        self._set_status(outcome.status, outcome.status)
        self.time_var.set(f"Час: {format_duration(outcome.duration_ms)}")
        self._set_busy(False)

    # --- допоміжне ---

    def _show_report(self, text: str) -> None:
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.insert("1.0", text)
        self.output.configure(state="disabled")

    def _set_status(self, kind: str, text: str) -> None:
        self.status_var.set(text)
        self.status_label.configure(foreground=STATUS_COLORS.get(kind, STATUS_COLORS["IDLE"]))

    def _set_busy(self, busy: bool) -> None:
        self.scanning = busy
        state = "disabled" if busy else "normal"
        for widget in self.inputs:
            widget.configure(state=state)
        self.root.configure(cursor="watch" if busy else "")


# ---------------------------------------------------------------------------
# Точка входу
# ---------------------------------------------------------------------------


def enable_high_dpi() -> None:
    """Чіткий шрифт на Windows із масштабуванням екрана (інакше вікно розмите)."""
    if sys.platform == "win32":
        import ctypes

        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except (AttributeError, OSError):  # Windows старіша за 8.1
            pass


def set_windows_app_id() -> None:
    """Власна іконка в панелі задач Windows і при запуску зі скрипта (не іконка python.exe)."""
    if sys.platform == "win32":
        import ctypes

        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(WINDOWS_APP_ID)
        except (AttributeError, OSError):
            pass


def resource_path(relative: str) -> Path:
    """Повний шлях до файлу ресурсу, однаковий для скрипта, IDE та .exe.

    PyInstaller `--onefile` розпаковує дані в тимчасову папку й записує її в
    `sys._MEIPASS`; файли, додані через `--add-data`, лежать там. У звичайному
    запуску ресурси лежать поруч із цим файлом, тобто в папці `GitSpark/`.
    """
    bundle_dir = getattr(sys, "_MEIPASS", None)  # є лише в зібраному .exe
    base = Path(bundle_dir) if isinstance(bundle_dir, str) else Path(__file__).resolve().parent
    return base / relative


def apply_window_icon(root: tk.Tk) -> bool:
    """Ставить іконку вікна; повертає `True`, якщо вдалося. Ніколи не кидає винятків.

    Windows: `.ico` через `iconbitmap(default=...)` (діє й на діалоги вікна).
    Інакше або якщо не вийшло: `.png` через `iconphoto`. Tk не читає `.ico` у
    `PhotoImage`, тому на Linux/macOS потрібен саме `.png`. Без іконки програма
    просто працює зі стандартною.
    """
    ico = resource_path(ICON_ICO)
    if sys.platform == "win32" and ico.is_file():
        try:
            # Стаби tkinter у typeshed оголошують `iconbitmap` без типів, звідси ignore.
            root.iconbitmap(default=str(ico))  # type: ignore[no-untyped-call]
            return True
        except tk.TclError:  # пошкоджений або непідтримуваний .ico: пробуємо .png
            pass

    png = resource_path(ICON_PNG)
    if png.is_file():
        try:
            # Tk копіює зображення в іконку, тож тримати посилання на PhotoImage не треба.
            root.iconphoto(True, tk.PhotoImage(master=root, file=str(png)))
            return True
        except tk.TclError:
            pass
    return False


def main() -> int:
    enable_high_dpi()
    set_windows_app_id()
    root = tk.Tk()
    apply_window_icon(root)
    GitSparkApp(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())