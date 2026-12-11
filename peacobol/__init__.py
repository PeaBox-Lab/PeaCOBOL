"""PeaCOBOL package.

GUI entry points are loaded lazily (PEP 562) so that ``import peacobol``
and the CLI work on headless systems without Tkinter installed. The GUI
modules are only imported when a GUI name is actually accessed.
"""

from typing import Any

from ._version import __version__

_LAZY_EXPORTS = {
    "PeaCOBOLGUI": "gui",
    "start_gui": "gui",
    "WORKBENCH_KEYS": "gui",
    "I18N": "i18n",
}

__all__ = ["PeaCOBOLGUI", "start_gui", "WORKBENCH_KEYS", "I18N", "__version__"]


def __getattr__(name: str) -> Any:
    module_name = _LAZY_EXPORTS.get(name)
    if module_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    import importlib

    module = importlib.import_module(f".{module_name}", __package__)
    value = getattr(module, name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
