"""Entry point for the PeaCOBOL desktop GUI application (``peacobol-gui``)."""

import sys
from pathlib import Path


def main(argv=None) -> int:
    """Launch the desktop GUI, or delegate to the CLI when args are given.

    ``python -m peacobol`` with no arguments starts the GUI (matching the
    ``peacobol-gui`` entry point); any argument (e.g. ``doctor``, ``scan``)
    is forwarded to the CLI dispatcher. Tkinter is imported only on the
    GUI path so headless CLI use never requires it.
    """
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] != "gui":
        from .cli import main as cli_main
        return cli_main(args)
    import tkinter as tk
    from tkinter import messagebox
    from .gui import PeaCOBOLGUI
    root = tk.Tk()
    root.title("PeaCOBOL")
    try:
        app = PeaCOBOLGUI(root, project_root=Path.cwd())
    except Exception as exc:  # show a window-level failure, keep the process observable
        messagebox.showerror("PeaCOBOL", f"Unable to start the GUI: {exc}")
        raise
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
