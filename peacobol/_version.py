"""Single source of truth for the PeaCOBOL package version.

Every release surface (pyproject metadata, runtime ``__version__``,
project scaffolding, GUI/server titles, signed-release identifiers)
reads the version from here instead of duplicating a literal.
"""

__version__ = "1.7.0"

__all__ = ["__version__"]
