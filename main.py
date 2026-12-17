"""Командный интерфейс и прежняя точка входа для совместимости."""

import sys
from pathlib import Path

from configuration import Configuration
from monitor.legacy import legacy_summary


def main() -> None:
    """Сохранённый вызов из Python для локального INI."""
    legacy_summary(Configuration())


if __name__ == "__main__":
    if Path(sys.argv[0]).resolve() == Path(__file__).resolve():
        from monitor.cli import cli

        raise SystemExit(cli(sys.argv[1:] or ["analyze"]))
    main()
