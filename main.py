"""Запуск пакетного анализа или явно указанной команды."""

import sys

from monitor.cli import cli


def main(argv=None) -> int:
    return cli(argv or ["analyze"])


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
