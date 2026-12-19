"""Проверка отдельных порогов строк и ветвей для Windows CI."""

import json
from pathlib import Path

totals = json.loads(Path("coverage.json").read_bytes())["totals"]
for part, total, target in [
    ("covered_lines", "num_statements", 95),
    ("covered_branches", "num_branches", 85),
]:
    value = 100 * totals[part] / totals[total]
    print(part, value)
    if value < target:
        raise SystemExit(1)
