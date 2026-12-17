"""Автономный замер из корня проекта через python -m scripts.benchmark."""

import argparse
import ctypes
import os
import tempfile
import time
from itertools import islice
from pathlib import Path
from unittest.mock import patch

from monitor.pipeline import ApplicationPipeline
from monitor.reporting import export
from monitor.settings import Settings
from monitor.store import IncidentRepository
from suricata import SuricataLogAnalyzer, SuricataLogNormalizer, SuricataLogReader


def peak():
    if os.name != "nt":
        return None
    counters = (ctypes.c_size_t * 12)()
    if not ctypes.windll.psapi.GetProcessMemoryInfo(
        ctypes.c_void_p(-1), ctypes.byref(counters), 80
    ):
        return None
    return counters[1] / 1048576


def measure(n, core):
    src = Path("data") / (
        "eve_training_v3.json" if n == 10000 else "eve_threat_intelligence_v3.json"
    )
    with tempfile.TemporaryDirectory() as folder:
        target = Path(folder) / "sample"
        with target.open("wb") as out:
            for _ in range(0, n, 50000):
                with src.open("rb") as f:
                    out.writelines(islice(f, min(n, 50000)))
        c = Settings(
            log=str(target),
            database=folder + "/test.sqlite",
            output=folder,
            synthetic=True,
            console=False,
        )
        costs = []
        original = IncidentRepository.save

        def timed(store, r):
            t = time.perf_counter()
            original(store, r)
            costs.append(time.perf_counter() - t)

        start = time.perf_counter()
        if core:
            reader = SuricataLogReader(str(target))
            frame = SuricataLogNormalizer().normalize(reader.dataframe_log_copy)
            analyzer = SuricataLogAnalyzer(frame)
            detections = (
                analyzer.detect_dns_anomalies() | analyzer.detect_port_scanning()
            )
            result = {
                "count": len(frame),
                "detectors": {k: len(v) for k, v in detections.items()},
                "statistics": {},
            }
        else:
            with patch.object(IncidentRepository, "save", timed):
                result = ApplicationPipeline(c, {}).run()
        analysis = time.perf_counter() - start
        if not core:
            export(result, c)
        total = time.perf_counter() - start
        if result["count"] != n:
            raise ValueError("Неполный прогон")
        print(
            {
                "events": n,
                "analysis_s": analysis,
                "total_s": total,
                "events_per_second": n / total,
                "save_s": sum(costs),
                "export_s": total - analysis,
                "peak_MiB": peak(),
                "TI": result["statistics"],
            }
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("count", type=int, choices=[10000, 50000, 100000])
    parser.add_argument("--core", action="store_true")
    args = parser.parse_args()
    measure(args.count, args.core)
