"""Изолированные учебные запуски на штатном конвейере."""

import json
from uuid import uuid4

from .pipeline import ApplicationPipeline
from .profiles import profile_json
from .settings import Settings, local

LARGE = {
    "training": "eve_training_v3.json",
    "extended": "eve_threat_intelligence_v3.json",
}
SCENARIOS = ("full", "dns", "scanning", "vulnerabilities", "correlation", *LARGE)


def prepare(scenario: str) -> Settings:
    """Создаёт отдельную базу и при необходимости рассчитывает предысторию.

    Args:
        scenario: Имя встроенного сценария.
    Returns:
        Автономные параметры без доступа к рабочему профилю.
    Raises:
        ValueError: Неизвестный сценарий или недопустимый путь.
    """
    if scenario not in SCENARIOS:
        raise ValueError("Сценарий")
    folder = local("output/demos") / uuid4().hex
    folder.mkdir(parents=True)
    source = local("data") / LARGE.get(scenario, "eve_demo_v3.jsonl")
    if scenario not in LARGE:
        rows = [json.loads(line) for line in local(source).read_bytes().splitlines()]
        if scenario != "full":

            def select(row):
                if scenario == "correlation":
                    return row["event_type"] in ("dns", "alert")
                if scenario == "dns":
                    return row["event_type"] == "dns"
                if scenario == "scanning":
                    return row["event_type"] == "flow" and row["dest_port"] != 443
                return "Log4j" in row.get("alert", {}).get("signature", "")

            source = folder / (scenario + ".jsonl")
            source.write_bytes(
                b"".join(
                    json.dumps(row).encode() + b"\n" for row in rows if select(row)
                )
            )
    c = Settings(
        log=str(source),
        synthetic=True,
        mode="OFFLINE",
        fixture="data/mock-demo.json",
        inventory="data/assets.organization.json"
        if scenario in LARGE
        else "data/assets.demo.json",
        database=str(folder / "state.sqlite"),
        output=str(folder),
        file_logging=False,
    )
    if scenario in ("full", "correlation"):
        old = next(row for row in rows if row["flow_id"] == 6)
        path = folder / "prior.jsonl"
        path.write_bytes(
            json.dumps(
                old | {"timestamp": "2026-12-01T10:00:00Z", "flow_id": 800001}
            ).encode()
            + b"\n"
        )
        ApplicationPipeline(c.model_copy(update={"log": str(path)}), {}).run()
    (folder / "profile.json").write_text(profile_json(c), encoding="utf8")
    return c
