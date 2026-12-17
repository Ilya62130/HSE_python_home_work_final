import json
from pathlib import Path

import pytest

from monitor.pipeline import ApplicationPipeline
from monitor.risk import RiskScorer
from monitor.settings import Settings


def test_alert_without_severity(tmp_path):
    e = json.loads(Path("data/demo.jsonl").read_text().splitlines()[0])
    path = tmp_path / "events"

    def case():
        path.write_text(json.dumps(e))
        c = Settings(log=str(path), database=str(tmp_path / "events.db"))
        return ApplicationPipeline(c, {}).run()["incidents"][0]

    known = case()["risk"]
    del e["alert"]["severity"]
    item = case()
    risk = item["risk"]
    assert risk["score"] == 35 and risk["level"] == "MEDIUM"
    assert risk["estimated"] == {"S": 52.5} and risk["factors"]["S"] is None
    assert risk["completeness"] == 18.75 and risk["confidence"] < known["confidence"]
    assert "MISSING_SEVERITY" in item["correlations"]
    assert item["response"]["decision"]["action"] == "RECOMMEND"


@pytest.mark.parametrize(
    "factor,weight", list(zip("STVACH", [30, 25, 20, 10, 10, 5], strict=True))
)
def test_factor_sensitivity(factor, weight):
    scorer = RiskScorer(Settings())
    known = dict.fromkeys("STVACH", 0)

    def score(value):
        return scorer.assess(known | {factor: value}, set(known), [100] * 5)

    assert score(100).score == weight
    assert score(None).completeness == pytest.approx(100 - weight)
    assert score(0).score == 0 and score(0).completeness == 100


def test_missing_reputation_is_distinct_from_clean():
    scorer = RiskScorer(Settings())

    def evaluate(t):
        return scorer.assess({"S": 90, "T": t, "C": 0, "H": 0}, set("STCH"), [50] * 5)

    assert evaluate(0).score == pytest.approx(2700 / 70)
    assert evaluate(None).score == 60
    assert evaluate(100).score == pytest.approx(5200 / 70)
    assert evaluate(None).confidence == evaluate(100).confidence
    assert evaluate(None).completeness < evaluate(0).completeness


def test_median_tracks_custom_scale():
    c = Settings()
    c.scores.update(severity1=98, severity2=66, severity3=54, severity4=22)
    r = RiskScorer(c).assess({"C": 0, "H": 0}, set("SCH"), [0] * 5, estimate_alert=True)
    assert r.score == 40 and r.estimated == {"S": 60}
