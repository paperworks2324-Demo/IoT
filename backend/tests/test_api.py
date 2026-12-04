"""Automated tests for the backend API.  Run from the repository root:  python -m pytest backend/tests -q"""
import os
import sys
import tempfile

os.environ.setdefault("MODEL_DIR", tempfile.mkdtemp())
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from fastapi.testclient import TestClient  # noqa: E402

from backend.app import app  # noqa: E402
from backend import sdn_sim  # noqa: E402

client = TestClient(app)


def test_health_and_static():
    r = client.get("/api/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"
    assert client.get("/").status_code == 200
    assert client.get("/assets/app.js").status_code == 200


def test_dataset_sample():
    d = client.post("/api/dataset", json={}).json()
    assert d["rows"] == 3800 and d["label"] == "Attack_type" and len(d["class_counts"]) == 5


def test_train_and_predict():
    r = client.post("/api/train", json={"rf_trees": 40, "xgb_rounds": 40, "cv_folds": 3}).json()
    h = r["results"]["hybrid"]
    assert h["accuracy"] > 0.85 and 0 < h["macro_auc"] <= 1
    assert len(r["cv"]["hybrid"]["accuracy"]) == 3
    assert sum(map(sum, h["confusion_matrix"])) == r["n_test"]
    assert "mcnemar_hybrid_vs_rf" in r["tests"]
    p = client.post("/api/predict", json={"records": [{"ADV_S": 30, "Expaned_Energy": 2.5}]}).json()
    assert p["labels"][0] in r["classes"] and abs(sum(p["proba"][0]) - 1) < 1e-3


def test_predict_requires_valid_body():
    assert client.post("/api/predict", json={"records": "x"}).status_code == 422


def test_simulation_is_deterministic_and_sane():
    sc = {"nodes": 24, "load": 40, "intensity": 30}
    a = sdn_sim.run(sc, seeds=1, target_packets=5000)
    b = sdn_sim.run(sc, seeds=1, target_packets=5000)
    pa = a["summary"]["proposed"]["pdr_pct"]["mean"]
    assert pa == b["summary"]["proposed"]["pdr_pct"]["mean"]            # same seed -> same result
    for k, s in a["summary"].items():
        assert 0 <= s["pdr_pct"]["mean"] <= 100 and s["latency_ms"]["mean"] > 0


def test_no_attack_no_detection_time():
    r = sdn_sim.run({"attack": "None", "intensity": 0, "nodes": 16}, seeds=1, target_packets=4000)
    assert r["summary"]["proposed"]["detection_time_ms"]["mean"] is None


def test_api_simulate():
    r = client.post("/api/simulate", json={"scenario": {"nodes": 16}, "seeds": 2, "fidelity": "quick"})
    assert r.status_code == 200 and set(r.json()["summary"]) == {"traditional", "security", "efficiency", "proposed"}
