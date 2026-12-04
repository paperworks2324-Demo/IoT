"""
Backend API for the Secure and Efficient Software Defined Networking Framework for IoT Applications.

Run locally:   uvicorn backend.app:app --reload --port 8000      (from the repository root)
Then open:     http://localhost:8000          (the web module is served by this backend)
API docs:      http://localhost:8000/docs     (interactive Swagger UI)
"""
import os
import time
from collections import deque
from typing import Dict, List, Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .ids_engine import IDSEngine
from . import sdn_sim

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_DIR = os.environ.get("MODEL_DIR", os.path.join(ROOT, "backend", "models"))
SAMPLE = os.path.join(ROOT, "data", "sdn_iot_traffic_sample.csv")
STARTED = time.time()

app = FastAPI(title="SDN-IoT Framework Backend",
              description="IDS Engine (scikit-learn + XGBoost) and packet-level SDN-IoT discrete-event simulator for the "
                          "Secure and Efficient Software Defined Networking Framework for IoT Applications.",
              version="1.0.0")
app.add_middleware(CORSMiddleware, allow_origins=os.environ.get("CORS_ORIGINS", "*").split(","), allow_methods=["*"], allow_headers=["*"])
engine = IDSEngine(SAMPLE, MODEL_DIR)
LOG: deque = deque(maxlen=200)
STATS = {"requests": 0, "predictions": 0, "simulations": 0, "trainings": 0}


@app.middleware("http")
async def log_requests(request: Request, call_next):
    t0 = time.perf_counter()
    response = await call_next(request)
    if request.url.path.startswith("/api/"):
        STATS["requests"] += 1
        LOG.appendleft({"time": time.strftime("%H:%M:%S"), "method": request.method, "path": request.url.path,
                        "status": response.status_code, "ms": round((time.perf_counter() - t0) * 1000, 1)})
    return response


# ---------------------------------------------------------------- schemas
class DatasetIn(BaseModel):
    csv: Optional[str] = Field(None, description="CSV text; omit to use the bundled sample dataset")
    name: str = "uploaded.csv"


class TrainIn(BaseModel):
    rf_trees: int = Field(200, ge=10, le=1000)
    xgb_rounds: int = Field(200, ge=10, le=1500)
    learning_rate: float = Field(0.2, gt=0, le=1)
    rf_depth: Optional[int] = Field(None, ge=2, le=60)
    test_size: float = Field(0.2, ge=0.1, le=0.5)
    cv_folds: int = Field(5, ge=2, le=10)
    per_class: int = Field(20000, ge=100, le=200000)
    seed: int = 42
    w_rf: float = Field(0.5, ge=0, le=1, description="weight of Random Forest in the hybrid (XGBoost gets 1 - w_rf)")


class PredictIn(BaseModel):
    records: List[Dict[str, float]] = Field(..., description="list of flow records {feature: value}", max_length=5000)


class SimIn(BaseModel):
    scenario: Dict = Field(default_factory=dict, description="nodes, load, bw, attack, intensity, multi, controllers, routing, agg, edge, trustOn, crypto, ids")
    seeds: int = Field(3, ge=1, le=10)
    fidelity: str = Field("standard", pattern="^(quick|standard|high)$")
    use_trained_model: bool = True


# ---------------------------------------------------------------- endpoints
@app.get("/api/health", tags=["system"])
def health():
    rep = engine.report
    return {"status": "ok", "service": "SDN-IoT Framework Backend", "uptime_s": round(time.time() - STARTED, 1), "versions": engine.versions(),
            "model_trained": engine.bundle is not None, "model": {"trained_at": rep["trained_at"], "dataset": rep["dataset"], "hybrid_accuracy": rep["results"]["hybrid"]["accuracy"]} if rep else None,
            "stats": STATS}


@app.get("/api/log", tags=["system"])
def log():
    return list(LOG)


@app.get("/api/dataset", tags=["ids"])
def dataset_info():
    return engine.summary()


@app.post("/api/dataset", tags=["ids"])
def dataset_load(body: DatasetIn):
    try:
        return engine.load(body.csv, body.name)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(400, f"Could not read dataset: {e}")


@app.post("/api/train", tags=["ids"])
def train(body: TrainIn):
    try:
        rep = engine.train(rf_trees=body.rf_trees, xgb_rounds=body.xgb_rounds, lr=body.learning_rate, rf_depth=body.rf_depth, test_size=body.test_size,
                           cv_folds=body.cv_folds, per_class=body.per_class, seed=body.seed, w_rf=body.w_rf)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(400, f"Training failed: {e}")
    STATS["trainings"] += 1
    return rep


@app.get("/api/report", tags=["ids"])
def report():
    if not engine.report:
        raise HTTPException(404, "No model trained yet")
    return engine.report


@app.post("/api/predict", tags=["ids"])
def predict(body: PredictIn):
    try:
        out = engine.predict(body.records)
    except RuntimeError as e:
        raise HTTPException(409, str(e))
    STATS["predictions"] += len(body.records)
    return out


@app.post("/api/simulate", tags=["simulation"])
def simulate(body: SimIn):
    measured = None
    if body.use_trained_model and engine.report:
        r = engine.report["results"]
        measured = {"hybrid": r["hybrid"]["accuracy"], "rf": r["rf"]["accuracy"], "xgb": r["xgb"]["accuracy"]}
    target = {"quick": 12000, "standard": 25000, "high": 60000}[body.fidelity]
    out = sdn_sim.run(body.scenario, seeds=body.seeds, target_packets=target, measured=measured)
    out["ids_accuracy_source"] = "trained backend model" if measured else "default IDS profiles"
    STATS["simulations"] += 1
    return out


# ---------------------------------------------------------------- web module (static files)
@app.get("/", include_in_schema=False)
def index():
    return FileResponse(os.path.join(ROOT, "index.html"))


app.mount("/assets", StaticFiles(directory=os.path.join(ROOT, "assets")), name="assets")
app.mount("/data", StaticFiles(directory=os.path.join(ROOT, "data")), name="data")


@app.exception_handler(404)
async def not_found(request: Request, exc):
    return JSONResponse({"detail": getattr(exc, "detail", "Not found")}, status_code=404)
