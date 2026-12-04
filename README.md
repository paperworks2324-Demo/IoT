# Secure and Efficient Software Defined Networking Framework for IoT Applications
### Ph.D. Research Demonstration

**Live demo:** https://paperworks2324-demo.github.io/IoT/  
**Python engine (backend + demo):** https://sdn-iot-framework.onrender.com · API docs at `/docs`

An SDN-IoT framework that detects attacks with a **hybrid Random Forest + XGBoost IDS**, isolates attackers through **trust-aware mitigation** using OpenFlow DROP rules, records every decision in a **SHA-256 hash-chained security ledger**, explains each alert, and keeps latency, energy and controller load low (multi-controller, flow aggregation, edge filtering, ASCON-128).

## The demonstration: four steps
| Step | What you do | What you see |
|---|---|---|
| **1 · Upload data** | Drop any labelled IDS dataset (CSV: WSN-DS, CICIDS2017, Bot-IoT, TON-IoT, UNSW-NB15 …) or use the sample | Automatic cleaning, balancing, feature selection and scaling, plus the class distribution |
| **2 · Detect attacks** | Train the hybrid IDS, then upload **new unseen traffic** | Accuracy, F1, precision, recall, AUC, confusion matrix, ROC; the attacks found in the new file, with a *Why?* explanation per record and a downloadable results CSV. Optional server validation: 5-fold CV, MCC and McNemar test with scikit-learn and XGBoost |
| **3 · Live SDN defence** | Start the network and launch an attack from any IoT device | Real-time detection with the trained model, trust decay, isolation by an OpenFlow DROP rule, the hash-chained ledger (verify / tamper test) and the RYU controller log. Turning trust-aware mitigation off shows the baseline wrongly blocking innocent devices |
| **4 · Compare & evaluate** | Pick a scenario (Thesis, Smart city, DDoS stress, Healthcare, Industrial) or move the sliders | Proposed framework vs Traditional, Security-focused and Efficiency-focused SDN-IoT on 6 metrics, the contribution of each component, and **packet-level simulation** on the Python engine to verify the scenario |

At the *Thesis (Table I)* setting the comparison equals the thesis results: **96% detection accuracy, 65 ms latency, 72 Mbps, 135 J, 22% controller overhead.**

## Running it
- **Online:** open the live demo. It works fully in the browser, and the Python engine is used for server validation and packet-level simulation. The free server sleeps when idle, so the first request takes about 50 s.
- **Locally:**
  ```bash
  pip install -r backend/requirements.txt
  uvicorn backend.app:app --port 8000      # open http://localhost:8000
  python -m pytest backend/tests -q        # automated tests
  ```
- **Deploy your own backend:** on Render, choose *New → Blueprint* and select this repository (`render.yaml`), or use the `Dockerfile`.

## Repository
```
index.html, assets/          demonstration (app.js, ml.js – in-browser RF / gradient boosting / hybrid, style.css, vendor/Chart.js)
data/                        sample dataset (synthetic, WSN-DS schema) and unseen traffic sample
backend/                     Python engine: FastAPI (app.py), IDS engine (ids_engine.py), packet-level SDN simulator (sdn_sim.py), tests
python/                      testbed scripts: Mininet topology, RYU controller with IDS, training pipeline
render.yaml, Dockerfile      deployment
```

**Note on method.** Detection results are measured on the dataset you load; the bundled sample is synthetic and for demonstration only. Scenario comparisons come from an analytical performance model calibrated to the thesis results (Table I) at the reference setting. They are checked independently by the packet-level discrete-event simulator.
