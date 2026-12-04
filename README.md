# Secure and Efficient Software Defined Networking Framework for IoT Applications

Implementation module for the thesis. It has two parts:

| Part | What it is | Where it runs |
|---|---|---|
| **Web module** (`index.html`, `assets/`, `data/`) | Interactive simulation of the whole framework, one screen per figure (Fig 4.11 – 4.22) plus the Chapter 5 result analysis. The ML model really trains in the browser. | Any static host – **GitHub Pages**, Netlify, or a local folder |
| **Testbed scripts** (`python/`) | Real Mininet topology, RYU controller with the ML IDS, and the hybrid RF + XGBoost training pipeline | Ubuntu 22.04 with Mininet / OVS / RYU |

---

## Live deployment
- **Research demonstration (website):** https://paperworks2324-demo.github.io/IoT/
- **Python Research Engine (backend + website):** https://sdn-iot-framework.onrender.com — API docs at `/docs`

The GitHub Pages site connects to the Render backend automatically. On the free plan the server sleeps after about 15 min idle, and the first connection then takes about 50 s.

## Architecture

```
            ┌──────────────────────── Web module (index.html + assets/) ────────────────────────┐
 Browser →  │ Research Overview · Scenario Evaluation · 4.11–4.22 · Live dashboard · Trust ledger · Report     │
            └───────────────┬───────────────────────────────────────────────────┬───────────────┘
                            │ REST / JSON (fetch)                               │ works offline too
            ┌───────────────▼──────────── Python backend (FastAPI) ─────────────┐ (in-browser ML)
            │ IDS Engine  : scikit-learn RF + XGBoost + hybrid, k-fold CV,       │
            │               MCC/κ/AUC, McNemar · paired t · Wilcoxon,            │
            │               permutation importance, /api/predict (real time)     │
            │ SDN DES     : packet-level discrete-event simulator of SDN-IoT    │
            │               (queues, OpenFlow controllers, attacks, IDS, trust)  │
            └────────────────────────────────────────────────────────────────────┘
   python/ : Mininet topology + RYU controller (OpenFlow 1.3) for the physical/virtual testbed
```

## 0. For PhD reviewers – start here
- **▶ Guided demo** (top bar): a self-running, narrated 17-step walkthrough of the whole framework, about 1.5 minutes, with pause and stop.
- **🏠 Research Overview** (opens first): abstract, problem and research gap, objectives, layered architecture, six contributions, methodology and headline results. Every card links to the screen where that part runs.
- **★ Scenario Evaluation**: change any scenario parameter and all four approaches are re-evaluated instantly.
- **📄 Review report** (top bar): a printable report of everything done in the session. It includes setup, dataset, model metrics, confusion matrix, ROC/AUC, live detection, ledger integrity, Table I, the evaluated scenario and statistical tests, with the charts. Every text is editable before *Print → Save as PDF*.

### Scenario Evaluation (dynamic, selectable)
| You can change | Options |
|---|---|
| Network scenario | IoT nodes (10–250), traffic load (5–95%), link bandwidth (10–500 Mbps) |
| Threat | attack type (None, DDoS/Flooding, Blackhole, Grayhole, TDMA, Spoofing, Mixed) and intensity (0–100%) |
| Proposed components | multi-controller (1–6 controllers), adaptive routing, flow aggregation, edge pre-filtering, trust-aware mitigation |
| Security choices | cryptography (none, ASCON-128, ECC-160, AES-128-GCM, AES-256+RSA) and IDS model (Hybrid, RF, XGBoost, signature-only) |
| Link to the real model | "Use my trained model's accuracy" feeds the accuracy measured on screen 4.19 into the scenario evaluation |

Outputs update live:
- 8 metric cards (gain vs the best baseline)
- a comparison table
- a bar chart for any metric
- a radar profile
- a **parameter sweep** (any metric against nodes, load, attack intensity, bandwidth or controllers)
- an **ablation study** (what each component contributes)
- **statistical validation**: 10–100 Monte-Carlo runs, mean ± SD, 95% CI, and Welch t-test p-values against each baseline

Seven presets are included, among them Thesis reference, Smart city, Healthcare, DDoS stress test, Industrial IoT and Smart agriculture. The **🔗 Copy share link** button puts the scenario in the URL, so a reviewer who opens the link sees exactly the same setting. Scenarios can also be saved and loaded as JSON, and results exported as CSV.

**How Scenario Evaluation computes results:** it uses an analytical model (queueing, control-plane load, attack and mitigation terms). Each approach is calibrated so that the *reference scenario reproduces Table I exactly*, and the full equations are shown on the page. It is a what-if model for trends and trade-offs. Packet-level measurements come from the testbed in `python/`.

### Other new analysis features
- **ROC curves and AUC** (one-vs-rest, per class and macro) on the Detection Results screen, computed from the trained model.
- **Explainable detection ("Why?")** on every live detection. An occlusion analysis shows which traffic features drove the decision and by how many confidence points.

### Python backend (⚙ Python Research Engine screen)
The heavy work runs in Python on the server.

**IDS Engine.** Real scikit-learn Random Forest + **XGBoost** + hybrid soft voting.
- Leakage-safe preprocessing: the scaler is fitted on training data only.
- Stratified k-fold cross-validation (mean ± SD).
- Test-set accuracy, precision, recall, F1, **MCC**, **Cohen's κ**, per-class FPR, **ROC/AUC** and log-loss.
- Significance tests: **McNemar** (hybrid vs each model), plus **paired t-test** and **Wilcoxon** on CV folds.
- Permutation importance, training time and inference latency.
- The trained model is saved and served at `/api/predict`. The Live Dashboard can classify every flow through this API ("Classify on Python backend").

**Packet-level discrete-event simulator (DES).** Every packet is simulated individually through:
- FIFO queues with finite buffers (device → cluster head → edge switch → core → destination);
- reactive OpenFlow flow set-up through C controllers (with overload and flow-table overflow);
- flooding, blackhole, grayhole, TDMA, spoofing or mixed attacks;
- the IDS (using the server-trained model's accuracy) with immediate or trust-based mitigation, plus edge rate limiting.

It runs several seeds and reports mean ± SD with Welch t-tests. It also **cross-checks the analytical Scenario Evaluation model**: for each metric, it compares the improvement direction of the proposed framework in both models. In the reference DDoS scenario they agree on 7 of 7 metrics. The Scenario Evaluation's *Verify with packet-level simulation* button runs the current scenario on the server.

**Backend API** (interactive docs at `/docs`):

| Endpoint | Purpose |
|---|---|
| `GET /api/health` | status, library versions, model status, usage counters |
| `GET/POST /api/dataset` | show / load the dataset (bundled sample or uploaded CSV text) |
| `POST /api/train` | train and validate RF, XGBoost and hybrid; returns the full report |
| `GET /api/report` | last training report |
| `POST /api/predict` | classify flow records `{feature: value}` (batch, real time) |
| `POST /api/simulate` | packet-level DES of the 4 approaches for a scenario (seeds, fidelity) |
| `GET /api/log` | recent API requests with server processing time |

Tests: `python -m pytest backend/tests -q` (7 tests: API, training, prediction, simulator determinism and sanity).

## 1. Screens in the web module

| Screen | Thesis figure | What you can do |
|---|---|---|
| Environment | 4.11 | Run the environment check (Ubuntu, Mininet, OVS, RYU, Python, ML stack) |
| Network Topology | 4.12 | Build `tree`, `linear` or `single` topologies (up to 64 IoT hosts) and see the drawing |
| RYU Controller | 4.13 – 4.14 | Start/stop RYU, watch switch registration and table-miss rules |
| Connectivity | 4.15 | Mininet CLI: `pingall`, `iperf`, `dump`, `nodes`, `links`, `h1 ping -c 3 h8`, `sh ovs-ofctl dump-flows s1` |
| Flow Tables | 4.16 | Live `ovs-ofctl dump-flows` output per switch (forwarding and DROP rules) |
| Packet Capture | 4.17 | Wireshark-style capture of TCP / UDP / OpenFlow / MQTT / ICMP / ARP with display filters (`tcp`, `mqtt`, `openflow_v4`, `ip.src==10.0.0.3 && tcp`) |
| Dataset | 4.18 | Load the sample dataset or upload your own CSV (e.g. WSN-DS). Includes cleaning, duplicate removal, class balancing, label encoding, feature selection and min-max normalisation |
| Model Training | 4.19 | Train a Random Forest, an XGBoost-style gradient booster and the **hybrid soft-voting** model, with sklearn-style reports |
| Detection Results | 4.20 | Confusion matrix, per-class precision / recall / F1 / FPR, model comparison, feature importance |
| Live Dashboard | 4.21 | Real-time detection, severity, top offenders/victims, automatic DROP-rule mitigation, **attack launcher** |
| Resources | 4.22 | CPU / memory / network history, measured inference latency and JS heap |
| Result Analysis | Chapter 5 | Table I, Fig 2 – 6 and Figure 07, improvement vs best baseline, measured results, implementation challenges |

**Suggested demo order:** Topology → Controller → Connectivity (`pingall`) → Flow Tables → Packet Capture (start) → Dataset (load sample) → Model Training → Results → Live Dashboard (launch a Flooding attack) → Resources → Result Analysis.

### New features
1. **Trust-aware mitigation.** Every IoT device has a trust score (0–100). Each detection lowers it in proportion to severity, and clean traffic slowly restores it. A device is isolated with a `priority=100 … actions=drop` flow rule only when its trust falls below 50. This cuts false blocking from one-off misclassifications.
2. **Tamper-evident security ledger.** Model deployment, trust alerts, block and unblock decisions are written to a SHA-256 hash-chained ledger (a lightweight permissioned-blockchain idea). *Verify chain* recomputes every hash. *Simulate tampering* shows that one edited record is caught at once. The ledger can be exported as JSON for audit.
3. **Attack launcher.** You can launch Blackhole, Grayhole, Flooding or TDMA attacks from a chosen host for 10–30 s, then watch detection, trust decay, DROP rules, the ledger and flow counters react.

> Note: Table I values in the Result Analysis screen are the thesis results. The "Measured in this module" panel shows numbers from your own run on the loaded dataset. Network-level CPU, memory and bandwidth in Fig 4.22 are modelled from simulation load. Inference latency and JS heap are measured.

---

## 2A. Run the full system with the Python backend

**On your computer**
```bash
pip install -r backend/requirements.txt
uvicorn backend.app:app --port 8000        # run from the repository root
# open http://localhost:8000  – website + backend together, auto-connected
# API docs: http://localhost:8000/docs
```

**Online for free on Render (website + backend at one URL)**
1. Push this repository to GitHub (steps below).
2. On https://render.com choose **New + → Blueprint**, select the repository, and press **Apply**. The included `render.yaml` sets everything up.
3. After the build (about 3–5 min) open `https://<name>.onrender.com`. The backend connects automatically.

On Render's free plan the server sleeps after about 15 min without traffic, and the first request then takes about 30–60 s. Open it once before a review meeting. The `Dockerfile` also works on any Docker host (e.g. Hugging Face Spaces, Railway, a university server).

**GitHub Pages and Render together:** if the website is on GitHub Pages, open **⚙ Python Backend**, paste the Render URL and press **Connect**. The URL is remembered.

## 2B. Deploy on GitHub Pages only (5 minutes)

1. Create a new repository on GitHub (e.g. `sdn-iot-framework`), public.
2. Upload **all files and folders** of this project to the repository root, keeping the folder structure (`index.html` must be at the root).
   - With Git:
     ```bash
     git init
     git add .
     git commit -m "Secure and Efficient SDN Framework for IoT – implementation module"
     git branch -M main
     git remote add origin https://github.com/<your-user>/sdn-iot-framework.git
     git push -u origin main
     ```
3. In the repository go to **Settings → Pages → Build and deployment → Source: Deploy from a branch → Branch: `main` / `(root)` → Save**.
4. After about 1 minute the site is live at `https://<your-user>.github.io/sdn-iot-framework/`.

There is no build step and no server. Chart.js is bundled in `assets/vendor/`, so the site works without any CDN.

**Run locally:** browsers block `fetch()` from `file://`, so start a small server in the project folder:
```bash
python3 -m http.server 8000      # then open http://localhost:8000
```
("Upload CSV" also works when `index.html` is opened directly.)

---

## 3. Real testbed (Ubuntu 22.04)

```bash
# 1. install
sudo apt install mininet openvswitch-switch wireshark mosquitto mosquitto-clients
python3 -m pip install -r python/requirements.txt   # RYU is most reliable on Python 3.8/3.9 (use a venv / pyenv)

# 2. train the hybrid model (sample data or your WSN-DS / CICIDS CSV)
python3 python/ml/train_hybrid_ids.py
python3 python/ml/train_hybrid_ids.py --csv WSN-DS.csv --label "Attack type" --per-class 20000
#    -> python/ml/models/hybrid_ids.joblib + confusion_matrix_hybrid.png

# 3. start the controller with the IDS (terminal 1)
cd python/controller && ryu-manager --observe-links ids_controller.py

# 4. start the IoT topology (terminal 2)
sudo python3 python/topology/sdn_iot_topo.py --depth 3 --fanout 2 --mqtt
mininet> pingall
mininet> sh ovs-ofctl -O OpenFlow13 dump-flows s1
mininet> h3 hping3 --flood -S 10.0.0.8 &        # example flooding attack (needs hping3)
```
The controller polls flow statistics every 5 s, classifies each source with the hybrid model, updates trust scores, installs DROP rules when trust falls below 50, and appends every decision to `python/controller/ledger.jsonl` (hash-chained).

---

## 4. Project structure
```
index.html                     web module (single page)
assets/style.css               styling
assets/ml.js                   in-browser ML: histogram trees, Random Forest, XGBoost-style boosting, metrics
assets/app.js                  SDN simulation, CLI, flow tables, capture, dashboard, trust ledger, ROC, XAI, guided demo, report
assets/backend.js              connection to the Python backend: server training, DES, live API classification
assets/lab.js                  Scenario Evaluation: analytical model, presets, sweep, ablation, Monte-Carlo t-tests, share links
assets/vendor/chart.umd.min.js Chart.js 4.4.1 (MIT)
data/sdn_iot_traffic_sample.csv  synthetic sample dataset (WSN-DS schema, 5 classes, 3,800 rows) for demos
python/topology/sdn_iot_topo.py    Mininet tree topology + optional MQTT sensor traffic
python/controller/ids_controller.py RYU OpenFlow 1.3 app: learning switch + ML IDS + trust + ledger
python/ml/train_hybrid_ids.py      hybrid RF + XGBoost training pipeline
python/requirements.txt
backend/app.py                 FastAPI server (API + serves the web module)
backend/ids_engine.py          IDS Engine: RF + XGBoost + hybrid, CV, metrics, statistical tests, predict
backend/sdn_sim.py             packet-level discrete-event SDN-IoT simulator
backend/tests/test_api.py      automated tests (pytest)
backend/requirements.txt       backend dependencies
render.yaml · Dockerfile · Procfile   deployment
```

**About the sample dataset:** it is synthetic and follows the WSN-DS column layout (Normal, Blackhole, Grayhole, Flooding, TDMA), so the demo runs out of the box. For thesis results, upload or train on the real benchmark dataset (WSN-DS, CICIDS2017, Bot-IoT, TON-IoT, UNSW-NB15). Any CSV with numeric features and a label column works. Large files are balanced and sampled (the *Max rows* setting) so they can train in the browser.
