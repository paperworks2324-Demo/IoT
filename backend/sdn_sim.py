"""
Packet-level discrete-event simulator (DES) of an SDN-IoT network, for the
Secure and Efficient Software Defined Networking Framework for IoT Applications.

Every packet is simulated individually through FIFO queues with finite buffers:

  IoT device ──(crypto)──► [optional cluster-head relay] ──► edge-switch uplink
       ──► core link (1 static path, or 2 paths with adaptive routing) ──► edge downlink ──► destination

* Reactive OpenFlow flow set-up: the first packet of an unknown flow waits for a packet-in to be
  served by an SDN controller (FIFO queue, C controllers, overload drop after 100 ms).
  Flow aggregation installs wildcard (edge-to-edge) rules instead of per-flow rules.
  Flow tables have finite capacity (overflow forces new set-ups).
* Attacks: DDoS/flooding (spoofed new flows), blackhole and grayhole cluster heads,
  TDMA schedule jamming, spoofing (forged packets), or a mix.
* IDS: every detection window each host is classified; the detection probability follows the
  IDS accuracy and the attack's difficulty. Mitigation installs an ingress DROP rule
  (immediately, or trust-based: two flags needed, which avoids blocking innocent devices).
* Edge pre-filtering: packet-in rate limiting per switch and faster local detection windows.

Measured outputs: end-to-end latency (mean, p95), throughput, PDR, loss, controller utilisation,
device energy, detection / mitigation time, detection accuracy, false blocks, forged packets accepted.
"""
import heapq
import math
import random
import time

import numpy as np
from scipy import stats

PKT_BITS = 512 * 8
CRYPTO = {"none": (0.0, 0.0), "ascon": (0.06, 1.0e-6), "ecc": (0.12, 2.2e-6), "aes128": (0.20, 3.5e-6), "aes256": (0.55, 9.0e-6)}  # ms, J per packet
DIFF = {"None": 1.0, "DDoS / Flooding": 1.0, "Blackhole": 1.3, "Grayhole": 1.8, "TDMA scheduling": 1.1, "Spoofing": 1.5, "Mixed (all types)": 1.4}
MIX = ["DDoS / Flooding", "Blackhole", "Grayhole", "TDMA scheduling", "Spoofing"]
IDS_ACC = {"hybrid": 0.96, "rf": 0.935, "xgb": 0.93, "sig": 0.72}
E_BIT = 50e-9          # J per transmitted bit (IoT radio)
P_IDLE = 0.005         # W per device
DEFAULT = {"nodes": 50, "load": 50, "bw": 100, "attack": "DDoS / Flooding", "intensity": 20, "multi": True, "controllers": 2,
           "routing": True, "agg": True, "edge": True, "trustOn": True, "crypto": "ascon", "ids": "hybrid"}


def approaches(sc, measured=None):
    ids = dict(IDS_ACC)
    if measured:
        ids.update({k: v for k, v in measured.items() if v})
    return [
        dict(key="traditional", name="Traditional SDN-IoT", C=1, ctrl_ms=0.5, agg=False, routing=False, ids=0.68, mitigate=False, trust=False, crypto="none", inspect_ms=0.0, edge=False),
        dict(key="security", name="Security-Focused SDN-IoT", C=1, ctrl_ms=0.8, agg=False, routing=False, ids=0.88, mitigate=True, trust=False, crypto="aes256", inspect_ms=0.04, edge=False),
        dict(key="efficiency", name="Efficiency-Focused SDN-IoT", C=1, ctrl_ms=0.45, agg=True, routing=True, ids=0.62, mitigate=False, trust=False, crypto="none", inspect_ms=0.0, edge=False),
        dict(key="proposed", name="Proposed SDN-IoT Framework", C=sc["controllers"] if sc["multi"] else 1, ctrl_ms=0.4, agg=sc["agg"], routing=sc["routing"],
             ids=ids.get(sc["ids"], 0.96), mitigate=True, trust=sc["trustOn"], crypto=sc["crypto"], inspect_ms=0.01, edge=sc["edge"]),
    ]


def simulate(sc, ap, seed=1, target_packets=25000):
    t_wall = time.perf_counter()
    R = random.Random(seed)
    n, bw, rho, a, atk = int(sc["nodes"]), sc["bw"] * 1e6, sc["load"] / 100, sc["intensity"] / 100, sc["attack"]
    E = max(1, math.ceil(n / 8))
    edge_of = [i // 8 for i in range(n)]
    members = [[h for h in range(n) if edge_of[h] == e] for e in range(E)]
    svc_edge = PKT_BITS / bw
    core_cap = bw * max(E, 2) * 0.75
    svc_core = PKT_BITS / core_cap
    n_core = 2 if ap["routing"] else 1
    lam_host = [rho * bw / PKT_BITS / len(members[edge_of[h]]) for h in range(n)]
    total_rate = sum(lam_host)
    D = min(5.0, max(0.4, target_packets / max(total_rate, 1)))
    t_attack = 0.1 * D
    BUF = 100                                           # packets per output queue
    crypto_ms, crypto_j = CRYPTO[ap["crypto"]]

    # ---- attackers
    attackers, a_type = [], {}
    if atk != "None" and a > 0:
        relay_attack = atk in ("Blackhole", "Grayhole")
        m = max(1, round(n * a * (0.3 if relay_attack else 0.1)))
        attackers = R.sample(range(n), min(m, n - 2))
        for i, h in enumerate(attackers):
            a_type[h] = MIX[i % len(MIX)] if atk.startswith("Mixed") else atk
    att_set = set(attackers)
    relays_on = any(t in ("Blackhole", "Grayhole") for t in a_type.values())
    ch_pool = {e: [h for h in members[e]] for e in range(E)}

    # ---- state
    busy = {}
    ctrl_busy = [0.0] * ap["C"]
    ctrl_work = 0.0
    tables = [dict() for _ in range(E)]
    bucket = [[300.0, 0.0] for _ in range(E)]          # packet-in token bucket (edge pre-filtering)
    blocked, trust = set(), [100.0] * n
    first_det, first_block = {}, {}
    st = dict(sent=0, delivered=0, lost=0, bits=0, lat=[], energy=0.0, pin=0, pin_drop=0, overflow=0, forged_ok=0, forged=0,
              tp=0, tn=0, fp=0, fn=0, events=0, false_blocks=0, drop_queue=0, drop_ctrl=0, drop_attack=0, drop_blocked=0)

    ev, seq = [], 0

    def push(t, kind, data):
        nonlocal seq
        seq += 1
        heapq.heappush(ev, (t, seq, kind, data))

    for h in range(n):
        if h not in att_set:
            push(R.expovariate(lam_host[h]), "gen", h)
    for h in attackers:
        if a_type[h] in ("DDoS / Flooding", "Spoofing", "TDMA scheduling"):
            push(t_attack + R.random() * 1e-3, "atk", h)
    W = D / 40 / (2 if ap["edge"] else 1)
    push(W, "ids", None)
    flow_dst = [None] * n
    flow_id = [0] * n

    def link(lid, t, svc):
        b = busy.get(lid, 0.0)
        start = max(t, b)
        if start - t > BUF * svc:
            return None
        busy[lid] = start + svc
        return start + svc

    def setup(e, key, t):
        """returns time at which forwarding may proceed, or None if the packet-in is dropped"""
        nonlocal ctrl_work
        tbl = tables[e]
        if key in tbl:                                   # installed, or set-up already in progress
            return max(t, tbl[key])
        if ap["edge"]:
            tok = bucket[e]
            tok[0] = min(300.0, tok[0] + (t - tok[1]) * 3000.0)
            tok[1] = t
            if tok[0] < 1:
                st["pin_drop"] += 1
                return None
            tok[0] -= 1
        st["pin"] += 1
        c = e % ap["C"]
        start = max(t, ctrl_busy[c])
        if start - t > 0.1:
            st["pin_drop"] += 1
            return None
        svc = (ap["ctrl_ms"] + ap["inspect_ms"] * 4) / 1000
        ctrl_busy[c] = start + svc
        ctrl_work += svc
        ready = start + svc + 0.0005
        tbl[key] = ready
        if len(tbl) > 4000:                              # flow-table overflow: evict oldest half
            for k in list(tbl)[:2000]:
                del tbl[k]
            st["overflow"] += 1
        return ready

    # ---- main loop
    while ev:
        t, _, kind, d = heapq.heappop(ev)
        if t > D:
            break
        st["events"] += 1
        if kind == "gen":
            h = d
            push(t + R.expovariate(lam_host[h]), "gen", h)
            st["sent"] += 1
            st["energy"] += PKT_BITS * E_BIT + crypto_j
            if h in blocked:
                st["lost"] += 1
                st["drop_blocked"] += 1
                continue
            if flow_dst[h] is None or R.random() < 0.01:      # mean flow length: 100 packets
                dst = R.randrange(n - 1)
                flow_dst[h] = dst + (dst >= h)
                flow_id[h] += 1
            dst = flow_dst[h]
            e, e2 = edge_of[h], edge_of[dst]
            tt = t + crypto_ms / 1000
            # TDMA jamming of the source's edge
            jam = [x for x in attackers if a_type[x] == "TDMA scheduling" and edge_of[x] == e and x not in blocked and t > t_attack]
            if jam:
                ok = False
                for _ in range(3):
                    if R.random() > a * 0.6:
                        ok = True
                        break
                    tt += 0.002
                    st["energy"] += PKT_BITS * E_BIT
                if not ok:
                    st["lost"] += 1
                    st["drop_attack"] += 1
                    continue
            # cluster-head relay
            if relays_on and R.random() < 0.5:
                pool = [x for x in ch_pool[e] if x != h and x not in blocked]
                if pool:
                    ch = R.choice(pool)
                    tt += 0.0002
                    typ = a_type.get(ch)
                    if typ and t > t_attack and ((typ == "Blackhole") or (typ == "Grayhole" and R.random() < 0.5)):
                        st["lost"] += 1
                        st["drop_attack"] += 1
                        continue
            key = (e, e2) if ap["agg"] else (h, dst, flow_id[h])
            push(tt, "hop", [h, dst, t, 0, True, key, e, e2])
        elif kind == "atk":
            h = d
            typ = a_type[h]
            rate = {"DDoS / Flooding": a * 1.0, "Spoofing": a * 0.3, "TDMA scheduling": 0.02}[typ] * bw / PKT_BITS
            push(t + R.expovariate(max(rate, 1.0)), "atk", h)
            if h in blocked or typ == "TDMA scheduling":
                continue
            dst = R.randrange(n)
            e, e2 = edge_of[h], edge_of[dst]
            if typ == "DDoS / Flooding":
                key = (e, e2) if ap["agg"] else ("spoof", R.getrandbits(32))
            else:
                key = (e, e2) if ap["agg"] else (h, dst, 0)
                st["forged"] += 1
            push(t, "hop", [h, dst, t, 0, False, key, e, e2, typ])
        elif kind == "hop":
            p = d
            h, dst, t0, k, legit, key, e, e2 = p[:8]
            if k == 0:
                ready = setup(e, key, t)
                if ready is None:
                    if legit:
                        st["lost"] += 1
                        st["drop_ctrl"] += 1
                    continue
                if ready > t + 1e-12:                    # wait (buffered at the switch) until the rule is installed
                    push(ready, "hop", p)
                    continue
                svc = svc_edge
                if e == e2:
                    out = link(("down", e2), ready, svc)
                    nk = 3
                else:
                    out = link(("up", e), ready, svc)
                    nk = 1
            elif k == 1:
                if n_core == 2:
                    c = 0 if busy.get(("core", 0), 0) <= busy.get(("core", 1), 0) else 1
                else:
                    c = 0
                out = link(("core", c), t, svc_core)
                nk = 2
            elif k == 2:
                out = link(("down", e2), t, svc_edge)
                nk = 3
            if out is None:
                if legit:
                    st["lost"] += 1
                    st["drop_queue"] += 1
                continue
            out += ap["inspect_ms"] / 1000                       # per-hop inspection (processing delay)
            if nk == 3:
                arrive = out + 0.0001 + crypto_ms / 1000
                if legit:
                    st["delivered"] += 1
                    st["bits"] += PKT_BITS
                    st["lat"].append((arrive - t0) * 1000)
                elif len(p) > 8 and p[8] == "Spoofing" and ap["crypto"] == "none":
                    st["forged_ok"] += 1
                continue
            p[3] = nk
            push(out + 0.0001, "hop", p)
        elif kind == "ids":
            push(t + W, "ids", None)
            for h in range(n):
                if h in blocked:
                    continue
                is_att = h in att_set and t > t_attack
                acc_eff = 1 - (1 - ap["ids"]) * DIFF.get(a_type.get(h, atk), 1.0)
                if is_att:
                    flag = R.random() < max(0.3, acc_eff)
                    st["tp" if flag else "fn"] += 1
                    if flag and h not in first_det:
                        first_det[h] = t + (0.001 if ap["edge"] else 0.002 + ap["ctrl_ms"] / 1000)
                else:
                    flag = R.random() < (1 - acc_eff) * 0.03
                    st["fp" if flag else "tn"] += 1
                if not ap["mitigate"]:
                    continue
                if ap["trust"]:
                    trust[h] = max(0.0, trust[h] - 30) if flag else min(100.0, trust[h] + 5)
                    do_block = trust[h] < 50
                else:
                    do_block = flag
                if do_block:
                    blocked.add(h)
                    if h in att_set:
                        first_block[h] = t + 0.001
                    else:
                        st["false_blocks"] += 1

    D_eff = D
    lat = np.array(st["lat"]) if st["lat"] else np.array([0.0])
    legit_sent = st["sent"]
    det = [first_det[h] - t_attack for h in first_det if h in att_set]
    mit = [first_block[h] - t_attack for h in first_block]
    return {
        "latency_ms": float(lat.mean()), "latency_p95_ms": float(np.percentile(lat, 95)),
        "throughput_mbps": st["bits"] / D_eff / 1e6, "pdr_pct": 100 * st["delivered"] / max(1, legit_sent),
        "loss_pct": 100 * (1 - st["delivered"] / max(1, legit_sent)),
        "energy_j_per_min": (st["energy"] + P_IDLE * n * D_eff) * 60 / D_eff,
        "controller_util_pct": min(100.0, 100 * ctrl_work / (ap["C"] * D_eff)),
        "packet_in_per_s": st["pin"] / D_eff, "packet_in_dropped": st["pin_drop"], "flow_table_overflows": st["overflow"],
        "detection_time_ms": float(np.mean(det) * 1000) if det else None,
        "mitigation_time_ms": float(np.mean(mit) * 1000) if mit else None,
        "attackers_isolated_pct": 100 * len(mit) / len(attackers) if attackers else None,
        "detection_accuracy_pct": (50 * st["tp"] / max(1, st["tp"] + st["fn"]) + 50 * st["tn"] / max(1, st["tn"] + st["fp"])) if attackers else 100 * st["tn"] / max(1, st["tn"] + st["fp"]),
        "loss_breakdown": {"queue_overflow": st["drop_queue"], "controller_overload": st["drop_ctrl"], "attack": st["drop_attack"], "blocked_source": st["drop_blocked"]},
        "false_blocks": st["false_blocks"], "forged_accepted": st["forged_ok"],
        "packets_simulated": legit_sent + st["forged"], "events": st["events"], "sim_seconds": D_eff, "attackers": len(attackers),
        "wall_s": time.perf_counter() - t_wall,
    }


METRICS = [("latency_ms", "Mean latency (ms)", True), ("latency_p95_ms", "95th pct latency (ms)", True), ("throughput_mbps", "Throughput (Mbps)", False),
           ("pdr_pct", "Packet delivery ratio (%)", False), ("loss_pct", "Packet loss (%)", True), ("energy_j_per_min", "Device energy (J/min)", True),
           ("controller_util_pct", "Controller utilisation (%)", True), ("detection_time_ms", "Detection time (ms)", True),
           ("mitigation_time_ms", "Mitigation time (ms)", True), ("detection_accuracy_pct", "Detection accuracy – balanced (%)", False),
           ("false_blocks", "Innocent devices blocked", True), ("forged_accepted", "Forged packets accepted", True)]


def run(scenario, seeds=3, target_packets=25000, measured=None):
    sc = dict(DEFAULT)
    sc.update({k: v for k, v in (scenario or {}).items() if k in DEFAULT})
    sc["nodes"] = int(max(8, min(300, sc["nodes"])))
    sc["controllers"] = int(max(1, min(8, sc["controllers"])))
    t0 = time.perf_counter()
    aps = approaches(sc, measured)
    runs = {ap["key"]: [simulate(sc, ap, seed=1000 + s, target_packets=target_packets) for s in range(seeds)] for ap in aps}
    summary = {}
    for ap in aps:
        rs = runs[ap["key"]]
        summary[ap["key"]] = {"name": ap["name"], "config": {k: v for k, v in ap.items() if k not in ("key", "name")}}
        for m, _, _ in METRICS + [("packets_simulated", "", 0), ("events", "", 0), ("sim_seconds", "", 0), ("packet_in_per_s", "", 0), ("attackers_isolated_pct", "", 0)]:
            vals = [r[m] for r in rs if r[m] is not None]
            summary[ap["key"]][m] = {"mean": float(np.mean(vals)) if vals else None, "sd": float(np.std(vals, ddof=1)) if len(vals) > 1 else 0.0, "values": vals}
    tests = {}
    for m, label, _ in METRICS:
        a = summary["proposed"][m]["values"]
        tests[m] = {}
        for b in ("traditional", "security", "efficiency"):
            bv = summary[b][m]["values"]
            if len(a) > 1 and len(bv) > 1 and (np.std(a) > 0 or np.std(bv) > 0):
                tests[m][b] = float(stats.ttest_ind(a, bv, equal_var=False).pvalue)
            else:
                tests[m][b] = None
    return {"scenario": sc, "seeds": seeds, "metrics": [{"key": m, "label": l, "lower_is_better": lo} for m, l, lo in METRICS],
            "summary": summary, "tests": tests, "wall_s": time.perf_counter() - t0}
