"""
RYU SDN controller with an integrated ML intrusion detection system
(Figures 4.13, 4.14, 4.16, 4.21) for the
Secure and Efficient Software Defined Networking Framework for IoT Applications.

Features
  * L2 learning switch (OpenFlow 1.3) with table-miss rule and idle-timeout flows
  * polls flow statistics every POLL_INTERVAL seconds
  * builds per-source traffic features and classifies them with the hybrid RF+XGBoost model
  * device trust score; when trust < TRUST_BLOCK a DROP rule (priority 100) is installed
  * every block/unblock is appended to a SHA-256 hash-chained ledger (ledger.jsonl)

Run:
    ryu-manager --observe-links ids_controller.py
Environment variables:
    IDS_MODEL   path to the joblib bundle from python/ml/train_hybrid_ids.py (default ../ml/models/hybrid_ids.joblib)
"""
import hashlib
import json
import os
import time
from collections import defaultdict

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, DEAD_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.lib import hub
from ryu.lib.packet import ethernet, ether_types, ipv4, packet
from ryu.ofproto import ofproto_v1_3

POLL_INTERVAL = 5
TRUST_BLOCK = 50
PENALTY = {"Blackhole": 15, "Flooding": 15, "Grayhole": 10, "TDMA": 6}
MODEL_PATH = os.environ.get("IDS_MODEL", os.path.join(os.path.dirname(__file__), "..", "ml", "models", "hybrid_ids.joblib"))
LEDGER_PATH = os.path.join(os.path.dirname(__file__), "ledger.jsonl")


class Ledger:
    """Append-only, SHA-256 hash-chained security event log."""

    def __init__(self, path):
        self.path, self.prev = path, "0" * 64
        if os.path.exists(path):
            with open(path) as f:
                for line in f:
                    self.prev = json.loads(line)["hash"]

    def add(self, event, data):
        block = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "event": event, "data": data, "prev": self.prev}
        block["hash"] = hashlib.sha256(json.dumps(block, sort_keys=True).encode()).hexdigest()
        with open(self.path, "a") as f:
            f.write(json.dumps(block) + "\n")
        self.prev = block["hash"]


class SDNIoTIDS(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.datapaths = {}
        self.ip_edge = {}                      # src ip -> (dpid, in_port) where the host attaches
        self.prev_stats = {}                   # (dpid, match) -> (packets, bytes)
        self.trust = defaultdict(lambda: 100.0)
        self.blocked = set()
        self.ledger = Ledger(LEDGER_PATH)
        self.model = self._load_model()
        self.monitor = hub.spawn(self._monitor)

    # ---------------- model ----------------
    def _load_model(self):
        try:
            import joblib
            bundle = joblib.load(MODEL_PATH)
            self.logger.info("[IDS] hybrid model loaded: %s (%d features, classes=%s)",
                             MODEL_PATH, len(bundle["features"]), bundle["classes"])
            self.ledger.add("MODEL_DEPLOYED", {"path": MODEL_PATH, "accuracy": bundle.get("accuracy")})
            return bundle
        except Exception as e:  # noqa: BLE001
            self.logger.warning("[IDS] no model loaded (%s) - running as learning switch only", e)
            return None

    # ---------------- switch handshake (Fig 4.13 / 4.14) ----------------
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        dp = ev.msg.datapath
        ofp, parser = dp.ofproto, dp.ofproto_parser
        self.add_flow(dp, 0, parser.OFPMatch(), [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)])
        self.logger.info("[SWITCH] connected: dpid=%016x  table-miss flow installed", dp.id)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def state_change_handler(self, ev):
        dp = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            self.datapaths[dp.id] = dp
        elif ev.state == DEAD_DISPATCHER:
            self.datapaths.pop(dp.id, None)

    def add_flow(self, dp, priority, match, actions, idle=0, hard=0, buffer_id=None):
        ofp, parser = dp.ofproto, dp.ofproto_parser
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)] if actions else []
        kw = dict(datapath=dp, priority=priority, match=match, instructions=inst, idle_timeout=idle, hard_timeout=hard)
        if buffer_id is not None:
            kw["buffer_id"] = buffer_id
        dp.send_msg(parser.OFPFlowMod(**kw))

    # ---------------- packet-in: learning switch (Fig 4.16) ----------------
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        dp = msg.datapath
        ofp, parser = dp.ofproto, dp.ofproto_parser
        in_port = msg.match["in_port"]
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]
        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return
        self.mac_to_port.setdefault(dp.id, {})[eth.src] = in_port
        ip = pkt.get_protocol(ipv4.ipv4)
        if ip and ip.src not in self.ip_edge:
            self.ip_edge[ip.src] = (dp.id, in_port)
        if ip and ip.src in self.blocked:
            return
        out_port = self.mac_to_port[dp.id].get(eth.dst, ofp.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]
        if out_port != ofp.OFPP_FLOOD:
            if ip:
                match = parser.OFPMatch(in_port=in_port, eth_type=0x0800, ipv4_src=ip.src, ipv4_dst=ip.dst)
            else:
                match = parser.OFPMatch(in_port=in_port, eth_dst=eth.dst, eth_src=eth.src)
            self.add_flow(dp, 1, match, actions, idle=60)
        data = msg.data if msg.buffer_id == ofp.OFP_NO_BUFFER else None
        dp.send_msg(parser.OFPPacketOut(datapath=dp, buffer_id=msg.buffer_id, in_port=in_port, actions=actions, data=data))

    # ---------------- monitoring + detection (Fig 4.21) ----------------
    def _monitor(self):
        while True:
            for dp in list(self.datapaths.values()):
                dp.send_msg(dp.ofproto_parser.OFPFlowStatsRequest(dp))
            hub.sleep(POLL_INTERVAL)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def flow_stats_reply_handler(self, ev):
        per_src = defaultdict(lambda: {"flows": 0, "pkts": 0, "bytes": 0, "dsts": set(), "durations": []})
        for st in ev.msg.body:
            src, dst = st.match.get("ipv4_src"), st.match.get("ipv4_dst")
            if st.priority != 1 or not src:
                continue
            key = (ev.msg.datapath.id, str(st.match))
            p0, b0 = self.prev_stats.get(key, (0, 0))
            self.prev_stats[key] = (st.packet_count, st.byte_count)
            f = per_src[src]
            f["flows"] += 1
            f["pkts"] += st.packet_count - p0
            f["bytes"] += st.byte_count - b0
            f["dsts"].add(dst)
            f["durations"].append(st.duration_sec)
        for src, f in per_src.items():
            self._classify(src, f)

    def _classify(self, src, f):
        if self.model is None or src in self.blocked:
            return
        # map controller-side flow statistics to the model's feature vector (missing features -> 0)
        live = {"DATA_S": f["pkts"], "DATA_R": f["pkts"], "ADV_S": len(f["dsts"]), "JOIN_R": f["flows"],
                "Data_Sent_To_BS": f["bytes"] / 1000.0, "Expaned_Energy": f["bytes"] / 1e6}
        x = [[live.get(name, 0.0) for name in self.model["features"]]]
        x = self.model["scaler"].transform(x)
        proba = self.model["model"].predict_proba(x)[0]
        label = self.model["classes"][proba.argmax()]
        if label == "Normal":
            self.trust[src] = min(100.0, self.trust[src] + 1)
            return
        self.trust[src] -= PENALTY.get(label, 8)
        self.logger.info("[IDS] %s suspected from %s conf=%.2f trust=%.0f", label, src, proba.max(), self.trust[src])
        if self.trust[src] < TRUST_BLOCK:
            self.block(src, label, float(proba.max()))

    def block(self, src, label, conf):
        dpid, _ = self.ip_edge.get(src, (None, None))
        targets = [self.datapaths[dpid]] if dpid in self.datapaths else list(self.datapaths.values())
        for dp in targets:
            parser = dp.ofproto_parser
            self.add_flow(dp, 100, parser.OFPMatch(eth_type=0x0800, ipv4_src=src), [], hard=300)
        self.blocked.add(src)
        self.logger.warning("[IDS] %s attack from %s -> DROP rule installed (priority=100, 300 s)", label, src)
        self.ledger.add("BLOCK", {"ip": src, "attack": label, "confidence": round(conf, 3), "trust": self.trust[src]})
        hub.spawn_after(300, self._unblock, src)

    def _unblock(self, src):
        self.blocked.discard(src)
        self.trust[src] = 60.0
        self.ledger.add("UNBLOCK", {"ip": src, "reason": "hard_timeout expired"})
