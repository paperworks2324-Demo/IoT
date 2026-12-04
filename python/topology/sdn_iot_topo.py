#!/usr/bin/env python3
"""
SDN-IoT Mininet topology (Figure 4.12) for the
Secure and Efficient Software Defined Networking Framework for IoT Applications.

Builds a tree topology of OpenFlow 1.3 switches with IoT hosts and connects it to
a remote RYU controller (start python/controller/ids_controller.py first).

Usage:
    sudo python3 sdn_iot_topo.py                 # tree depth=3, fanout=2 (7 switches, 8 hosts)
    sudo python3 sdn_iot_topo.py --depth 2 --fanout 4
    sudo python3 sdn_iot_topo.py --controller-ip 127.0.0.1 --port 6653
"""
import argparse

from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import info, setLogLevel
from mininet.net import Mininet
from mininet.node import OVSKernelSwitch, RemoteController
from mininet.topo import Topo


class IoTTreeTopo(Topo):
    """Tree of OpenFlow switches; leaves are IoT devices (sensors, actuators, gateways)."""

    def build(self, depth=3, fanout=2, bw=10, delay="2ms"):
        self.host_count = 0
        self.switch_count = 0
        self.bw, self.delay = bw, delay
        self._add_tree(depth, fanout)

    def _add_tree(self, depth, fanout):
        if depth > 0:
            self.switch_count += 1
            sw = self.addSwitch(f"s{self.switch_count}", protocols="OpenFlow13")
            for _ in range(fanout):
                child = self._add_tree(depth - 1, fanout)
                self.addLink(sw, child, bw=self.bw, delay=self.delay)
            return sw
        self.host_count += 1
        n = self.host_count
        return self.addHost(f"h{n}", ip=f"10.0.0.{n}/24", mac=f"00:00:00:00:00:{n:02x}")


def run(args):
    topo = IoTTreeTopo(depth=args.depth, fanout=args.fanout)
    net = Mininet(topo=topo, switch=OVSKernelSwitch, link=TCLink, controller=None, autoSetMacs=False)
    net.addController("c0", controller=RemoteController, ip=args.controller_ip, port=args.port)
    net.start()
    info(f"\n*** Network: {len(net.hosts)} IoT devices, {len(net.switches)} switches, 1 RYU controller\n")
    if args.mqtt:
        # optional: run an MQTT broker on h1 and periodic sensor publishers on the other hosts
        broker = net.hosts[0]
        broker.cmd("mosquitto -d -p 1883")
        for h in net.hosts[1:]:
            h.cmd(f"while true; do mosquitto_pub -h {broker.IP()} -t iot/{h.name}/temp -m $RANDOM; sleep 2; done &")
        info("*** MQTT broker on h1, sensor publishers started\n")
    info("*** Try: pingall | iperf | dump | links | sh ovs-ofctl -O OpenFlow13 dump-flows s1\n")
    CLI(net)
    net.stop()


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--depth", type=int, default=3)
    p.add_argument("--fanout", type=int, default=2)
    p.add_argument("--controller-ip", default="127.0.0.1")
    p.add_argument("--port", type=int, default=6653)
    p.add_argument("--mqtt", action="store_true", help="start MQTT broker + sensor traffic (needs mosquitto)")
    setLogLevel("info")
    run(p.parse_args())
