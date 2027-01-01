#!/usr/bin/env python3
"""Minimal frame counter for the CSC 703 testbed (replaces tcpdump, which AppArmor blocks from writing files).
Usage (inside a namespace):  python3 sniff.py <iface> <out.json>   ; stop with SIGTERM.
Records ARP and ICMPv6 frame kinds, lengths and direction."""
import json, signal, socket, struct, sys

s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))   # ETH_P_ALL
s.bind((sys.argv[1], 0))
s.settimeout(0.2)
frames, stop = [], False


def handler(*_):
    global stop
    stop = True


signal.signal(signal.SIGTERM, handler)
ICMP6 = {128: "echo_request", 129: "echo_reply", 133: "rs", 134: "ra", 135: "ns", 136: "na"}
while not stop:
    try:
        data, addr = s.recvfrom(65535)
    except socket.timeout:
        continue
    if len(data) < 14:
        continue
    et = struct.unpack("!H", data[12:14])[0]
    kind = None
    if et == 0x0806 and len(data) >= 22:
        op = struct.unpack("!H", data[20:22])[0]
        kind = {1: "arp_request", 2: "arp_reply"}.get(op, "arp_other")
    elif et == 0x86DD and len(data) >= 55 and data[20] == 58:     # IPv6, next header ICMPv6
        kind = ICMP6.get(data[54], f"icmp6_{data[54]}")
    if kind:
        frames.append({"kind": kind, "len": len(data), "outgoing": addr[2] == socket.PACKET_OUTGOING,
                       "broadcast": data[:6] == b"\xff" * 6, "multicast": bool(data[0] & 1)})
json.dump(frames, open(sys.argv[2], "w"))
