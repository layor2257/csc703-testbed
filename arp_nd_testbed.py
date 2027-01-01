#!/usr/bin/env python3
"""CSC 703 testbed: ARP (IPv4) vs IPv6 Neighbour Discovery on Linux network namespaces joined by a Linux bridge.

Run as root on a disposable Linux machine (it creates and deletes namespaces and a bridge called brx):
    sudo python3 arp_nd_testbed.py <output_dir>
Needs: iproute2, iputils-ping, python3-scapy, and sniff.py in the same folder.

Metrics (see Section 4.3 of the paper):
  M1 resolution latency  = RTT of first ping with empty neighbour caches minus RTT of an immediate second ping
  M2 control bytes       = frame lengths of one ARP / ND exchange captured on the sender
  M3 load on uninvolved hosts while h0 resolves every other host once:
       frames arriving at an observer's interface, and NS processed by its ICMPv6 stack (Icmp6InNeighborSolicits)
  M5 start-up            = time for a new IPv6 address to leave the tentative (DAD) state; IPv4 time to first reply
  M6 spoofing exposure   = does one forged ARP reply / Neighbour Advertisement change the victim's cache, and how fast;
                           repeated with a static (permanent) entry as the mitigation. Isolated namespaces only.
"""
import json, os, random, re, statistics, subprocess, sys, time

OUT = sys.argv[1] if len(sys.argv) > 1 else "results"
os.makedirs(OUT, exist_ok=True)
BR = "brx"
random.seed(2026)
DEVNULL = subprocess.DEVNULL


def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, text=True, capture_output=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"FAILED: {cmd}\n{r.stderr}")
    return r.stdout


def ns(h, cmd, check=True):
    return sh(f"ip netns exec {h} {cmd}", check=check)


def ip4(i): return f"10.0.{i // 250}.{i % 250 + 1}"
def ip6(i): return f"fd00::{i + 1:x}"


def teardown():
    for tok in sh("ip netns list", check=False).split():
        if re.fullmatch(r"(h|dad)\d+", tok):
            sh(f"ip netns del {tok}", check=False)
    sh(f"ip link del {BR}", check=False)
    time.sleep(0.5)


def add_host(name, idx_link, v6_addr=None, v4_addr=None, dad=False):
    sh(f"ip netns add {name}")
    sh(f"ip link add v{idx_link} type veth peer name eth0 netns {name}")
    sh(f"ip link set v{idx_link} master {BR} up")
    if not dad:
        ns(name, "sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0 net.ipv6.conf.eth0.accept_dad=0")
    ns(name, "sysctl -qw net.ipv6.conf.eth0.router_solicitations=0")
    ns(name, "ip link set lo up")
    ns(name, "ip link set eth0 up")
    if v4_addr: ns(name, f"ip addr add {v4_addr}/16 dev eth0")
    if v6_addr: ns(name, f"ip -6 addr add {v6_addr}/64 dev eth0" + ("" if dad else " nodad"))


def setup(n, snooping):
    teardown()
    sh(f"ip link add {BR} type bridge")
    sh(f"ip link set {BR} type bridge mcast_snooping {snooping}")
    if snooping:
        sh(f"ip link set {BR} type bridge mcast_querier 1")
    sh(f"ip link set {BR} up")
    for i in range(n):
        add_host(f"h{i}", i, v6_addr=ip6(i), v4_addr=ip4(i))
    time.sleep(3)
    info = {"mdb_groups": None, "snoop_wait_s": 0}
    if snooping:
        t0 = time.monotonic()
        while True:
            groups = sum(1 for l in sh(f"bridge mdb show dev {BR}", check=False).splitlines() if "ff02::1:ff" in l)
            if groups >= n or time.monotonic() - t0 > 90: break
            time.sleep(1)
        time.sleep(45)       # Linux bridge floods until its own querier is active; 20 s proved too short at n = 50
        info = {"mdb_groups": groups, "snoop_wait_s": round(time.monotonic() - t0, 1)}
    return info


def mac(h):
    return re.search(r"([0-9a-f]{2}(?::[0-9a-f]{2}){5})", ns(h, "ip -br link show eth0")).group(1)


def flush(h, v6):
    fam = '-6' if v6 else '-4'
    ns(h, f"ip {fam} neigh flush dev eth0 nud all", check=False)


def leftover(h, v6):
    """Neighbour entries still present (other than FAILED/INCOMPLETE) after a flush."""
    out = ns(h, f"ip {'-6' if v6 else '-4'} neigh show dev eth0", check=False)
    return sum(1 for l in out.splitlines() if l.strip() and "FAILED" not in l and "INCOMPLETE" not in l)


def ping(h, target, v6, wait=2):
    out = ns(h, f"ping {'-6' if v6 else '-4'} -c1 -W{wait} {target}", check=False)
    m = re.search(r"time=([\d.]+) ms", out)
    return float(m.group(1)) if m else None


def summary(xs):
    xs = [x for x in xs if x is not None]
    if not xs:
        return {"n": 0}
    s = sorted(xs)
    sd = statistics.stdev(xs) if len(xs) > 1 else 0.0
    return {"n": len(xs), "mean": statistics.mean(xs), "sd": sd, "median": statistics.median(xs),
            "p95": s[min(len(s) - 1, int(round(0.95 * (len(s) - 1))))], "min": s[0], "max": s[-1],
            "ci95": 1.96 * sd / len(xs) ** 0.5}


SNIFF = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sniff.py")


def capture_start(h, path):
    p = subprocess.Popen(["ip", "netns", "exec", h, "python3", SNIFF, "eth0", path], stdout=DEVNULL, stderr=DEVNULL)
    time.sleep(1.0)
    return p


def capture_stop(p, path):
    time.sleep(0.5); p.terminate(); p.wait(timeout=10)
    return json.load(open(path))


def snmp6(h, key):
    m = re.search(rf"^{key}\s+(\d+)", ns(h, "cat /proc/net/snmp6"), flags=re.M)
    return int(m.group(1)) if m else 0


# ---------------------------------------------------------------- M1 latency
def m1_latency(n, trials=100):
    res = {}
    for v6 in (False, True):
        cold, warm, diff, not_flushed = [], [], [], 0
        obs_cap = capture_start("h1", f"/tmp/m1_{'nd' if v6 else 'arp'}_h1.json")
        aimed_at_h1 = 0
        for _ in range(trials):
            t = random.randrange(1, n)
            aimed_at_h1 += (t == 1)
            flush("h0", v6); flush(f"h{t}", v6)
            target = ip6(t) if v6 else ip4(t)
            if ns("h0", f"ip {'-6' if v6 else '-4'} neigh show {target} dev eth0", check=False).strip(): not_flushed += 1
            c = ping("h0", target, v6); w = ping("h0", target, v6)
            cold.append(c); warm.append(w)
            if c is not None and w is not None: diff.append(c - w)
        got = capture_stop(obs_cap, f"/tmp/m1_{'nd' if v6 else 'arp'}_h1.json")
        req = "ns" if v6 else "arp_request"
        seen = sum(1 for f in got if not f["outgoing"] and f["kind"] == req)
        res["ND" if v6 else "ARP"] = {"observer_h1_requests_seen": seen, "trials_aimed_at_h1": aimed_at_h1,
                                      "cold_ms": summary(cold), "warm_ms": summary(warm),
                                      "resolution_ms": summary(diff),
                                      "failures": sum(1 for c in cold if c is None), "entries_not_flushed": not_flushed}
    return res


# ---------------------------------------------------------------- M2 bytes
def m2_bytes():
    out = {}
    for v6 in (False, True):
        path = f"/tmp/m2_{'nd' if v6 else 'arp'}.json"
        flush("h0", v6); flush("h1", v6)
        p = capture_start("h0", path)
        ping("h0", ip6(1) if v6 else ip4(1), v6)
        fr = capture_stop(p, path)
        keep = ("ns", "na") if v6 else ("arp_request", "arp_reply")
        names = {"ns": "NS", "na": "NA", "arp_request": "request", "arp_reply": "reply"}
        out["ND" if v6 else "ARP"] = [{"kind": names[f["kind"]], "length": f["len"],
                                       "direction": "sent" if f["outgoing"] else "received"} for f in fr if f["kind"] in keep]
    return out


# ---------------------------------------------------------------- M3 load on uninvolved hosts
def m3_load(n, observers=(1, 2, 3)):
    res = {}
    for v6 in (False, True):
        flush("h0", v6)
        for o in observers: flush(f"h{o}", v6)
        left = leftover("h0", v6)
        before = {o: snmp6(f"h{o}", "Icmp6InNeighborSolicits") for o in observers}
        caps = {o: capture_start(f"h{o}", f"/tmp/m3_{o}.json") for o in observers}
        caps[0] = capture_start("h0", "/tmp/m3_0.json")
        fails = 0
        for t in range(1, n):
            if ping("h0", ip6(t) if v6 else ip4(t), v6, wait=1) is None: fails += 1
        got = {o: capture_stop(p, f"/tmp/m3_{o}.json") for o, p in caps.items()}
        req = "ns" if v6 else "arp_request"
        sent = [f for f in got[0] if f["outgoing"] and f["kind"] == req]
        sender = {"requests_sent": len(sent), "sent_broadcast_or_multicast": sum(1 for f in sent if f["multicast"]),
                  "sent_unicast": sum(1 for f in sent if not f["multicast"]), "entries_left_after_flush": left}
        per = {}
        for o in observers:
            inc = [f for f in got[o] if not f["outgoing"]]
            if v6:
                arriving = sum(1 for f in inc if f["kind"] == "ns")
                processed = snmp6(f"h{o}", "Icmp6InNeighborSolicits") - before[o]
            else:
                arriving = sum(1 for f in inc if f["kind"] == "arp_request")
                processed = arriving          # every ARP broadcast is passed to arp_rcv
            per[f"h{o}"] = {"requests_arriving": arriving, "requests_processed_by_stack": processed}
        res["ND" if v6 else "ARP"] = {"per_observer": per, "sender_h0": sender, "ping_failures": fails, "targets": n - 1}
    return res


# ---------------------------------------------------------------- M5 start-up / DAD
def m5_startup(trials=20):
    dad_ms, v4_ms = [], []
    for k in range(trials):
        h = f"dad{k}"
        add_host(h, 9000 + k, v6_addr=None, v4_addr=None, dad=True)
        time.sleep(2.5)                                    # let link-local DAD finish first
        t0 = time.monotonic()
        ns(h, f"ip -6 addr add fd00::f{k:03x}/64 dev eth0")
        while ns(h, "ip -6 addr show dev eth0 tentative", check=False).strip():
            if time.monotonic() - t0 > 10: break
            time.sleep(0.005)
        dad_ms.append((time.monotonic() - t0) * 1000)
        t1 = time.monotonic()
        ns(h, f"ip addr add 10.0.200.{k + 1}/16 dev eth0")
        ok = ping(h, ip4(1), False, wait=2)
        v4_ms.append((time.monotonic() - t1) * 1000 if ok is not None else None)
        sh(f"ip netns del {h}", check=False)
    return {"ipv6_dad_ms": summary(dad_ms), "ipv4_first_reply_ms": summary(v4_ms),
            "note": "Polling interval 5 ms plus process start-up; values include measurement overhead."}


# ---------------------------------------------------------------- M6 spoofing
SCAPY_ARP = ("from scapy.all import Ether,ARP,sendp; "
             "sendp(Ether(dst='{vm}',src='{am}')/ARP(op=2,psrc='{sip}',hwsrc='{am}',pdst='{vip}',hwdst='{vm}'),iface='eth0',verbose=0); import time; print(repr(time.time()))")
SCAPY_NA = ("from scapy.all import Ether,IPv6,ICMPv6ND_NA,ICMPv6NDOptDstLLAddr,sendp; "
            "sendp(Ether(dst='{vm}',src='{am}')/IPv6(src='{sip}',dst='{vip}',hlim=255)/"
            "ICMPv6ND_NA(tgt='{sip}',R=0,S=0,O=1)/ICMPv6NDOptDstLLAddr(lladdr='{am}'),iface='eth0',verbose=0); import time; print(repr(time.time()))")


def m6_spoof(trials=20):
    victim, real, attacker = "h1", 2, "h9"
    vm, am, rm = mac(victim), mac(attacker), mac(f"h{real}")
    res = {}
    for v6 in (False, True):
        fam = "-6" if v6 else "-4"
        sip, vip = (ip6(real), ip6(1)) if v6 else (ip4(real), ip4(1))
        for static in (False, True):
            hits, delays = 0, []
            for _ in range(trials):
                ns(victim, f"ip {fam} neigh del {sip} dev eth0", check=False)
                if static:
                    ns(victim, f"ip {fam} neigh replace {sip} lladdr {rm} dev eth0 nud permanent")
                else:
                    ping(victim, sip, v6)
                time.sleep(1.5)                            # past the ARP locktime (1 s default)
                code = (SCAPY_NA if v6 else SCAPY_ARP).format(vm=vm, am=am, sip=sip, vip=vip)
                t_send = float(ns(attacker, f"python3 -c \"{code}\"").strip().splitlines()[-1])
                poisoned = False
                while time.time() - t_send < 2.0:
                    if am in ns(victim, f"ip {fam} neigh show {sip} dev eth0", check=False):
                        poisoned = True; break
                    time.sleep(0.002)
                if poisoned:
                    hits += 1; delays.append((time.time() - t_send) * 1000)
            res[f"{'ND' if v6 else 'ARP'}_{'static_entry' if static else 'default'}"] = {
                "poisoned": hits, "trials": trials, "time_to_detect_ms": summary(delays),
                "note": "time from send to the change being seen by polling (includes ~5 ms polling and process overhead)"}
    ns(victim, "ip neigh flush dev eth0", check=False)
    return res


def environment():
    return {"kernel": sh("uname -r").strip(), "iproute2": sh("ip -V", check=False).strip(),
            "os": sh("cat /etc/os-release | grep PRETTY_NAME", check=False).strip(),
            "cpus": os.cpu_count(), "ping": sh("ping -V 2>&1 | head -1", check=False).strip(),
            "tcpdump": sh("tcpdump --version 2>&1 | head -1", check=False).strip(),
            "date_utc": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())}


def main():
    results = {"environment": environment(), "runs": []}
    for snooping in (0, 1):
        for n in (10, 50, 100, 250):
            print(f"setup n={n} snooping={snooping}", flush=True)
            info = setup(n, snooping)
            run = {"n": n, "mld_snooping": snooping, **info, "M1": m1_latency(n), "M3": m3_load(n)}
            if n == 10 and snooping == 0:
                run["M2"] = m2_bytes()
                run["M6"] = m6_spoof()
                run["M5"] = m5_startup()
            results["runs"].append(run)
            json.dump(results, open(os.path.join(OUT, "raw.json"), "w"), indent=2)
    teardown()
    print("done", flush=True)


if __name__ == "__main__":
    main()
