#!/usr/bin/env python3
import argparse
import os
import sys
import subprocess
import re
import time
import random
import statistics
import ipaddress
import xml.etree.ElementTree as ET
from multiprocessing import Pool
from pathlib import Path

CUSTOM_PORTS = [
    22, 80, 443, 445, 548, 1099, 2375, 2376, 3306, 3389, 5037, 5432,
    5555, 5559, 5900, 6000, 63342, 6379, 6443, 8000, 8080, 8888,
    9222, 9418, 11434, 27017, 50000
]

DISCOVERY_PROBES = {
    "arp": ["-PR"],
    "icmp": ["-PE", "-PP"],
    "tcp_syn": ["-PS22,80,443,445,3389"],
    "tcp_ack": ["-PA80,443"]  # Only used for non-private networks (see stage1_discovery)
}

# ------------------------- helpers -------------------------

def is_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0

def run_cmd_capture(cmd, timeout=None):
    """Run a command and capture stdout+stderr as text."""
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           text=True, timeout=timeout)
        return p.returncode, p.stdout
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or "") + "\n[TIMEOUT]\n"
        return 124, out

def run_cmd_log(cmd, log_path):
    with open(log_path, "w", encoding="utf-8") as f:
        p = subprocess.run(cmd, stdout=f, stderr=subprocess.STDOUT, text=True)
    return p.returncode

def parse_up_hosts(xml_path):
    up = []
    tree = ET.parse(xml_path)
    root = tree.getroot()
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") == "up":
            addr = host.find("address[@addrtype='ipv4']")
            if addr is None:
                addr = host.find("address")
            if addr is not None:
                up.append(addr.get("addr"))
    return sorted(set(up))

def parse_open_ports(xml_path):
    host_ports = {}
    tree = ET.parse(xml_path)
    root = tree.getroot()
    for host in root.findall("host"):
        addr = host.find("address[@addrtype='ipv4']")
        if addr is None:
            addr = host.find("address")
        if addr is None:
            continue
        ip = addr.get("addr")
        ports = set()
        ports_el = host.find("ports")
        if ports_el is None:
            continue
        for port in ports_el.findall("port"):
            state = port.find("state")
            if state is None:
                continue
            if state.get("state") in ("open", "open|filtered"):
                ports.add(int(port.get("portid")))
        if ports:
            host_ports.setdefault(ip, set()).update(ports)
    return host_ports

# ------------------------- target helpers -------------------------

def is_private_target(t):
    """Return True if the target string is an IPv4 private address or CIDR."""
    try:
        # ip_network handles both single IP and CIDR when strict=False
        net = ipaddress.ip_network(t, strict=False)
        return net.version == 4 and net.is_private
    except Exception:
        return False

def has_private_targets(target_lines):
    return any(is_private_target(t.strip()) for t in target_lines if t.strip() and not t.startswith("#"))

# ------------------------- reliability auto-tune -------------------------

LOSS_RE = re.compile(r"Lost:\s*(\d+)\s*\(([\d.]+)%\)")
PROBES_RE = re.compile(r"Probes Sent:\s*(\d+)\s*\|\s*Rcvd:\s*(\d+)\s*\|")
RTT_RE = re.compile(r"Max rtt:\s*([\d.]+)ms\s*\|\s*Min rtt:\s*([\d.]+)ms\s*\|\s*Avg rtt:\s*([\d.]+)ms")

def parse_nping_stats(text):
    """
    Returns dict with: rcvd, sent, loss_pct, max_rtt_ms, min_rtt_ms, avg_rtt_ms
    """
    sent = rcvd = None
    m = PROBES_RE.search(text)
    if m:
        sent = int(m.group(1))
        rcvd = int(m.group(2))

    loss_pct = None
    m = LOSS_RE.search(text)
    if m:
        loss_pct = float(m.group(2))

    max_rtt = min_rtt = avg_rtt = None
    m = RTT_RE.search(text)
    if m:
        max_rtt = float(m.group(1))
        min_rtt = float(m.group(2))
        avg_rtt = float(m.group(3))

    if rcvd is None or sent is None:
        # fallback: if only Raw packets line exists, ignore
        return None

    return {
        "sent": sent,
        "rcvd": rcvd,
        "loss_pct": loss_pct if loss_pct is not None else (100.0 if rcvd == 0 else 0.0),
        "max_rtt_ms": max_rtt,
        "min_rtt_ms": min_rtt,
        "avg_rtt_ms": avg_rtt
    }

def expand_targets_for_calibration(target_lines, max_samples):
    """
    Pull a distributed set of concrete IPs/hosts to test. Handles:
    - single IP
    - CIDR (samples across the range, not just first/mid)
    Skips wildcard/range syntaxes it can't parse.
    """
    samples = []
    for t in target_lines:
        if len(samples) >= max_samples:
            break
        t = t.strip()
        if not t or t.startswith("#"):
            continue

        # CIDR?
        if "/" in t:
            try:
                net = ipaddress.ip_network(t, strict=False)
                if net.version == 4 and net.num_addresses > 2:
                    usable = net.num_addresses - 2  # exclude network/broadcast
                    step = max(1, usable // max_samples)
                    # Start from first usable address
                    for i in range(max_samples):
                        if len(samples) >= max_samples:
                            break
                        offset = 1 + i * step
                        if offset >= usable:
                            break
                        host_ip = net.network_address + offset
                        if host_ip == net.broadcast_address:
                            break
                        samples.append(str(host_ip))
                    continue
                # Very small nets fallback to existing behavior
                samples.append(str(net.network_address))
                continue
            except Exception:
                continue

        # Plain IP?
        try:
            ipaddress.ip_address(t)
            samples.append(t)
            continue
        except Exception:
            pass

        # Hostname: keep it (nping accepts hostnames)
        # But skip wildcards/ranges like 10.0.*.1-24
        if "*" in t or "-" in t:
            continue
        samples.append(t)

    # de-dup
    uniq = []
    seen = set()
    for x in samples:
        if x not in seen:
            uniq.append(x)
            seen.add(x)
    return uniq[:max_samples]

def nping_test(host, mode, count, delay, tcp_ports):
    """
    mode: 'icmp' or 'tcp'
    """
    cmd = ["nping", "-c", str(count), f"--delay", delay, host]
    if mode == "icmp":
        cmd.insert(1, "--icmp")
    else:
        cmd.insert(1, "--tcp")
        cmd += ["-p", tcp_ports, "--flags", "syn"]
    rc, out = run_cmd_capture(cmd, timeout=60 + count)
    stats = parse_nping_stats(out)
    return rc, out, stats

def quick_discovery_for_calibration(args, target_lines, outdir, limit):
    """
    Fast discovery to find real hosts for calibration without user hints.
    Uses ARP (if private), ICMP, and TCP SYN (no TCP ACK) to avoid RST floods.
    """
    # Bound the scope so we don't scan an entire /16 just to pick a few hosts
    candidate_count = max(limit * 4, limit)
    candidates = expand_targets_for_calibration(target_lines, candidate_count)
    if not candidates:
        return []

    # Write a tiny temp list for the quick probe
    tmp_targets = outdir / "00_calib_targets.txt"
    tmp_targets.write_text("\n".join(candidates) + "\n", encoding="utf-8")

    xml_out = outdir / "00_calib_discovery.xml"
    log_out = outdir / "00_calib_discovery.log"

    cmd = [
        "nmap", "-sn", "-n", "-T4",
        "--max-retries", "1",
        "--host-timeout", "3s",
        "-iL", str(tmp_targets)
    ]
    if has_private_targets(target_lines):
        cmd += DISCOVERY_PROBES["arp"]
    cmd += DISCOVERY_PROBES["icmp"] + DISCOVERY_PROBES["tcp_syn"]
    cmd += ["-oX", str(xml_out)]

    rc = run_cmd_log(cmd, log_out)
    if rc != 0 or not xml_out.exists():
        return []

    hosts = parse_up_hosts(xml_out)
    return hosts[:limit]

def classify_reliability(samples_stats):
    """
    samples_stats: list of dicts with loss_pct/max/min/avg
    Returns: (tier, metrics dict)
    """
    if not samples_stats:
        return "unknown", {}

    loss = [s["loss_pct"] for s in samples_stats if s.get("loss_pct") is not None]
    maxr = [s["max_rtt_ms"] for s in samples_stats if s.get("max_rtt_ms") is not None]
    jitter = [(s["max_rtt_ms"] - s["min_rtt_ms"]) for s in samples_stats
              if s.get("max_rtt_ms") is not None and s.get("min_rtt_ms") is not None]

    med_loss = statistics.median(loss) if loss else 100.0
    med_maxr = statistics.median(maxr) if maxr else None
    med_jit = statistics.median(jitter) if jitter else None

    # Heuristic tiers
    if med_maxr is None:
        tier = "unknown"
    elif med_loss <= 1.0 and med_maxr <= 120 and (med_jit is None or med_jit <= 50):
        tier = "high"
    elif med_loss <= 5.0 and med_maxr <= 350:
        tier = "medium"
    else:
        tier = "low"

    return tier, {"med_loss_pct": med_loss, "med_max_rtt_ms": med_maxr, "med_jitter_ms": med_jit}

def autotune_params(tier, measured_max_rtt_ms):
    """
    Returns recommended (timing_T, max_rate, initial_rtt, max_rtt)
    RTT guidance follows Nmap docs: initial ~= 2x max RTT; max ~= 3–4x max RTT
    with sane clamps.
    """
    # Defaults if we can't measure RTT
    if measured_max_rtt_ms is None:
        if tier == "high":
            return 4, 800, None, None
        if tier == "medium":
            return 3, 300, None, None
        if tier == "low":
            return 2, 120, None, None
        return 3, 200, None, None

    # Compute RTT timeouts
    initial = int(max(100, min(1000, 2.0 * measured_max_rtt_ms)))  # ms
    maxrtt = int(max(100, min(1000, 4.0 * measured_max_rtt_ms)))   # ms

    if tier == "high":
        return 4, 1000, f"{initial}ms", f"{maxrtt}ms"
    if tier == "medium":
        return 3, 350, f"{initial}ms", f"{maxrtt}ms"
    if tier == "low":
        return 2, 150, f"{initial}ms", f"{maxrtt}ms"
    return 3, 250, f"{initial}ms", f"{maxrtt}ms"

# ------------------------- nmap args builders -------------------------

def build_base_nmap_args(args, tuned):
    base = ["nmap", "-n"]  # -n avoids DNS lookups

    # Scan technique
    if is_root():
        base += ["-sS"]
    else:
        base += ["-sT"]

    # Timing template
    timing = args.timing if args.timing is not None else tuned["timing"]
    base += [f"-T{timing}"]

    # Congestion throttling
    max_rate = args.max_rate if args.max_rate is not None else tuned["max_rate"]
    if max_rate is not None:
        base += ["--max-rate", str(max_rate)]

    # Let Nmap auto-adapt retries unless user forces it
    if args.max_retries is not None:
        base += ["--max-retries", str(args.max_retries)]

    # RTT caps if autotuned and not user-forced
    if args.initial_rtt_timeout is not None:
        base += ["--initial-rtt-timeout", args.initial_rtt_timeout]
    elif tuned.get("initial_rtt_timeout"):
        base += ["--initial-rtt-timeout", tuned["initial_rtt_timeout"]]

    if args.max_rtt_timeout is not None:
        base += ["--max-rtt-timeout", args.max_rtt_timeout]
    elif tuned.get("max_rtt_timeout"):
        base += ["--max-rtt-timeout", tuned["max_rtt_timeout"]]

    if args.host_timeout:
        base += ["--host-timeout", args.host_timeout]

    if args.stats_every:
        base += ["--stats-every", args.stats_every]

    return base

# ------------------------- stages -------------------------

def stage0_calibrate(args, target_lines, outdir):
    """
    Run Nping checks on a few sample hosts to estimate loss/RTT and tune scan params.
    """
    if not args.autotune:
        return {"timing": args.timing or 3, "max_rate": args.max_rate, "initial_rtt_timeout": None, "max_rtt_timeout": None,
                "tier": "disabled", "metrics": {}}

    # Try to find real responders quickly for calibration
    quick_hosts = quick_discovery_for_calibration(args, target_lines, outdir, args.calib_samples)
    if quick_hosts:
        samples = quick_hosts
    else:
        samples = expand_targets_for_calibration(target_lines, args.calib_samples)
    if not samples:
        return {"timing": args.timing or 3, "max_rate": args.max_rate, "initial_rtt_timeout": None, "max_rtt_timeout": None,
                "tier": "unknown", "metrics": {}}

    log = outdir / "00_calibration.log"
    stats_collected = []

    # Prefer TCP SYN probes since they resemble the real scan path; fallback to ICMP.
    tcp_ports = args.calib_tcp_ports

    with open(log, "w", encoding="utf-8") as f:
        source = "quick-discovery" if quick_hosts else "distributed-sampling"
        f.write(f"Calibration samples ({source}): {samples}\n")
        f.write(f"TCP ports for nping: {tcp_ports}\n\n")

        for host in samples:
            # TCP test
            rc, out, st = nping_test(host, "tcp", args.calib_count, args.calib_delay, tcp_ports)
            f.write(f"\n--- nping TCP {host} rc={rc} ---\n{out}\n")
            if st and st["rcvd"] > 0 and st.get("max_rtt_ms") is not None:
                stats_collected.append(st)
                if len(stats_collected) >= args.calib_min_responders:
                    break

        # If TCP didn’t yield enough, try ICMP on remaining samples
        if len(stats_collected) < args.calib_min_responders:
            for host in samples:
                rc, out, st = nping_test(host, "icmp", args.calib_count, args.calib_delay, tcp_ports)
                f.write(f"\n--- nping ICMP {host} rc={rc} ---\n{out}\n")
                if st and st["rcvd"] > 0 and st.get("max_rtt_ms") is not None:
                    stats_collected.append(st)
                    if len(stats_collected) >= args.calib_min_responders:
                        break

    tier, metrics = classify_reliability(stats_collected)
    measured_max = metrics.get("med_max_rtt_ms")
    timing, max_rate, init_rtt, max_rtt = autotune_params(tier, measured_max)

    # Respect user overrides
    tuned = {
        "tier": tier,
        "metrics": metrics,
        "timing": timing if args.timing is None else args.timing,
        "max_rate": max_rate if args.max_rate is None else args.max_rate,
        "initial_rtt_timeout": init_rtt,
        "max_rtt_timeout": max_rtt
    }

    # If user explicitly provided RTT timeouts, don't overwrite
    if args.initial_rtt_timeout is not None:
        tuned["initial_rtt_timeout"] = None
    if args.max_rtt_timeout is not None:
        tuned["max_rtt_timeout"] = None

    return tuned

def stage1_discovery(args, outdir, target_lines):
    xml_out = outdir / "01_discovery.xml"
    log_out = outdir / "01_discovery.log"

    cmd = ["nmap", "-sn", "-n", "-iL", args.targets]
    if has_private_targets(target_lines):
        # Internal networks: prefer ARP + ICMP + SYN, skip ACK to avoid firewall RST floods
        cmd += DISCOVERY_PROBES["arp"] + DISCOVERY_PROBES["icmp"] + DISCOVERY_PROBES["tcp_syn"]
    else:
        # External/unknown: include ACK as well
        cmd += DISCOVERY_PROBES["icmp"] + DISCOVERY_PROBES["tcp_syn"] + DISCOVERY_PROBES["tcp_ack"]
    if args.stats_every:
        cmd += ["--stats-every", args.stats_every]
    cmd += ["-oX", str(xml_out)]

    rc = run_cmd_log(cmd, log_out)
    if rc != 0:
        print(f"[!] Discovery stage returned code {rc}. See {log_out}", file=sys.stderr)

    if not xml_out.exists():
        return []

    return parse_up_hosts(xml_out)

def stage2_port_discovery(args, outdir, hostlist_path, pn_mode, tuned):
    custom_ports_str = ",".join(map(str, CUSTOM_PORTS))
    top_xml = outdir / "02_top.xml"
    top_log = outdir / "02_top.log"
    custom_xml = outdir / "02_custom.xml"
    custom_log = outdir / "02_custom.log"

    base = build_base_nmap_args(args, tuned)

    top_cmd = base + ["--top-ports", "1000", "--exclude-ports", custom_ports_str, "--open", "--reason"]
    if pn_mode:
        top_cmd += ["-Pn"]
    top_cmd += ["-iL", str(hostlist_path), "-oX", str(top_xml)]
    rc = run_cmd_log(top_cmd, top_log)
    if rc != 0:
        print(f"[!] Top-ports scan returned code {rc}. See {top_log}", file=sys.stderr)

    custom_cmd = base + ["-p", custom_ports_str, "--open", "--reason"]
    if pn_mode:
        custom_cmd += ["-Pn"]
    custom_cmd += ["-iL", str(hostlist_path), "-oX", str(custom_xml)]
    rc2 = run_cmd_log(custom_cmd, custom_log)
    if rc2 != 0:
        print(f"[!] Custom-ports scan returned code {rc2}. See {custom_log}", file=sys.stderr)

    host_ports = {}
    if top_xml.exists():
        for ip, ports in parse_open_ports(top_xml).items():
            host_ports.setdefault(ip, set()).update(ports)
    if custom_xml.exists():
        for ip, ports in parse_open_ports(custom_xml).items():
            host_ports.setdefault(ip, set()).update(ports)

    return host_ports

def enum_worker(task):
    ip, ports_csv, args_dict, out_prefix = task
    cmd = ["nmap", "-n"]
    cmd += ["-sS" if args_dict["root"] else "-sT"]
    cmd += [f"-T{args_dict['timing']}"]

    if args_dict["max_rate"] is not None:
        cmd += ["--max-rate", str(args_dict["max_rate"])]

    if args_dict["max_retries"] is not None:
        cmd += ["--max-retries", str(args_dict["max_retries"])]

    if args_dict["initial_rtt_timeout"]:
        cmd += ["--initial-rtt-timeout", args_dict["initial_rtt_timeout"]]
    if args_dict["max_rtt_timeout"]:
        cmd += ["--max-rtt-timeout", args_dict["max_rtt_timeout"]]

    if args_dict["host_timeout"]:
        cmd += ["--host-timeout", args_dict["host_timeout"]]

    if args_dict["stats_every"]:
        cmd += ["--stats-every", args_dict["stats_every"]]

    cmd += ["-sV", "-sC", "-p", ports_csv, "--reason", "--open"]

    if args_dict["script_timeout"]:
        cmd += ["--script-timeout", args_dict["script_timeout"]]

    if args_dict["pn_mode"]:
        cmd += ["-Pn"]

    cmd += ["-oA", out_prefix, ip]

    log_path = out_prefix + ".log"
    rc = run_cmd_log(cmd, log_path)
    return (ip, rc, log_path)

def stage3_enum(args, outdir, host_ports, pn_mode, tuned):
    enum_dir = outdir / "03_enum"
    enum_dir.mkdir(parents=True, exist_ok=True)

    tasks = []
    for ip, ports in sorted(host_ports.items()):
        ports_csv = ",".join(map(str, sorted(ports)))
        out_prefix = str(enum_dir / ip.replace(":", "_"))
        tasks.append((ip, ports_csv, {
            "root": is_root(),
            "timing": args.timing if args.timing is not None else tuned["timing"],
            "max_rate": args.max_rate if args.max_rate is not None else tuned["max_rate"],
            "max_retries": args.max_retries,
            "initial_rtt_timeout": args.initial_rtt_timeout if args.initial_rtt_timeout is not None else tuned.get("initial_rtt_timeout"),
            "max_rtt_timeout": args.max_rtt_timeout if args.max_rtt_timeout is not None else tuned.get("max_rtt_timeout"),
            "host_timeout": args.host_timeout,
            "script_timeout": args.script_timeout,
            "stats_every": args.stats_every,
            "pn_mode": pn_mode
        }, out_prefix))

    if not tasks:
        print("[!] No open ports found to enumerate.")
        return

    with Pool(processes=args.jobs) as pool:
        for ip, rc, logp in pool.imap_unordered(enum_worker, tasks):
            status = "OK" if rc == 0 else f"RC={rc}"
            print(f"[enum] {ip}: {status} ({logp})")

# ------------------------- main -------------------------

def main():
    ap = argparse.ArgumentParser(
        description="Staged Nmap at scale with discovery fallback + reliability autotune via Nping."
    )
    ap.add_argument("-i", "--targets", required=True, help="Input targets file (one IP/CIDR per line).")
    ap.add_argument("-o", "--outdir", default="nmap_staged_out", help="Output directory.")
    ap.add_argument("-j", "--jobs", type=int, default=6, help="Parallel enum jobs (Stage 3).")

    # Autotune controls
    ap.add_argument("--autotune", action="store_true", default=True, help="Enable reliability autotune (default).")
    ap.add_argument("--no-autotune", dest="autotune", action="store_false", help="Disable autotune.")

    ap.add_argument("--calib-samples", type=int, default=10, help="How many targets to sample for calibration.")
    ap.add_argument("--calib-min-responders", type=int, default=3, help="Stop calibration after this many responders.")
    ap.add_argument("--calib-count", type=int, default=10, help="Nping probes per target in calibration.")
    ap.add_argument("--calib-delay", default="50ms", help="Delay between nping probes (e.g., 50ms, 0.1s).")
    ap.add_argument("--calib-tcp-ports", default="80,443,445,3389",
                    help="TCP ports for nping SYN calibration (comma list).")

    # Nmap tuning knobs (None means "auto" if autotune is enabled)
    ap.add_argument("-T", "--timing", type=int, default=None, choices=[0,1,2,3,4,5],
                    help="Force Nmap timing template. If omitted, autotune chooses.")
    ap.add_argument("--max-rate", type=int, default=None,
                    help="Force max packets/sec per Nmap process. If omitted, autotune chooses.")
    ap.add_argument("--max-retries", type=int, default=None,
                    help="Force Nmap retransmissions (default: let Nmap adapt).")
    ap.add_argument("--initial-rtt-timeout", default=None,
                    help="Force --initial-rtt-timeout (e.g., 200ms). If omitted, autotune may set.")
    ap.add_argument("--max-rtt-timeout", default=None,
                    help="Force --max-rtt-timeout (e.g., 800ms). If omitted, autotune may set.")

    ap.add_argument("--host-timeout", default="30m", help="Per-host timeout (e.g., 10m, 30m).")
    ap.add_argument("--script-timeout", default="2m", help="Timeout per NSE script instance (e.g., 30s, 2m).")
    ap.add_argument("--stats-every", default="30s", help="Periodic timing stats interval (e.g., 30s).")

    # Discovery fallback logic
    ap.add_argument("--auto-pn-threshold", type=float, default=0.01,
                    help="If discovery finds < this fraction up, assume blocked and use -Pn for port scans.")
    ap.add_argument("--force-pn", action="store_true", help="Always use -Pn for port scans.")
    args = ap.parse_args()

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    with open(args.targets, "r", encoding="utf-8", errors="ignore") as f:
        targets_lines = [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")]
    target_count = len(targets_lines)

    # Stage 0: reliability calibration + tuning
    print("[*] Stage 0: reliability calibration (nping) + autotune")
    tuned = stage0_calibrate(args, targets_lines, outdir)
    print(f"[*] Autotune tier: {tuned.get('tier')} | metrics: {tuned.get('metrics')}")
    print(f"[*] Using: -T{tuned.get('timing')} | --max-rate {tuned.get('max_rate')} "
          f"| RTT: {tuned.get('initial_rtt_timeout')} / {tuned.get('max_rtt_timeout')}")

    # Stage 1: discovery
    print("[*] Stage 1: host discovery attempt (nmap -sn)")
    up_hosts = stage1_discovery(args, outdir, targets_lines)

    live_path = outdir / "live_hosts.txt"
    pn_mode = False

    if args.force_pn:
        pn_mode = True
        live_path.write_text("\n".join(targets_lines) + "\n", encoding="utf-8")
        print("[*] force -Pn: using full target list for port discovery")
    else:
        up_frac = (len(up_hosts) / target_count) if target_count else 0.0
        if target_count > 0 and up_frac < args.auto_pn_threshold:
            pn_mode = True
            live_path.write_text("\n".join(targets_lines) + "\n", encoding="utf-8")
            print(f"[*] Discovery likely blocked (up={len(up_hosts)}/{target_count}={up_frac:.4f}). "
                  f"Switching to -Pn for port scans.")
        else:
            live_path.write_text("\n".join(up_hosts) + "\n", encoding="utf-8")
            print(f"[*] Using discovered live hosts: {len(up_hosts)}")

    # Stage 2: port discovery
    print("[*] Stage 2: port discovery (top 1000 + custom ports, no duplicates)")
    host_ports = stage2_port_discovery(args, outdir, live_path, pn_mode, tuned)

    summary = outdir / "open_ports_summary.txt"
    with open(summary, "w", encoding="utf-8") as f:
        for ip in sorted(host_ports.keys()):
            ports_csv = ",".join(map(str, sorted(host_ports[ip])))
            f.write(f"{ip} {ports_csv}\n")
    print(f"[*] Wrote open-port summary: {summary}")

    # Stage 3: deep enum
    print("[*] Stage 3: deep enumeration (-sV -sC) on discovered open ports only")
    stage3_enum(args, outdir, host_ports, pn_mode, tuned)

    print(f"[*] Done. Outputs in: {outdir}")
    print("[!] Use only on networks you are authorized to scan.")

if __name__ == "__main__":
    main()