"""Reproducible RJDAP experiments (project description, RJDAP sections 3-4).

Topology per run: 1 server (Command Hub) + 4 workers (compute nodes).
Each scenario is repeated --repeat times (default 5) with seeds seed, seed+1, ...

Scenarios                       Impairment (Linux netem equivalent)
  baseline                      none
  crash                         none; worker process "Client 1" hard-killed after 25% of tasks
  loss05 / loss10 / loss15 / loss20   netem loss 5/10/15/20 %  (both directions)
  delay150                      netem delay 150ms on SERVER OUTBOUND packets

Impairment modes
  --impairment proxy   (default) workers talk to a small UDP proxy (built into this file,
                       see ImpairmentProxy) that drops/delays packets with a fixed seed.
                       Works on Windows and Linux - the stand-in for tc/netem.
  --impairment none    workers talk to the server directly on --server-port; apply
                       real tc/netem yourself (run_experiments.sh does this on Linux).

Outputs: results/<name>/
  runs.csv              one row per run (raw measurements)
  summary.csv / .md     min / median / max per phase and scenario
  plots/*.png           graphs (needs matplotlib)
  environment.txt       OS, Python, tools, exact arguments, netem command of every scenario
  <scenario>/phase<p>_run<k>/
      logs.txt          server + worker + proxy logs
      packets.csv       EVERY datagram sent/received by every process, with timestamps
      tasks.csv         task distribution: attempts, workers tried, latency, matches
      compute.csv       every computation done by every worker
      metrics.json      server, worker and proxy statistics
      capture.pcap      runs 1-2 of each scenario (needs dumpcap or root tcpdump)

Usage (from the RJDAP/ folder):
  python run_experiments.py                     # phase 2, all scenarios, 5 repeats
  python run_experiments.py --quick             # 200 tasks, 2 repeats: fast check
  python run_experiments.py --phases 2 2fixed --scenarios baseline crash loss10 delay150
  python run_experiments.py analyze results/<name>      # rebuild summary + plots only
"""
import argparse
from collections import Counter
import csv
from datetime import datetime
import heapq
import json
import os
from pathlib import Path
import platform
import random
import re
import selectors
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
PYTHON = sys.executable
WORKERS = 4
CRASH_AT_FRACTION = 0.25

PHASES = {
    # "2" = the final protocol; "2fixed" = the same code with the adaptive timeout switched off.
    # ("1" = the Phase 1 prototype; it is only used when that older code is next to this folder.)
    "2": {"dir": HERE, "server_args": [], "v2": True},
    "2fixed": {"dir": HERE, "server_args": ["--fixed-timeout"], "v2": True},
    "1": {"dir": HERE.parent / "Phase1", "server_args": [], "v2": False},
}
SCENARIOS = {
    "baseline": {"loss": 0.00, "delay_ms": 0, "crash": False,
                 "netem": "(no qdisc)"},
    "crash": {"loss": 0.00, "delay_ms": 0, "crash": True,
              "netem": "(no qdisc); worker process 'Client 1' is hard-killed (SIGKILL / TerminateProcess) after 25% of tasks"},
    "loss05": {"loss": 0.05, "delay_ms": 0, "crash": False,
               "netem": "sudo tc qdisc add dev lo root netem loss 5%"},
    "loss10": {"loss": 0.10, "delay_ms": 0, "crash": False,
               "netem": "sudo tc qdisc add dev lo root netem loss 10%"},
    "loss15": {"loss": 0.15, "delay_ms": 0, "crash": False,
               "netem": "sudo tc qdisc add dev lo root netem loss 15%"},
    "loss20": {"loss": 0.20, "delay_ms": 0, "crash": False,
               "netem": "sudo tc qdisc add dev lo root netem loss 20%"},
    "delay150": {"loss": 0.00, "delay_ms": 150, "crash": False,
                 "netem": ("sudo tc qdisc add dev lo root handle 1: prio && "
                           "sudo tc qdisc add dev lo parent 1:3 handle 30: netem delay 150ms && "
                           "sudo tc filter add dev lo protocol ip parent 1:0 prio 3 u32 "
                           "match ip protocol 17 0xff match ip sport <SERVER_PORT> 0xffff flowid 1:3")},
}
REQUIRED = ["baseline", "crash", "loss10", "delay150"]
DEFAULT_SCENARIOS = REQUIRED + ["loss05", "loss15", "loss20"]

RUN_FIELDS = [
    "phase", "scenario", "rep", "seed", "passed", "failed_checks",
    "total_completion_time_s", "server_completion_time_s",
    "reassigned_task_count", "duplicate_results_dropped", "worker_idle_time_ms",
    "worker_idle_time_ms_mean", "worker_compute_time_ms", "duplicate_executions",
    "dispatch_retransmissions", "result_retransmissions", "stale_results_dropped",
    "worker_timeouts", "joins_rejected", "dispatch_datagrams_sent", "packets_logged",
    "accepted", "unique_accepted", "all_targets_found", "results_abandoned",
    "max_sends_one_result", "workers_clean_exit", "final_t_task_ms",
    "proxy_dropped", "proxy_delayed", "pcap", "run_dir",
]


# ============================================================ impairment proxy ===
def configure_udp_socket(sock):
    flag = getattr(socket, "SIO_UDP_CONNRESET", None)   # Windows only
    if flag is not None:
        try:
            sock.ioctl(flag, False)
        except (OSError, ValueError):
            pass
    return sock


class ImpairmentProxy:
    """Windows-friendly stand-in for Linux tc/netem. Workers talk to the proxy:

        worker --UDP--> proxy --UDP--> server     (each direction: drop with probability --loss)
        worker <--UDP-- proxy <--UDP-- server     (server outbound: + --server-delay-ms)

    = netem loss X%  /  netem delay 150ms on the server's outbound packets.
    The random generator is seeded, so a run can be repeated exactly.
    It never parses RJDAP, so it works for Phase 1 and Phase 2 alike."""

    def __init__(self, listen_port, server_addr, loss, server_delay_ms, seed, stats_file=None):
        self.server_addr = server_addr
        self.loss = loss
        self.server_delay = server_delay_ms / 1000.0
        self.random = random.Random(seed)
        self.stats_file = stats_file
        self.stats = {"forwarded": 0, "dropped_to_server": 0, "dropped_to_worker": 0, "delayed": 0}
        self.listen = configure_udp_socket(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        self.listen.bind(("127.0.0.1", listen_port))
        self.listen.setblocking(False)
        self.selector = selectors.DefaultSelector()
        self.selector.register(self.listen, selectors.EVENT_READ, None)
        self.upstream_for = {}     # worker address -> its own upstream socket (server sees 4 addresses)
        self.queue = []            # (deliver_at, seq, socket, data, destination)
        self.seq = 0

    def upstream(self, worker_addr):
        sock = self.upstream_for.get(worker_addr)
        if sock is None:
            sock = configure_udp_socket(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind(("127.0.0.1", 0))
            sock.setblocking(False)
            self.upstream_for[worker_addr] = sock
            self.selector.register(sock, selectors.EVENT_READ, worker_addr)
        return sock

    def deliver(self, sock, data, destination):
        try:
            sock.sendto(data, destination)
            self.stats["forwarded"] += 1
        except OSError:
            pass

    def on_worker_datagram(self, data, worker_addr):
        sock = self.upstream(worker_addr)
        if self.random.random() < self.loss:
            self.stats["dropped_to_server"] += 1
        else:
            self.deliver(sock, data, self.server_addr)

    def on_server_datagram(self, data, worker_addr):
        if self.random.random() < self.loss:
            self.stats["dropped_to_worker"] += 1
        elif self.server_delay > 0:
            self.stats["delayed"] += 1
            self.seq += 1
            heapq.heappush(self.queue, (time.monotonic() + self.server_delay, self.seq,
                                        self.listen, data, worker_addr))
        else:
            self.deliver(self.listen, data, worker_addr)

    def write_stats(self):
        if self.stats_file:
            with open(self.stats_file, "w", encoding="utf-8") as handle:
                json.dump(self.stats, handle)

    def run(self):
        print(f"[PROXY] 127.0.0.1:{self.listen.getsockname()[1]} -> {self.server_addr} "
              f"loss={self.loss:.0%} server_outbound_delay={self.server_delay * 1000:.0f}ms", flush=True)
        next_stats = 0.0
        try:
            while True:
                timeout = 0.05
                if self.queue:
                    timeout = max(0.0, min(timeout, self.queue[0][0] - time.monotonic()))
                for key, _ in self.selector.select(timeout):
                    sock, worker_addr = key.fileobj, key.data
                    while True:
                        try:
                            data, source = sock.recvfrom(2048)
                        except (BlockingIOError, ConnectionResetError):
                            break
                        if worker_addr is None:
                            self.on_worker_datagram(data, source)
                        else:
                            self.on_server_datagram(data, worker_addr)
                now = time.monotonic()
                while self.queue and self.queue[0][0] <= now:
                    _, _, sock, data, destination = heapq.heappop(self.queue)
                    self.deliver(sock, data, destination)
                if now >= next_stats:
                    self.write_stats()
                    next_stats = now + 0.5
        except KeyboardInterrupt:
            pass
        finally:
            self.write_stats()


def proxy_main(argv):
    parser = argparse.ArgumentParser(prog="run_experiments.py proxy",
                                     description="UDP loss/delay proxy (netem stand-in)")
    parser.add_argument("--listen-port", type=int, required=True)
    parser.add_argument("--server-port", type=int, required=True)
    parser.add_argument("--server-host", default="127.0.0.1")
    parser.add_argument("--loss", type=float, default=0.0, help="drop probability, e.g. 0.10")
    parser.add_argument("--server-delay-ms", type=float, default=0.0)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--stats-file")
    a = parser.parse_args(argv)
    ImpairmentProxy(a.listen_port, (a.server_host, a.server_port), a.loss,
                    a.server_delay_ms, a.seed, a.stats_file).run()


# ==================================================================== analysis ===
METRICS = [
    "total_completion_time_s", "reassigned_task_count", "duplicate_results_dropped",
    "worker_idle_time_ms", "worker_idle_time_ms_mean", "duplicate_executions",
    "dispatch_retransmissions", "result_retransmissions", "stale_results_dropped",
    "worker_timeouts", "packets_logged", "final_t_task_ms", "proxy_dropped",
]
TABLE_METRICS = [
    ("total_completion_time_s", "total_completion_time (s)"),
    ("reassigned_task_count", "reassigned_task_count"),
    ("duplicate_results_dropped", "duplicate_results_dropped"),
    ("worker_idle_time_ms_mean", "worker_idle_time_ms (mean per worker)"),
    ("duplicate_executions", "duplicate executions"),
    ("dispatch_retransmissions", "dispatch retx"),
    ("result_retransmissions", "result retx"),
    ("worker_timeouts", "worker timeouts"),
]
LOSS_OF = {"baseline": 0, "loss05": 5, "loss10": 10, "loss15": 15, "loss20": 20}
SCENARIO_ORDER = ["baseline", "crash", "loss05", "loss10", "loss15", "loss20", "delay150"]


def _number(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _fmt(value):
    if value is None or value == "":
        return "n/a"
    return str(int(value)) if float(value) == int(float(value)) else f"{value:g}"


def summarize(rows):
    groups = {}
    for row in rows:
        groups.setdefault((row["phase"], row["scenario"]), []).append(row)
    order = {name: i for i, name in enumerate(SCENARIO_ORDER)}
    summary = []
    for (phase, scenario), group in sorted(groups.items(),
                                           key=lambda kv: (order.get(kv[0][1], 99), kv[0][0])):
        out = {"phase": phase, "scenario": scenario, "runs": len(group),
               "passed": sum(r["passed"] == "True" for r in group)}
        for metric in METRICS:
            values = [v for v in (_number(r.get(metric)) for r in group) if v is not None]
            if values:
                out[f"{metric}_min"] = round(min(values), 3)
                out[f"{metric}_median"] = round(statistics.median(values), 3)
                out[f"{metric}_max"] = round(max(values), 3)
        summary.append(out)
    return summary


def write_summary(folder, summary):
    fields = ["phase", "scenario", "runs", "passed"] + [
        f"{m}_{s}" for m in METRICS for s in ("min", "median", "max")]
    with open(folder / "summary.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(summary)
    header = ["Scenario", "Phase", "Passed"] + [title for _, title in TABLE_METRICS]
    lines = ["# RJDAP experiment summary", "",
             "Each cell: **median** (min - max) over all runs of that scenario.", "",
             "| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    for row in summary:
        cells = [row["scenario"], row["phase"], f"{row['passed']}/{row['runs']}"]
        for metric, _ in TABLE_METRICS:
            if f"{metric}_median" in row:
                cells.append(f"**{_fmt(row[metric + '_median'])}** "
                             f"({_fmt(row[metric + '_min'])} - {_fmt(row[metric + '_max'])})")
            else:
                cells.append("n/a")
        lines.append("| " + " | ".join(cells) + " |")
    (folder / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


PHASE_NAMES = {"1": "Phase 1 prototype", "2": "final (adaptive timeout)",
               "2fixed": "final, fixed 200 ms timeout"}


def plot(folder, summary):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not installed: plots skipped")
        return []
    plots = folder / "plots"
    plots.mkdir(exist_ok=True)
    made = []
    phases = sorted({row["phase"] for row in summary})

    for metric, title, ylabel in [
        ("reassigned_task_count", "Network loss vs reassigned tasks", "reassigned_task_count"),
        ("duplicate_results_dropped", "Network loss vs duplicate results dropped", "duplicate_results_dropped"),
        ("total_completion_time_s", "Network loss vs completion time", "total_completion_time (s)"),
        ("dispatch_retransmissions", "Network loss vs dispatch retransmissions", "TASK_DISPATCH retransmissions"),
    ]:
        fig, ax = plt.subplots(figsize=(6, 4))
        drawn = False
        for phase in phases:
            rows = sorted([r for r in summary if r["phase"] == phase and r["scenario"] in LOSS_OF
                           and f"{metric}_median" in r], key=lambda r: LOSS_OF[r["scenario"]])
            if len(rows) >= 2:
                med = [r[f"{metric}_median"] for r in rows]
                ax.errorbar([LOSS_OF[r["scenario"]] for r in rows], med,
                            yerr=[[m - r[f"{metric}_min"] for m, r in zip(med, rows)],
                                  [r[f"{metric}_max"] - m for m, r in zip(med, rows)]],
                            marker="o", capsize=4, label=PHASE_NAMES.get(phase, phase))
                drawn = True
        if drawn:
            ax.set_title(title + "\n(median, bars = min-max)")
            ax.set_xlabel("packet loss (%)")
            ax.set_ylabel(ylabel)
            ax.grid(alpha=0.3)
            ax.legend()
            fig.tight_layout()
            path = plots / f"loss_vs_{metric}.png"
            fig.savefig(path, dpi=150)
            made.append(path)
        plt.close(fig)

    for metric, title, ylabel in [
        ("total_completion_time_s", "Completion time per scenario", "total_completion_time (s)"),
        ("worker_idle_time_ms_mean", "Worker idle time per scenario", "worker_idle_time_ms (mean per worker)"),
    ]:
        rows = [r for r in summary if r["scenario"] in ("baseline", "crash", "loss10", "delay150")
                and f"{metric}_median" in r]
        if not rows:
            continue
        # grouped bars: one group per scenario, one colour per protocol version
        scenarios = [s for s in ("baseline", "crash", "loss10", "delay150") if any(r["scenario"] == s for r in rows)]
        bar_phases = [p for p in phases if any(r["phase"] == p for r in rows)]
        width = 0.8 / len(bar_phases)
        fig, ax = plt.subplots(figsize=(7, 4))
        for i, phase in enumerate(bar_phases):
            xs, med, lo, hi = [], [], [], []
            for j, scenario in enumerate(scenarios):
                r = next((r for r in rows if r["phase"] == phase and r["scenario"] == scenario), None)
                if r:
                    xs.append(j + (i - (len(bar_phases) - 1) / 2) * width)
                    med.append(r[f"{metric}_median"])
                    lo.append(r[f"{metric}_median"] - r[f"{metric}_min"])
                    hi.append(r[f"{metric}_max"] - r[f"{metric}_median"])
            ax.bar(xs, med, width, yerr=[lo, hi], capsize=3, label=PHASE_NAMES.get(phase, phase))
        ax.set_xticks(range(len(scenarios)), scenarios)
        if len(bar_phases) > 1:
            ax.legend()
        ax.set_title(title + "\n(median, bars = min-max)")
        ax.set_ylabel(ylabel)
        ax.grid(axis="y", alpha=0.3)
        fig.tight_layout()
        path = plots / f"scenario_{metric}.png"
        fig.savefig(path, dpi=150)
        made.append(path)
        plt.close(fig)
    return made


def analyze(folder):
    """runs.csv -> summary.csv, summary.md, plots/*.png"""
    folder = Path(folder)
    summary = summarize(read_csv_rows(folder / "runs.csv"))
    write_summary(folder, summary)
    made = plot(folder, summary)
    print((folder / "summary.md").read_text(encoding="utf-8"))
    for path in made:
        print(f"plot: {path}")
    return summary


# ------------------------------------------------- compact the run folder ---
def compact_run(run_dir):
    """Merge the many per-process files of one run into a few files (same data)."""
    def merge_csv(pattern, target, sort_key=None):
        parts = sorted(run_dir.glob(pattern))
        if not parts:
            return
        rows, fields = [], None
        for part in parts:
            with open(part, newline="", encoding="utf-8") as handle:
                reader = csv.DictReader(handle)
                fields = fields or reader.fieldnames
                rows += list(reader)
        if sort_key:
            rows.sort(key=sort_key)
        with open(run_dir / target, "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            writer.writerows(rows)
        for part in parts:
            part.unlink()

    merge_csv("packets_*.csv", "packets.csv", lambda r: float(r["time_epoch_ms"]))
    merge_csv("compute_worker*.csv", "compute.csv", lambda r: float(r["start_epoch_ms"]))

    metrics = {}
    for name, path in [("server", run_dir / "server_metrics.json"),
                       ("proxy", run_dir / "proxy_stats.json")] + \
                      [(p.stem.replace("_stats", ""), p) for p in sorted(run_dir.glob("worker*_stats.json"))]:
        if path.exists():
            metrics[name] = json.loads(path.read_text(encoding="utf-8"))
            path.unlink()
    if metrics:
        (run_dir / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    logs = [run_dir / "server.log", run_dir / "proxy.log", run_dir / "capture.log"] + \
        sorted(run_dir.glob("worker*.log"))
    with open(run_dir / "logs.txt", "w", encoding="utf-8") as out:
        for path in logs:
            if path.exists():
                out.write(f"\n===================== {path.name} =====================\n")
                out.write(path.read_text(encoding="utf-8", errors="replace"))
                path.unlink()


# ------------------------------------------------------------ capture ---
def find_capture_tool():
    if os.name == "nt":
        path = shutil.which("dumpcap") or r"C:\Program Files\Wireshark\dumpcap.exe"
        return ("dumpcap", path) if Path(path).exists() else None
    tcpdump = shutil.which("tcpdump")
    if tcpdump and hasattr(os, "geteuid") and os.geteuid() == 0:
        return ("tcpdump", tcpdump)
    return None


def start_capture(tool, ports, path, log_path):
    bpf = " or ".join(f"udp port {p}" for p in ports)
    log = open(log_path, "w", encoding="utf-8")
    if tool[0] == "dumpcap":   # Windows: Npcap loopback adapter
        process = subprocess.Popen(
            [tool[1], "-i", r"\Device\NPF_Loopback", "-f", bpf, "-F", "pcap", "-q", "-w", str(path)],
            stdout=log, stderr=subprocess.STDOUT,
            creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
    else:                      # Linux
        process = subprocess.Popen([tool[1], "-i", "lo", "-U", "-w", str(path), bpf],
                                   stdout=log, stderr=subprocess.STDOUT)
    time.sleep(1.5)            # let the capture start before the first packet
    return process, log


def stop_capture(capture):
    process, log = capture
    if os.name == "nt":
        os.kill(process.pid, getattr(signal, "CTRL_BREAK_EVENT"))   # graceful: file is finalised
    else:
        process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
    log.close()


# --------------------------------------------------------------- one run ---
def phase1_counts(server_text, worker_texts):
    attempts = [int(a) for a in re.findall(r"\] TASK_DISPATCH Task_ID=\d+ .*?Attempt=(\d+)", server_text)]
    sends = re.findall(r"\[WORKER (\d+)\] TASK_RESULT sent: Task_ID=(\d+), Attempt=(\d+)",
                       "\n".join(worker_texts))
    return {
        "reassigned_task_count": sum(a >= 2 for a in attempts),
        "duplicate_results_dropped": server_text.count("Duplicate result"),
        "dispatch_retransmissions": server_text.count("Retransmitted TASK_DISPATCH"),
        "result_retransmissions": len(sends) - len(set(sends)),
        "stale_results_dropped": server_text.count("Stale/unmatched result"),
        "worker_timeouts": server_text.count("timed out (T_worker)"),
        "joins_rejected": server_text.count("Rejecting extra worker"),
    }


def read_csv_rows(path):
    with open(path, newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def run_one(phase, scenario, rep, seed, run_dir, ports, args, capture_tool):
    cfg, scn = PHASES[phase], SCENARIOS[scenario]
    run_dir.mkdir(parents=True, exist_ok=True)
    server_port, proxy_port = ports
    use_proxy = args.impairment == "proxy"
    worker_port = proxy_port if use_proxy else server_port
    v2 = cfg["v2"]

    server_cmd = [PYTHON, str(cfg["dir"] / "server.py"), "--host", "127.0.0.1",
                  "--port", str(server_port), "--tasks", str(args.tasks),
                  "--range-size", str(args.range_size), "--max-workers", str(WORKERS),
                  *cfg["server_args"]]
    if v2:
        server_cmd += ["--targets", str(args.targets), "--seed", str(seed),
                       "--metrics-file", str(run_dir / "server_metrics.json"),
                       "--packet-log", str(run_dir / "packets_server.csv"),
                       "--task-csv", str(run_dir / "tasks.csv")]
    else:
        server_cmd += ["--target", str(int(args.tasks * args.range_size * 0.77))]

    def worker_cmd(i):
        cmd = [PYTHON, str(cfg["dir"] / "worker.py"), "--server", "127.0.0.1",
               "--port", str(worker_port), "--idle-exit-seconds", "30"]
        if v2:
            cmd += ["--packet-log", str(run_dir / f"packets_worker{i}.csv"),
                    "--compute-log", str(run_dir / f"compute_worker{i}.csv"),
                    "--stats-file", str(run_dir / f"worker{i}_stats.json")]
        return cmd

    logs = []

    def start(cmd, log_name):
        log = open(run_dir / log_name, "w", encoding="utf-8")
        logs.append(log)
        # cwd = script folder, so "from rjdap.protocol import ..." works
        return subprocess.Popen(cmd, cwd=Path(cmd[1]).parent, stdout=log,
                                stderr=subprocess.STDOUT, text=True)

    capture = None
    pcap_path = run_dir / "capture.pcap"
    if capture_tool and rep <= args.pcap_runs:
        capture = start_capture(capture_tool, [server_port, proxy_port] if use_proxy else [server_port],
                                pcap_path, run_dir / "capture.log")

    label = f"{scenario} / phase {phase} / run {rep} (seed {seed})"
    print(f"--> {label}", flush=True)
    server = start(server_cmd, "server.log")
    time.sleep(0.4)
    proxy = None
    if use_proxy:
        proxy = start([PYTHON, str(HERE / "run_experiments.py"), "proxy", "--listen-port", str(proxy_port),
                       "--server-port", str(server_port), "--loss", str(scn["loss"]),
                       "--server-delay-ms", str(scn["delay_ms"]), "--seed", str(seed),
                       "--stats-file", str(run_dir / "proxy_stats.json")], "proxy.log")
        time.sleep(0.3)
    workers = [start(worker_cmd(i), f"worker{i}.log") for i in range(1, WORKERS + 1)]
    t0 = time.monotonic()

    killed = None
    all_joined_at = done_at = None
    timed_out = False
    accepted_seen = registered_seen = 0
    pending_text = ""
    with open(run_dir / "server.log", "r", encoding="utf-8", errors="replace") as tail:
        while True:
            pending_text += tail.read()
            *lines, pending_text = pending_text.split("\n")
            accepted_seen += sum("Accepted Task_ID=" in line for line in lines)
            registered_seen += sum("Registered Worker_ID=" in line for line in lines)
            now = time.monotonic()
            if all_joined_at is None and registered_seen >= WORKERS:
                all_joined_at = now
            if done_at is None and accepted_seen >= args.tasks:
                done_at = now
            if scn["crash"] and killed is None and accepted_seen >= args.tasks * CRASH_AT_FRACTION:
                workers[0].kill()                    # "Client 1": hard kill, no goodbye
                killed = now
                print(f"    hard-killed Client 1 at {now - t0:.2f}s ({accepted_seen} tasks accepted)",
                      flush=True)
                if args.crash_replacement:
                    time.sleep(1.0)
                    workers.append(start(worker_cmd(5), "worker5.log"))
            if server.poll() is not None and done_at is not None:
                break
            if server.poll() is not None:
                pending_text += tail.read()
                accepted_seen += pending_text.count("Accepted Task_ID=")
                if accepted_seen >= args.tasks:
                    done_at = time.monotonic()
                break
            if now - t0 > args.timeout:
                timed_out = True
                break
            time.sleep(0.05)

    # Phase 2 workers exit on JOB_COMPLETE; give them a moment, then clean up.
    worker_codes = []
    for index, process in enumerate(workers):
        if killed is not None and index == 0:
            process.wait()
            worker_codes.append("killed")
            continue
        try:
            worker_codes.append(process.wait(timeout=10 if v2 else 0.5))
        except subprocess.TimeoutExpired:
            process.terminate()
            process.wait(timeout=5)
            worker_codes.append("terminated")
    for process in [server, proxy]:
        if process is not None and process.poll() is None:
            process.terminate()
            process.wait(timeout=5)
    if capture:
        stop_capture(capture)
    for log in logs:
        log.close()

    # ------------------------------------------------------ measurements ---
    server_text = (run_dir / "server.log").read_text(encoding="utf-8", errors="replace")
    worker_texts = [p.read_text(encoding="utf-8", errors="replace") for p in sorted(run_dir.glob("worker*.log"))]
    accepted = [int(x) for x in re.findall(r"Accepted Task_ID=(\d+)", server_text)]
    start_mark = all_joined_at if all_joined_at is not None else t0
    row = {
        "phase": phase, "scenario": scenario, "rep": rep, "seed": seed,
        "total_completion_time_s": round(done_at - start_mark, 3) if done_at else "",
        "accepted": len(accepted), "unique_accepted": len(set(accepted)),
        "pcap": pcap_path.name if capture and pcap_path.exists() else "",
        "run_dir": str(run_dir.relative_to(run_dir.parents[1])),
    }
    proxy_stats = run_dir / "proxy_stats.json"
    if proxy_stats.exists():
        stats = json.loads(proxy_stats.read_text())
        row["proxy_dropped"] = stats["dropped_to_server"] + stats["dropped_to_worker"]
        row["proxy_delayed"] = stats["delayed"]

    if v2 and (run_dir / "server_metrics.json").exists():
        m = json.loads((run_dir / "server_metrics.json").read_text())
        wstats = [json.loads(p.read_text()) for p in run_dir.glob("worker*_stats.json")]
        executions = Counter()
        for path in run_dir.glob("compute_worker*.csv"):
            executions.update(r["task_id"] for r in read_csv_rows(path))
        packets = sum(sum(1 for _ in open(p, encoding="utf-8")) - 1 for p in run_dir.glob("packets_*.csv"))
        idle = [s["worker_idle_time_ms"] for s in wstats]
        row.update({
            "server_completion_time_s": m["total_completion_time_s"],
            "reassigned_task_count": m["reassigned_task_count"],
            "duplicate_results_dropped": m["duplicate_results_dropped"],
            "worker_idle_time_ms": round(sum(idle), 1),
            "worker_idle_time_ms_mean": round(sum(idle) / len(idle), 1) if idle else "",
            "worker_compute_time_ms": round(sum(s["compute_ms"] for s in wstats), 1),
            "duplicate_executions": sum(n - 1 for n in executions.values()),
            "dispatch_retransmissions": m["dispatch_retransmissions"],
            "result_retransmissions": sum(s["result_retransmissions"] for s in wstats),
            "stale_results_dropped": m["stale_results_dropped"],
            "worker_timeouts": m["worker_timeouts"],
            "joins_rejected": m["joins_rejected"],
            "dispatch_datagrams_sent": m["dispatch_datagrams_sent"],
            "packets_logged": packets,
            "all_targets_found": m["all_targets_found"],
            "results_abandoned": sum(s["results_abandoned"] for s in wstats),
            "max_sends_one_result": max((s["max_sends_one_result"] for s in wstats), default=0),
            "workers_clean_exit": sum(code == 0 for code in worker_codes),
            "final_t_task_ms": max((w["final_t_task_ms"] for w in m["workers"]), default=""),
        })
    elif not v2:
        row.update(phase1_counts(server_text, worker_texts))

    # --------------------------------------------- acceptance criteria ---
    checks = {
        "finished before timeout": not timed_out,
        "every task accepted exactly once": sorted(accepted) == list(range(1, args.tasks + 1)),
    }
    if v2:
        checks["server exit code 0"] = server.returncode == 0
        checks["all targets found"] = row.get("all_targets_found") is True
    if scenario == "baseline" and v2:
        checks["zero duplicate executions"] = row.get("duplicate_executions") == 0
    if scn["crash"]:
        checks["server detected worker timeout"] = (row.get("worker_timeouts") or 0) >= 1
        checks["pending task(s) reassigned"] = (row.get("reassigned_task_count") or 0) >= 1
    if scenario == "loss10":
        checks["duplicate suppression triggered"] = (row.get("duplicate_results_dropped") or 0) >= 1
    if scenario == "delay150" and v2:
        checks["workers did not crash (clean exit)"] = row.get("workers_clean_exit") == WORKERS
        checks["no infinite retransmission"] = row.get("results_abandoned") == 0
    failed = [name for name, ok in checks.items() if not ok]
    row["passed"] = not failed
    row["failed_checks"] = "; ".join(failed)
    print(f"    {'PASS' if not failed else 'FAIL: ' + row['failed_checks']}  "
          f"time={row['total_completion_time_s']}s reassigned={row.get('reassigned_task_count')} "
          f"dup_dropped={row.get('duplicate_results_dropped')} "
          f"dup_exec={row.get('duplicate_executions', 'n/a')} pcap={'yes' if row['pcap'] else 'no'}",
          flush=True)
    compact_run(run_dir)
    return row


# --------------------------------------------------------------- main ---
def write_environment(out_dir, args, capture_tool):
    try:
        import matplotlib
        mpl = matplotlib.__version__
    except ImportError:
        mpl = "not installed (plots skipped)"
    lines = [
        f"date: {datetime.now().isoformat(timespec='seconds')}",
        f"os: {platform.platform()}",
        f"python: {sys.version.split()[0]} ({sys.executable})",
        f"matplotlib: {mpl}",
        f"capture tool: {capture_tool[1] if capture_tool else 'none (no pcap)'}",
        f"impairment: {args.impairment}",
        f"command: {' '.join(sys.argv)}",
        f"arguments: {json.dumps(vars(args))}",
        "",
        "Linux netem command of every scenario (remove with: sudo tc qdisc del dev lo root):",
        *[f"  {name:9s} {s['netem']}" for name, s in SCENARIOS.items()],
    ]
    path = out_dir / "environment.txt"
    previous = path.read_text(encoding="utf-8") + "\n" if path.exists() else ""
    path.write_text(previous + "\n".join(lines) + "\n", encoding="utf-8")


def append_rows(path, rows):
    new = not path.exists()
    with open(path, "a", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=RUN_FIELDS, extrasaction="ignore")
        if new:
            writer.writeheader()
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description="RJDAP experiments")
    parser.add_argument("--phases", nargs="+", default=["2"], choices=list(PHASES))
    parser.add_argument("--scenarios", nargs="+", default=DEFAULT_SCENARIOS, choices=list(SCENARIOS))
    parser.add_argument("--repeat", type=int, default=5, help="runs per scenario (spec: at least 5)")
    parser.add_argument("--tasks", type=int, default=1000)
    parser.add_argument("--range-size", type=int, default=10000, help="numbers hashed per task")
    parser.add_argument("--targets", type=int, default=16,
                        help="target hashes per task; 16 -> 522-byte dispatch -> 2 fragments")
    parser.add_argument("--seed", type=int, default=7, help="run k uses seed + k - 1")
    parser.add_argument("--impairment", choices=["proxy", "none"], default="proxy")
    parser.add_argument("--server-port", type=int, default=9500,
                        help="fixed server port in --impairment none mode (netem filters use it)")
    parser.add_argument("--base-port", type=int, default=7100, help="first port in proxy mode")
    parser.add_argument("--pcap", choices=["auto", "off"], default="auto")
    parser.add_argument("--pcap-runs", type=int, default=2, help="capture the first N runs of each scenario")
    parser.add_argument("--crash-replacement", action="store_true",
                        help="start a 5th worker 1 s after the crash (extra test)")
    parser.add_argument("--timeout", type=float, default=600.0, help="seconds per run")
    parser.add_argument("--out", help="results folder to append to (default: new folder)")
    parser.add_argument("--quick", action="store_true", help="200 tasks x 2000 numbers, 2 repeats")
    args = parser.parse_args()
    if args.quick:
        args.tasks, args.range_size, args.repeat = 200, 2000, 2

    capture_tool = find_capture_tool() if args.pcap == "auto" else None
    # resolve(): server/workers run with a different cwd, so every path must be absolute
    out_dir = Path(args.out).resolve() if args.out else (
        HERE / "results" / f"{datetime.now():%Y%m%d-%H%M%S}_seed{args.seed}")
    out_dir.mkdir(parents=True, exist_ok=True)
    write_environment(out_dir, args, capture_tool)
    print(f"Workload: {args.tasks} tasks x {args.range_size} numbers, {args.targets} targets, "
          f"{WORKERS} workers, {args.repeat} repeats, impairment={args.impairment}, "
          f"pcap={'on' if capture_tool else 'off'}\nOutput: {out_dir}", flush=True)

    port = args.base_port
    all_ok = True
    for scenario in args.scenarios:
        for phase in args.phases:
            for rep in range(1, args.repeat + 1):
                if args.impairment == "none":
                    ports = (args.server_port, args.server_port)
                else:
                    ports = (port, port + 1)
                    port += 2
                run_dir = out_dir / scenario / f"phase{phase}_run{rep}"
                row = run_one(phase, scenario, rep, args.seed + rep - 1, run_dir, ports, args,
                              capture_tool)
                append_rows(out_dir / "runs.csv", [row])
                all_ok &= row["passed"]

    analyze(out_dir)
    print(f"\nSaved to {out_dir}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "proxy":        # used internally for each run
        proxy_main(sys.argv[2:])
    elif len(sys.argv) > 1 and sys.argv[1] == "analyze":    # rebuild summary + plots
        analyze(sys.argv[2])
    else:
        raise SystemExit(main())
