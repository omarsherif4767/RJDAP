"""Automated 'Baseline local' test: 1 server + 4 workers, 1,000 tasks.

Acceptance (project description, RJDAP Baseline): 1,000 tasks completed,
zero duplicate executions. Also checked: every task accepted exactly once,
all targets found, dispatches were fragmented, every packet logged.

All logs are kept in RJDAP/logs/baseline_<date-time>/.
Run from RJDAP/:   python tests/run_baseline.py
"""
import csv
from datetime import datetime
import json
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
PYTHON = sys.executable
PORT = 5027
TASK_COUNT = 1000
WORKER_COUNT = 4
RANGE_SIZE = 100
TARGETS = 16          # 16 target hashes -> 522-byte dispatch -> 2 fragments
SEED = 1


def main():
    out = ROOT / "logs" / f"baseline_{datetime.now():%Y%m%d-%H%M%S}"
    out.mkdir(parents=True)
    server_log = open(out / "server.log", "w", encoding="utf-8")
    server = subprocess.Popen(
        [PYTHON, str(ROOT / "server.py"), "--host", "127.0.0.1", "--port", str(PORT),
         "--tasks", str(TASK_COUNT), "--range-size", str(RANGE_SIZE), "--targets", str(TARGETS),
         "--seed", str(SEED), "--max-workers", str(WORKER_COUNT),
         "--metrics-file", str(out / "server_metrics.json"),
         "--packet-log", str(out / "packets_server.csv"), "--task-csv", str(out / "tasks.csv")],
        cwd=ROOT, stdout=server_log, stderr=subprocess.STDOUT, text=True)
    workers, logs = [], [server_log]
    try:
        time.sleep(0.35)
        for i in range(1, WORKER_COUNT + 1):
            log = open(out / f"worker{i}.log", "w", encoding="utf-8")
            logs.append(log)
            workers.append(subprocess.Popen(
                [PYTHON, str(ROOT / "worker.py"), "--server", "127.0.0.1", "--port", str(PORT),
                 "--packet-log", str(out / f"packets_worker{i}.csv"),
                 "--compute-log", str(out / f"compute_worker{i}.csv"),
                 "--stats-file", str(out / f"worker{i}_stats.json")],
                cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, text=True))
        server_code = server.wait(timeout=300)
        worker_codes = []
        for process in workers:
            try:
                worker_codes.append(process.wait(timeout=15))
            except subprocess.TimeoutExpired:
                process.terminate()
                worker_codes.append("killed")
    finally:
        for process in [server, *workers]:
            if process.poll() is None:
                process.terminate()
        for log in logs:
            log.close()

    server_text = (out / "server.log").read_text(encoding="utf-8")
    accepted = [int(x) for x in re.findall(r"Accepted Task_ID=(\d+)", server_text)]
    metrics = json.loads((out / "server_metrics.json").read_text())
    executions = {}
    for path in out.glob("compute_worker*.csv"):
        with open(path, newline="", encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                executions[row["task_id"]] = executions.get(row["task_id"], 0) + 1
    duplicate_executions = sum(n - 1 for n in executions.values())
    packet_rows = sum(sum(1 for _ in open(p, encoding="utf-8")) - 1 for p in out.glob("packets_*.csv"))

    checks = {
        "server exit code 0": server_code == 0,
        "4 workers registered": metrics["workers_registered"] == WORKER_COUNT,
        "1000 tasks completed": metrics["tasks_completed"] == TASK_COUNT,
        "every task accepted exactly once": sorted(accepted) == list(range(1, TASK_COUNT + 1)),
        "zero duplicate executions": duplicate_executions == 0,
        "all targets found": metrics["all_targets_found"],
        "dispatches were fragmented (2 datagrams each)": metrics["dispatch_datagrams_sent"] >= 2 * TASK_COUNT,
        "workers exited cleanly": worker_codes == [0] * WORKER_COUNT,
        "packet logs written": packet_rows > 0,
    }
    print("RJDAP PHASE 2 BASELINE TEST")
    for name, ok in checks.items():
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    print(f"  info: total_completion_time_s={metrics['total_completion_time_s']}, "
          f"duplicate_results_dropped={metrics['duplicate_results_dropped']}, "
          f"packets logged={packet_rows}")
    print(f"  logs: {out}")
    if not all(checks.values()):
        print("BASELINE TEST FAILED")
        return 1
    print("BASELINE TEST PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
