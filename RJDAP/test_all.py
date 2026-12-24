"""Test the WHOLE RJDAP project with one command (run it from this RJDAP/ folder):

    python test_all.py            # 1-2 minutes
    python test_all.py --full     # also re-runs the full experiments (about 20 minutes)

Steps
  1. 38 unit tests  (wire format, checksum, fragmentation, exactly-once rules, timeouts)
  2. Baseline       1 server + 4 workers, 1000 tasks, 9 checks (fragmentation,
                    every task accepted once, zero duplicate executions, ...)
  3. Scenarios      the 4 required scenarios of the project description - baseline,
                    worker crash, 10% loss, 150 ms delayed ACKs - on a small workload,
                    2 runs each, every acceptance criterion checked automatically.
                    --full: all 7 scenarios x 5 runs on the real 1000-task workload.
Exit code 0 = everything passed.
"""
from pathlib import Path
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
PY = sys.executable


def run_step(title, cmd):
    print(f"\n{'=' * 70}\n{title}\n  $ python {' '.join(cmd[1:])}\n{'=' * 70}", flush=True)
    start = time.monotonic()
    code = subprocess.call(cmd, cwd=HERE)
    seconds = time.monotonic() - start
    print(f"--> {'PASS' if code == 0 else 'FAIL'} ({seconds:.1f} s)", flush=True)
    return title, code == 0, seconds


def main():
    results = [
        run_step("1. Unit tests", [PY, "-m", "unittest", "tests.test_rjdap"]),
        run_step("2. Baseline: 1000 tasks, 4 workers", [PY, "tests/run_baseline.py"]),
    ]
    if "--full" in sys.argv:
        results.append(run_step("3. Full experiments (7 scenarios x 5 runs)", [PY, "run_experiments.py"]))
    else:
        with tempfile.TemporaryDirectory() as out:
            results.append(run_step(
                "3. Required scenarios: baseline, crash, loss 10%, delay 150 ms (small workload)",
                [PY, "run_experiments.py", "--quick", "--pcap", "off", "--base-port", "9900",
                 "--scenarios", "baseline", "crash", "loss10", "delay150", "--out", out]))

    print(f"\n{'=' * 70}\nSUMMARY")
    for title, ok, seconds in results:
        print(f"  {'PASS' if ok else 'FAIL'}  {title}  ({seconds:.1f} s)")
    passed = all(ok for _, ok, _ in results)
    print("ALL TESTS PASSED" if passed else "SOME TESTS FAILED")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
