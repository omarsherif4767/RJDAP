# RJDAP — Reliable Job Dispatch & Aggregation Protocol

RJDAP is an application-layer protocol over **UDP** that lets a central server (the *Command Hub*) split a large search job into tasks, hand them out to up to four worker nodes, and collect the results **exactly once** — even when packets are lost, delayed, or a worker crashes.

The workload is a distributed hash search: each task covers a range of integers, and the worker reports every value whose SHA-256 hash matches one of the job's targets. The server verifies each reported match before accepting it.

*CSE361 Computer Networks — Final Project — Team 13*

**Demo video:** link to be added

**Project files:** [Google Drive folder](https://drive.google.com/drive/folders/13zwXmUAvrAI_PTa4TDg8mWTuPYyr_EOa)

---

## Features

- **Compact binary header** — 18 bytes, big-endian, with a CRC32 checksum on every datagram; every datagram stays within 512 bytes.
- **Fragmentation** — task dispatches that exceed one datagram are split and reassembled by the worker.
- **Worker registration and liveness** — join handshake, heartbeats every 500 ms, and failure detection after 1.5 s of silence.
- **Adaptive retransmission** — the task timeout follows the measured round-trip time: `T_task = max(200 ms, 2 × mean RTT)`.
- **Automatic reassignment** — tasks held by a failed or unresponsive worker are moved to another worker.
- **Exactly-once results** — duplicate and stale results are acknowledged but never counted twice.
- **Result verification** — the server re-hashes every claimed match before accepting it.
- **Reproducible experiments** — a seeded loss/delay proxy (any OS) or real `tc netem` (Linux), with per-packet CSV logs and pcap captures.

## Message types

| Code | Message | Direction | Purpose |
|------|---------|-----------|---------|
| `0x01` | `WORKER_JOIN` | worker → server | request to join the job |
| `0x06` | `JOIN_ACCEPT` | server → worker | assigns a Worker ID and the initial timeout |
| `0x02` | `HEARTBEAT` | worker → server | liveness signal; reports the worker's current task and mean RTT |
| `0x07` | `HEARTBEAT_ACK` | server → worker | echoes the timestamp for RTT measurement and sends the current task timeout |
| `0x03` | `TASK_DISPATCH` | server → worker | a task that fits in one datagram |
| `0x09` | `TASK_DISPATCH_FRAG` | server → worker | one fragment of a larger task |
| `0x04` | `TASK_RESULT` | worker → server | matches found in the task's range |
| `0x05` | `ACK_RESULT` | server → worker | result received |
| `0x08` | `JOB_COMPLETE` | server → worker | all tasks done; the worker exits |

The full specification, including state machines and error handling, is in [`RJDAP_Mini_RFC_v3.pdf`](RJDAP_Mini_RFC_v3.pdf).

## Repository structure

```
.
├── README.txt                   Submission notes: demo video link, how to run
├── RJDAP_Mini_RFC_v3.pdf        Protocol specification
├── RJDAP_Test_Report.pdf        What we did and the test results, with screenshots
├── RJDAP_Presentation.pptx      Project presentation
└── RJDAP/
    ├── rjdap/protocol.py        Wire format, CRC32, fragmentation, packet logging
    ├── server.py                Command Hub
    ├── worker.py                Compute node
    ├── run_experiments.py       Experiment runner (loss/delay proxy, CSVs, plots)
    ├── run_experiments.sh       Experiment runner for Linux with tc/netem
    ├── dashboard.py             Live dashboard (its page is in dashboard/)
    ├── wireshark/rjdap.lua      Wireshark decoder: shows RJDAP message names
    ├── test_all.py              Runs the complete test suite
    ├── tests/
    │   ├── test_rjdap.py        Unit tests
    │   └── run_baseline.py      End-to-end test: 1 server, 4 workers, 1000 tasks
    └── results/                 Start with results/README.md: all results on one page
        ├── 20261209-015527_seed7/                 Windows, seeded proxy: logs, pcaps, CSVs, plots
        └── 20261224-194347_linux_netem_seed7/     Ubuntu, real tc/netem: the same, plus terminal output
```

## Requirements

- Python 3.10 or newer (standard library only)
- Optional: `matplotlib` for plots, Wireshark / `dumpcap` (Windows) or `tcpdump` (Linux) for packet captures, `iproute2` (`tc`) for real netem on Linux

## Quick start

All commands are run from the `RJDAP/` directory.

```bash
cd RJDAP
python test_all.py
```

This runs the unit tests, the 1000-task baseline, and the four required scenarios (baseline, worker crash, 10 % loss, 150 ms delay) on a small workload, checking every acceptance criterion. It takes one to two minutes and ends with `ALL TESTS PASSED`.

## Live dashboard

```bash
python dashboard.py
```

This opens a window that runs the real `server.py` and four real `worker.py` processes and shows every datagram between them. It needs only the standard library and a browser, and it does not change the server, the workers or the protocol.

- **Live run** – start a scenario, change packet loss or delay while it runs, crash and restart workers. *Playback* replays the recorded events in slow motion, and *Pause* freezes the picture.
- **Trace a task** – a sequence diagram of every datagram one task needed.
- **Packets** – every datagram with its decoded header, payload and raw bytes.
- **Protocol** – task states, failure handling, header layout and message types.
- **Results** – the saved experiments from `results/`.

Live runs are demonstrations. The measured timings come from `run_experiments.py`.

## Running manually

Start the server, then start up to four workers, each in its own terminal:

```bash
# terminal 1
python server.py --host 127.0.0.1 --port 5005 --range-size 100000

# terminals 2–5
python worker.py --server 127.0.0.1 --port 5005
```

Workers receive tasks as soon as they join. When the job finishes, the server prints a run summary and each worker exits on `JOB_COMPLETE`. A worker started before the server keeps retrying `WORKER_JOIN` for about six seconds.

**Crash test:** while the job is running, stop one worker with `Ctrl+C`. About 1.5 s later the server reports `timed out (T_worker)` and reassigns that worker's task. The run still completes all 1000 tasks, with `worker_timeouts: 1` and `reassignments` of at least 1 in the summary.

Useful server options:

| Option | Default | Meaning |
|--------|---------|---------|
| `--tasks` | 1000 | number of tasks |
| `--range-size` | 100 | integers per task (larger = longer tasks) |
| `--targets` | 16 | number of hash targets |
| `--max-workers` | 4 | maximum registered workers |
| `--fixed-timeout` | off | use a fixed 200 ms task timeout instead of the adaptive one |

## Testing

| Command | What it checks |
|---------|----------------|
| `python -m unittest tests.test_rjdap -v` | 38 unit tests: header layout, CRC, fragmentation, exactly-once rules, timeouts |
| `python tests/run_baseline.py` | 1 server + 4 workers, 1000 tasks, 9 end-to-end checks |
| `python run_experiments.py --quick` | every scenario on a small workload, with pass/fail per acceptance criterion |
| `python run_experiments.py` | full experiment: 7 scenarios × 5 runs (about 20 minutes) |
| `python run_experiments.py analyze results/20261209-015527_seed7` | rebuilds the summary and plots from saved CSVs |

## Experiments

Each scenario was run five times (seeds 7–11). Values are medians for the final protocol; all 35 runs passed every acceptance criterion, and in every run each of the 1000 tasks was accepted exactly once.

| Scenario | Completion time | Tasks reassigned | Worker timeouts |
|----------|-----------------|------------------|-----------------|
| Baseline | 2.89 s | 0 | 0 |
| Worker crash | 3.63 s | 2 | 1 |
| 5 % loss | 11.03 s | 0 | 0 |
| 10 % loss | 19.08 s | 2 | 1 |
| 15 % loss | 28.00 s | 4 | 4 |
| 20 % loss | 39.56 s | 14 | 9 |
| 150 ms delayed ACKs | 43.89 s | 0 | 0 |

Under 10 % loss the final protocol finished in 19.1 s against 27.2 s for the Phase 1 prototype. The results are explained with screenshots in the [test report](RJDAP_Test_Report.pdf); the raw data is in `RJDAP/results/20261209-015527_seed7/`.

### Network impairment (Linux)

On Windows, `run_experiments.py` uses its built-in seeded proxy. On Linux, `run_experiments.sh` applies real netem on the loopback interface:

```bash
sudo tc qdisc add dev lo root netem loss 10%           # 10 % loss (also 5 %, 15 %, 20 %)

# 150 ms delay on the server's outgoing packets only (server port 9500)
sudo tc qdisc add dev lo root handle 1: prio
sudo tc qdisc add dev lo parent 1:3 handle 30: netem delay 150ms
sudo tc filter add dev lo protocol ip parent 1:0 prio 3 u32 \
    match ip protocol 17 0xff match ip sport 9500 0xffff flowid 1:3

sudo tc qdisc del dev lo root                          # remove
```

The script applies and removes each qdisc itself, and exits with code 1 if any scenario fails a check:

```bash
chmod +x run_experiments.sh
sudo ./run_experiments.sh                                # 7 scenarios x 5 runs
sudo ./run_experiments.sh --quick                        # small workload, 2 runs
sudo SCENARIOS="baseline crash loss10 delay150" ./run_experiments.sh
```

### Linux results (real netem)

All 7 scenarios × 5 runs also passed on Ubuntu 26.04 (WSL2) with real `tc netem`: **35/35**. The evidence is in `RJDAP/results/20261224-194347_linux_netem_seed7/`:

- `console_output.txt` — the full terminal output, from the Ubuntu version to `ALL SCENARIOS PASSED`
- `qdisc_<scenario>.txt` — the netem rule that was active in each scenario
- `runs.csv`, `summary.md`, `plots/`, and per run the logs, CSVs and pcaps

To repeat it on Windows, install Ubuntu with `wsl --install -d Ubuntu`, then inside Ubuntu:

```bash
sudo apt update && sudo apt install -y tcpdump
cd RJDAP
sudo ./run_experiments.sh --quick
```

The table above comes from the Windows 11 runs with the seeded proxy. The code was shortened after those runs without changing the protocol; the Linux runs used the shortened code.

### Packet capture example

`RJDAP/results/20261209-015527_seed7/loss10/phase2_run1/capture.pcap`, frames 210–262 (Task 22): an `ACK_RESULT` is lost, the worker retransmits `TASK_RESULT` after 200 ms, and the server discards the duplicate and acknowledges again. To see message names, open it with `Wireshark -X lua_script:RJDAP/wireshark/rjdap.lua` and filter `rjdap.task == 22`. This trace is analysed in section 7 and Appendix B of the Mini-RFC.

## Course deliverables

| Phase | Deliverable | Location |
|-------|-------------|----------|
| 1 — Prototype | Working client/server exchange and baseline test | `RJDAP/tests/run_baseline.py` |
| 2 — Features & tests | Full implementation, logs, pcaps, netem commands, raw CSVs, updated Mini-RFC | `RJDAP/`, `RJDAP/results/…`, `RJDAP_Mini_RFC_v3.pdf` |
| 3 — Final | Experiments, test report, presentation, demo video | `RJDAP_Test_Report.pdf`, `RJDAP_Presentation.pptx` |
