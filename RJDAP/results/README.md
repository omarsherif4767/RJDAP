# Results: start here

**All 70 runs passed: 35/35 on Windows and 35/35 on Linux.** In every run, all 1,000 tasks finished and each one was recorded exactly once.

Each test ran 5 times with 1 server and 4 workers. Cells show the **median (min–max)**. The first four tests are the ones the project description requires.

## Linux: Ubuntu with real `tc netem`

Folder: `20261224-194347_linux_netem_seed7/`

| Test | Folder | Passed | Completion time (s) | Tasks reassigned | Duplicates dropped |
|---|---|---|---|---|---|
| Baseline (no problems) | `baseline/` | 5/5 | 1.3 (1.2–3.1) | 0 | 0 |
| Worker crash | `crash/` | 5/5 | 3.0 (2.8–3.9) | 2 | 0 |
| Severe loss, 10 % | `loss10/` | 5/5 | 19.3 (15.8–20.6) | 0 (0–2) | 210 (191–218) |
| Delayed ACKs, 150 ms | `delay150/` | 5/5 | 39.3 (39.2–39.5) | 0 | 0 |
| Extra: 5 % loss | `loss05/` | 5/5 | 8.8 (8.3–10.9) | 0 (0–1) | 126 (104–135) |
| Extra: 15 % loss | `loss15/` | 5/5 | 25.7 (24.0–26.5) | 2 (1–5) | 291 (252–295) |
| Extra: 20 % loss | `loss20/` | 5/5 | 35.2 (34.2–36.3) | 8 (4–11) | 377 (328–379) |

## Windows: seeded loss/delay proxy

Folder: `20261209-015527_seed7/`

| Test | Folder | Passed | Completion time (s) | Tasks reassigned | Duplicates dropped |
|---|---|---|---|---|---|
| Baseline (no problems) | `baseline/` | 5/5 | 2.9 (2.8–3.0) | 0 | 0 |
| Worker crash | `crash/` | 5/5 | 3.6 (3.2–3.9) | 2 | 0 |
| Severe loss, 10 % | `loss10/` | 5/5 | 19.1 (17.3–21.4) | 2 (0–2) | 219 (204–253) |
| Delayed ACKs, 150 ms | `delay150/` | 5/5 | 43.9 (43.3–45.6) | 0 | 0 (0–4) |
| Extra: 5 % loss | `loss05/` | 5/5 | 11.0 (10.1–11.8) | 0 (0–1) | 136 (100–143) |
| Extra: 15 % loss | `loss15/` | 5/5 | 28.0 (26.2–29.4) | 4 (3–11) | 323 (288–354) |
| Extra: 20 % loss | `loss20/` | 5/5 | 39.6 (35.6–42.9) | 14 (13–16) | 416 (388–427) |

## What to open

| To see | Open |
|---|---|
| Proof of the Linux run | `20261224-194347_linux_netem_seed7/console_output.txt` |
| The netem rule of each test | `20261224-194347_linux_netem_seed7/qdisc_<test>.txt` |
| Loss vs. reassigned tasks | `plots/loss_vs_reassigned_task_count.png` in either folder |
| All measurements, one row per run | `runs.csv` in either folder |
| A lost ACK and the recovery | `20261209-015527_seed7/loss10/phase2_run1/capture.pcap`, frames 210–262, Wireshark filter `data.data[4:4]==00:00:00:16` |

## Inside a test folder

`phase2_run1` to `phase2_run5` are the 5 runs (`phase2` means the final protocol). Each one holds:

| File | Content |
|---|---|
| `capture.pcap` | Packet capture (runs 1 and 2) |
| `packets.csv` | Every packet sent or received, with its timestamp |
| `tasks.csv` | Task distribution: which worker did which task |
| `compute.csv` | Every computation, used to count duplicate executions |
| `logs.txt`, `metrics.json` | Program output and counters |

`20261209-015527_seed7/comparison_runs.zip` holds the raw files of the 40 comparison runs (Phase 1 prototype and fixed 200 ms timeout). Their measurements are in `runs.csv` and `summary.md`.
