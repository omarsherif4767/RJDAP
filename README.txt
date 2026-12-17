RJDAP - Reliable Job Dispatch & Aggregation Protocol
CSE361 Computer Networks - Final Project - Team 13
=====================================================

VIDEO LINK (final demo, <= 10 min, sharing: "anyone with the link can view"):
  <PASTE LINK HERE>

WHAT IS IN THIS FOLDER
  RJDAP_Mini_RFC_v3.pdf          final protocol specification (Mini-RFC, sections 1-9 + appendices)
  RJDAP_Technical_Report.pdf     methodology, results, plots, interpretation, limitations
  RJDAP_Presentation.pptx        10 slides (speaker notes included)
  RJDAP/                         the code
    rjdap/protocol.py            18-byte header, message types, CRC32, fragmentation, packet logger
    server.py                    Command Hub: registration, dispatch, timeouts, reassignment, exactly-once
    worker.py                    compute node: heartbeat, reassembly, hashing, result retransmission
    tests/test_rjdap.py          38 unit tests
    tests/run_baseline.py        'Baseline local' test: 1 server + 4 workers, 1000 tasks
    run_experiments.py           all test scenarios x 5 runs, loss/delay proxy, CSVs, summary, plots
    run_experiments.sh           the same on Linux with REAL tc/netem (applies and removes the qdisc)
    test_all.py                  tests the whole project with one command
    results/20261209-015527_seed7/   the data used in the report (folder = start time + seed):
        environment.txt          OS, Python and library versions, exact commands, netem commands
        runs.csv                 raw measurements, one row per run (75 runs)
        summary.csv, summary.md  median (min - max) per scenario
        plots/                   the graphs in the report
        <scenario>/phase<p>_run<k>/   one folder per run:
            packets.csv          every datagram sent/received, epoch-ms timestamp + header fields
            tasks.csv            task distribution (attempts, workers tried, latency, matches)
            compute.csv          every computation done by a worker
            metrics.json         server / worker / proxy counters
            logs.txt             readable logs of server, workers and proxy
            capture.pcap         packet capture (runs 1 and 2 of every scenario; open in Wireshark)

REQUIREMENTS
  Python 3.8+ (standard library only). Optional: matplotlib (plots), Wireshark/dumpcap on Windows
  or tcpdump on Linux (pcap files), iproute2 "tc" on Linux (real netem). Works on Windows and Linux.

HOW TO TEST THE WHOLE PROJECT (about 1 minute)
  cd RJDAP
  python test_all.py
    1. 38 unit tests
    2. baseline: 1000 tasks, 4 workers, every task accepted exactly once
    3. the 4 required scenarios: baseline, worker crash, 10% loss, 150 ms delayed ACKs
  -> ends with "ALL TESTS PASSED"

HOW TO CHECK EACH PHASE (all commands inside RJDAP/)
  Phase 1 - prototype: INIT and DATA exchange over UDP + 'Baseline local' script
    python tests/run_baseline.py
      -> 4 workers register (WORKER_JOIN/JOIN_ACCEPT), 1000 tasks dispatched and answered,
         ends with "BASELINE TEST PASSED". Logs are written to RJDAP/logs/.
  Phase 2 - all features + evidence of the required test scenarios
    python -m unittest tests.test_rjdap                 38 tests of header, CRC, fragmentation,
                                                        exactly-once rules and timeouts
    python run_experiments.py --quick                   all scenarios, small workload, checks
                                                        every acceptance criterion (PASS/FAIL)
    Evidence already included: results/20261209-015527_seed7/ (logs, pcaps, CSVs, netem commands)
  Phase 3 - final experiments, report, slides
    python run_experiments.py                           full run: 7 scenarios x 5 runs (~20 min),
                                                        new folder results/<date-time>_seed7/
    python run_experiments.py analyze results/20261209-015527_seed7
                                                        rebuilds summary + plots from the CSVs

RUN IT BY HAND (5 terminals, like Phase 1 - in every terminal first: cd RJDAP)
  Terminal 1 (server):   python server.py --host 127.0.0.1 --port 5005 --range-size 10000
  Terminal 2 (worker 1): python worker.py --server 127.0.0.1 --port 5005
  Terminal 3 (worker 2): python worker.py --server 127.0.0.1 --port 5005
  Terminal 4 (worker 3): python worker.py --server 127.0.0.1 --port 5005
  Terminal 5 (worker 4): python worker.py --server 127.0.0.1 --port 5005
  Each worker registers (WORKER_JOIN -> JOIN_ACCEPT) and gets tasks as soon as it joins, so start
  the 4 workers quickly one after another (the server accepts at most 4). The 1000 tasks take a few
  seconds. At the end the server prints a RUN SUMMARY and every worker exits by itself
  (JOB_COMPLETE). Without --range-size 10000 the job is so small that it finishes in 0.2 s.
  Crash test by hand: press Ctrl+C in one worker terminal while it runs - the server prints
  "timed out (T_worker)" and gives that worker's task to another worker.

MORE EXPERIMENT OPTIONS (inside RJDAP/)
  python run_experiments.py --phases 2 2fixed --scenarios baseline crash loss10 delay150
                                            adaptive vs fixed 200 ms timeout
  python run_experiments.py --scenarios loss10 --repeat 5 --seed 7
                                            one scenario; run k uses seed 7 + k - 1
  Linux with real netem:   chmod +x run_experiments.sh ;  sudo ./run_experiments.sh

NETEM COMMANDS (Linux, interface lo; remove with: sudo tc qdisc del dev lo root)
  Severe loss:   sudo tc qdisc add dev lo root netem loss 10%
  Loss sweep:    sudo tc qdisc add dev lo root netem loss 5%     (also 15%, 20%)
  Delayed ACKs (150 ms on server outbound only, server port 9500):
    sudo tc qdisc add dev lo root handle 1: prio
    sudo tc qdisc add dev lo parent 1:3 handle 30: netem delay 150ms
    sudo tc filter add dev lo protocol ip parent 1:0 prio 3 u32 match ip protocol 17 0xff match ip sport 9500 0xffff flowid 1:3
  Worker crash:  no qdisc; the script hard-kills Client 1 after 25% of the tasks.
  On Windows (no tc) run_experiments.py uses its built-in seeded loss/delay proxy instead.

PCAP SHOWING RECOVERY (for the demo video)
  results/20261209-015527_seed7/loss10/phase2_run1/capture.pcap, frames 210-262 (Task 22):
  the ACK_RESULT is lost, the worker resends TASK_RESULT after 200 ms, the server drops the
  duplicate and ACKs again. Explained in the Mini-RFC, section 7 and Appendix B.
