RJDAP - Team 13 - PHASE 3 (Final Report & Presentation)
CSE361 Computer Networks - Project 2: RJDAP (Distributed Fleet Defense)
=======================================================================

DEMO VIDEO (10 minutes):  LINK TO BE ADDED
CODE REPOSITORY (with commit history):  https://github.com/omarsherif4767/RJDAP
PROJECT FILES (Google Drive):  https://drive.google.com/drive/folders/13zwXmUAvrAI_PTa4TDg8mWTuPYyr_EOa

WHAT PHASE 3 ASKS FOR, AND WHERE IT IS
  Final Mini-RFC              RJDAP_Mini_RFC_v3.pdf
  Test report                 RJDAP_Test_Report.pdf
  Presentation slides         RJDAP_Presentation.pptx
  Code                        RJDAP/  (server.py, worker.py, rjdap/protocol.py, tests/)
  Reproducible scripts        RJDAP/run_experiments.py   any OS, seeded loss/delay proxy
                              RJDAP/run_experiments.sh   Linux, real tc/netem
  RESULTS, START HERE         RJDAP/results/README.md   (all results on one page)
  Results, Linux with netem   RJDAP/results/20261224-194347_linux_netem_seed7/
  Results, Windows with proxy RJDAP/results/20261209-015527_seed7/
                              runs.csv (75 runs), summary.md, plots/, and per run the logs,
                              CSVs and metrics; capture.pcap for runs 1-2 of each scenario

REQUIREMENTS
  Python 3.10 or newer, no extra packages.
  Optional: matplotlib (plots), Wireshark/dumpcap or tcpdump (pcaps), Linux tc (netem).

HOW TO RUN
  cd RJDAP
  python test_all.py                 all tests, 1-2 minutes -> "ALL TESTS PASSED"
  python run_experiments.py          full experiment, 7 scenarios x 5 runs
  python run_experiments.py analyze results/20261209-015527_seed7
                                     rebuild the summary and plots from the saved CSVs
  sudo ./run_experiments.sh          Linux: the same scenarios with real tc/netem

  By hand (5 terminals, each in RJDAP/):
  python server.py --host 127.0.0.1 --port 5005 --range-size 100000
  python worker.py --server 127.0.0.1 --port 5005        (4 times)
  Crash test: press Ctrl+C in one worker; its task moves to another worker.

NETEM COMMANDS (interface lo; remove with: sudo tc qdisc del dev lo root)
  Loss:  sudo tc qdisc add dev lo root netem loss 10%      (also 5%, 15%, 20%)
  Delayed ACKs (150 ms on the server's packets only, server port 9500):
    sudo tc qdisc add dev lo root handle 1: prio
    sudo tc qdisc add dev lo parent 1:3 handle 30: netem delay 150ms
    sudo tc filter add dev lo protocol ip parent 1:0 prio 3 u32 match ip protocol 17 0xff match ip sport 9500 0xffff flowid 1:3

LINUX TEST WITH REAL NETEM: 35/35 RUNS PASSED (Ubuntu 26.04 in WSL2)
  RJDAP/results/20261224-194347_linux_netem_seed7/
    console_output.txt     full terminal output, ends with "ALL SCENARIOS PASSED"
    qdisc_<scenario>.txt   the netem rule that was active in each scenario
    runs.csv, summary.md   measurements; per run also logs, CSVs and pcaps
  Quick repeat inside Ubuntu:  sudo ./run_experiments.sh --quick

PCAP SHOWING RECOVERY
  RJDAP/results/20261209-015527_seed7/loss10/phase2_run1/capture.pcap, frames 210-262:
  a lost ACK_RESULT, the resent TASK_RESULT, and the duplicate that is not counted twice.

README.md has the same information in more detail.
