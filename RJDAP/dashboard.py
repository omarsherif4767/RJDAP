"""RJDAP live dashboard.

Starts the real server.py and worker.py as separate processes and shows what they do:

    worker.py x4  --UDP-->  tap (loss/delay proxy)  --UDP-->  server.py
                                 |
                                 +-- copy of every datagram --> dashboard --> browser

The tap is the ImpairmentProxy of run_experiments.py plus one line of output per
datagram. The server, the workers and the protocol are not modified.

    python dashboard.py                 opens the dashboard in its own window
    python dashboard.py --no-browser    only prints the address

Python standard library only. The page is served on 127.0.0.1 only.
"""
import argparse
import atexit
import csv
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs, urlparse
import webbrowser

from rjdap import protocol as P
from run_experiments import ImpairmentProxy

HERE = Path(__file__).resolve().parent
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}
WORKERS = 4
CRASH_AT_FRACTION = 0.25
MAX_EVENTS_PER_REPLY = 4000
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


# ======================================================================== tap ===
class TapProxy(ImpairmentProxy):
    """ImpairmentProxy that also reports each datagram and accepts new settings on stdin."""

    def report(self, stamp, direction, data, worker_addr, fate):
        print(json.dumps({"t": stamp * 1000, "d": direction, "p": worker_addr[1],
                          "f": fate, "x": data.hex()}), flush=True)

    def on_worker_datagram(self, data, worker_addr):
        stamp, dropped = time.time(), self.stats["dropped_to_server"]
        super().on_worker_datagram(data, worker_addr)
        lost = self.stats["dropped_to_server"] > dropped
        self.report(stamp, "up", data, worker_addr, "lost" if lost else "ok")

    def on_server_datagram(self, data, worker_addr):
        stamp, dropped = time.time(), self.stats["dropped_to_worker"]
        super().on_server_datagram(data, worker_addr)
        lost = self.stats["dropped_to_worker"] > dropped
        self.report(stamp, "down", data, worker_addr, "lost" if lost else "ok")

    def read_settings(self):
        for line in sys.stdin:
            loss, delay_ms = map(float, line.split())
            self.loss, self.server_delay = loss, delay_ms / 1000.0


def tap_main(argv):
    listen_port, server_port, loss, delay_ms, seed = argv
    tap = TapProxy(int(listen_port), ("127.0.0.1", int(server_port)), float(loss),
                   float(delay_ms), int(seed))
    threading.Thread(target=tap.read_settings, daemon=True).start()
    tap.run()


# ================================================================ log parsing ===
LOG_LINE = re.compile(r"^(\d+\.\d) \[(SERVER|WORKER) ?(\d*)\] (.*)$")

# (event name, pattern, group names). The first match wins.
SERVER_EVENTS = [
    ("assign", r"TASK_DISPATCH Task_ID=(\d+) range=\[(\d+),(\d+)\] Worker_ID=(\d+) Attempt=(\d+)",
     ("id", "lo", "hi", "w", "a")),
    ("accept", r"Accepted Task_ID=(\d+), Attempt=(\d+), Worker_ID=(\d+)", ("id", "a", "w")),
    ("retx", r"Retransmitted TASK_DISPATCH Task_ID=(\d+) \(retry (\d+)", ("id", "n")),
    ("requeue", r"Task_ID=(\d+) -> REASSIGNMENT_PENDING \((.*)\)", ("id", "why")),
    ("dup", r"Duplicate result for completed Task_ID=(\d+)", ("id",)),
    ("stale", r"Stale/unmatched result for Task_ID=(\d+)", ("id",)),
    ("found", r"TARGET FOUND: value=(\d+) in Task_ID=(\d+)", ("v", "id")),
    ("timeout", r"Worker_ID=(\d+) timed out", ("w",)),
    ("revive", r"Worker_ID=(\d+) heard again", ("w",)),
    ("ttask", r"Worker_ID=(\d+) mean RTT=(\d+)ms -> T_task=(\d+)ms", ("w", "rtt", "tt")),
    ("registered", r"Registered Worker_ID=(\d+)", ("w",)),
    ("rejected", r"Rejecting extra worker", ()),
]
WORKER_EVENTS = [
    ("joined", r"JOIN_ACCEPT: Worker_ID=(\d+)", ("w",)),
    ("computed", r"Computation complete: Task_ID=(\d+)", ("id",)),
    ("resent", r"T_retransmit expired: TASK_RESULT resent for Task_ID=(\d+)", ("id",)),
]
SERVER_EVENTS = [(name, re.compile(rx), keys) for name, rx, keys in SERVER_EVENTS]
WORKER_EVENTS = [(name, re.compile(rx), keys) for name, rx, keys in WORKER_EVENTS]


def parse_log(line):
    """One server/worker log line -> event dict, or None if it is not a log line."""
    match = LOG_LINE.match(line)
    if not match:
        return None
    stamp, role, worker_id, message = match.groups()
    event = {"k": "log", "t": float(stamp), "m": message}
    if role == "WORKER":
        event["by"] = int(worker_id or 0)
    for name, pattern, keys in SERVER_EVENTS if role == "SERVER" else WORKER_EVENTS:
        found = pattern.match(message)
        if found:
            event["k"] = name
            for key, value in zip(keys, found.groups()):
                event[key] = int(value) if value.isdigit() else value
            break
    return event


# ============================================================= packet decoding ===
def packet_event(record):
    """Tap record -> small event for the browser (header fields only)."""
    data = bytes.fromhex(record["x"])
    event = {"k": "pkt", "t": record["t"], "d": record["d"], "p": record["p"],
             "f": record["f"], "n": len(data)}
    try:
        packet = P.decode_packet(data)
    except P.ProtocolError as exc:
        return {**event, "y": "INVALID", "id": 0, "w": 0, "a": 0, "err": str(exc)}
    event.update(y=P.MESSAGE_NAMES[packet.message_type], id=packet.task_id,
                 w=packet.worker_id, a=packet.attempt_num)
    if packet.message_type == P.TASK_DISPATCH_FRAG:
        index, total, _ = P.unpack_fragment(packet.payload)
        event["g"] = [index + 1, total]
    elif packet.message_type == P.HEARTBEAT:
        event["rtt"] = P.unpack_heartbeat(packet.payload)[1]
    elif packet.message_type == P.HEARTBEAT_ACK:
        event["tt"] = P.unpack_heartbeat_ack(packet.payload)[1]
    return event


def payload_fields(packet):
    """[(field, size in bytes, value)] of the payload, decoded with the project's own code."""
    kind, data = packet.message_type, packet.payload
    if kind == P.JOIN_ACCEPT:
        worker_id, timeout = P.unpack_join_accept(data)
        return [("Assigned worker ID", 2, worker_id), ("Task timeout", 2, f"{timeout} ms")]
    if kind == P.HEARTBEAT:
        stamp, rtt, task, attempt = P.unpack_heartbeat(data)
        return [("Send timestamp", 8, f"{stamp} ms"), ("Mean RTT", 2, f"{rtt} ms"),
                ("Current task", 4, task or "0 (idle)"), ("Current attempt", 2, attempt)]
    if kind == P.HEARTBEAT_ACK:
        stamp, timeout = P.unpack_heartbeat_ack(data)
        return [("Echoed timestamp", 8, f"{stamp} ms"), ("Task timeout", 2, f"{timeout} ms")]
    if kind == P.TASK_DISPATCH:
        start, end, hashes = P.unpack_task_dispatch(data)
        return [("Range start", 4, start), ("Range end", 4, end), ("Target count", 2, len(hashes)),
                ("Target hashes", 32 * len(hashes), f"{len(hashes)} SHA-256 hashes")]
    if kind == P.TASK_DISPATCH_FRAG:
        index, total, chunk = P.unpack_fragment(data)
        return [("Fragment index", 2, f"{index} (first is 0)"), ("Total fragments", 2, total),
                ("Fragment data", len(chunk), f"{len(chunk)} bytes of the task")]
    if kind == P.TASK_RESULT:
        values = P.unpack_task_result(data)
        return [("Match count", 2, len(values))] + [("Matching value", 4, v) for v in values]
    if kind == P.ACK_RESULT:
        task, attempt = P.unpack_ack_result(data)
        return [("Accepted task", 4, task), ("Accepted attempt", 2, attempt)]
    return []


def describe_packet(data):
    header = P.peek_header(data)
    if header is None:
        return {"hex": data.hex(), "fields": [], "valid": False, "error": "shorter than a header"}
    pid, version, kind, task, worker, attempt, length, crc = header
    fields = [("Protocol ID", 2, f'0x{pid:04X} ("RJ")'), ("Version", 1, version),
              ("Message type", 1, f"0x{kind:02X} {P.MESSAGE_NAMES.get(kind, 'unknown')}"),
              ("Task ID", 4, task), ("Worker ID", 2, worker), ("Attempt number", 2, attempt),
              ("Payload length", 2, f"{length} bytes"), ("CRC32 checksum", 4, f"0x{crc:08X}")]
    result = {"hex": data.hex(), "valid": True, "error": ""}
    try:
        fields += payload_fields(P.decode_packet(data))
    except P.ProtocolError as exc:
        result.update(valid=False, error=str(exc))
    offset, rows = 0, []
    for name, size, value in fields:
        rows.append({"name": name, "at": offset, "size": size, "value": str(value)})
        offset += size
    return {**result, "fields": rows}


# ======================================================================== run ===
def free_udp_ports(count):
    socks = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(count)]
    try:
        for sock in socks:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in socks]
    finally:
        for sock in socks:
            sock.close()


def clamp(value, low, high):
    return max(low, min(high, value))


class Run:
    """One job: a server, a tap and four workers, plus everything they reported."""

    def __init__(self, run_id, options):
        self.id = run_id
        self.tasks = clamp(int(options.get("tasks", 200)), 10, 1000)
        self.range_size = clamp(int(options.get("range", 300000)), 100, 4000000)
        self.loss = clamp(float(options.get("loss", 0)), 0, 0.3)
        self.delay = clamp(float(options.get("delay", 0)), 0, 500)
        self.crash = bool(options.get("crash"))
        self.adaptive = bool(options.get("adaptive", True))
        self.scenario = str(options.get("scenario", ""))[:40]

        self.lock = threading.RLock()
        self.events, self.raw = [], {}
        self.accepted = 0
        self.status = "running"
        self.workers = [None] * WORKERS
        self.server = self.tap = None
        self.server_ready, self.tap_ready = threading.Event(), threading.Event()

    # ------------------------------------------------------------- events ---
    def add(self, event, raw=None):
        with self.lock:
            event["i"] = len(self.events)
            self.events.append(event)
            if raw is not None:
                self.raw[event["i"]] = raw

    def note(self, kind, **fields):
        self.add({"k": kind, "t": time.time() * 1000, **fields})

    # ---------------------------------------------------------- processes ---
    def spawn(self, arguments, on_line, stdin=subprocess.DEVNULL):
        process = subprocess.Popen(
            [sys.executable, "-u", *map(str, arguments)], cwd=HERE, stdin=stdin,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8",
            errors="replace", bufsize=1, creationflags=NO_WINDOW)

        def read():
            for line in process.stdout:
                on_line(line.rstrip())
        process.reader = threading.Thread(target=read, daemon=True)
        process.reader.start()
        return process

    def start(self):
        self.note("start", tasks=self.tasks, range=self.range_size, loss=self.loss,
                  delay=self.delay, crash=self.crash, adaptive=self.adaptive,
                  scenario=self.scenario)
        server_port, self.tap_port = free_udp_ports(2)
        arguments = ["server.py", "--host", "127.0.0.1", "--port", server_port, "--tasks", self.tasks,
                     "--range-size", self.range_size, "--max-workers", WORKERS]
        if not self.adaptive:
            arguments.append("--fixed-timeout")
        with self.lock:
            self.server = self.spawn(arguments, self.on_server_line)
            self.tap = self.spawn(["dashboard.py", "tap", self.tap_port, server_port, self.loss,
                                   self.delay, self.id], self.on_tap_line, stdin=subprocess.PIPE)
        threading.Thread(target=self.supervise, daemon=True).start()

    def supervise(self):
        ready = self.server_ready.wait(15) and self.tap_ready.wait(15)
        if ready:
            for slot in range(WORKERS):
                self.start_worker(slot)
            self.server.wait()
            self.server.reader.join(3)
        if self.status != "running":
            return
        finished = ready and self.server.returncode == 0
        if finished:                                # let the workers receive JOB_COMPLETE
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and any(w and w.poll() is None for w in self.workers):
                time.sleep(0.05)
        self.close("finished" if finished else "failed")

    def start_worker(self, slot):
        with self.lock:
            old = self.workers[slot]
            if self.status != "running" or (old and old.poll() is None):
                return
            self.workers[slot] = self.spawn(
                ["worker.py", "--port", self.tap_port], lambda line: self.on_worker_line(slot, line))
            self.note("proc", slot=slot)

    def crash_worker(self, slot):
        """Hard kill, like run_experiments.py: the worker cannot say goodbye."""
        with self.lock:
            process = self.workers[slot]
            if self.status != "running" or not process or process.poll() is not None:
                return
            process.kill()
            self.note("crash", slot=slot)

    def set_network(self, loss, delay):
        with self.lock:
            if self.status != "running" or not self.tap or self.tap.poll() is not None:
                return
            self.loss, self.delay = clamp(float(loss), 0, 0.3), clamp(float(delay), 0, 500)
            try:
                self.tap.stdin.write(f"{self.loss} {self.delay}\n")
                self.tap.stdin.flush()
            except OSError:
                return
            self.note("net", loss=self.loss, delay=self.delay)

    def close(self, status):
        with self.lock:
            if self.status != "running":
                return
            self.status = status
            for process in (*self.workers, self.server, self.tap):
                if process and process.poll() is None:
                    process.kill()
            self.note("end", status=status)

    # -------------------------------------------------------------- output ---
    def on_server_line(self, line):
        event = parse_log(line)
        if event is None:
            if line:
                self.note("log", m=line)
            return
        if "listening on" in event["m"]:
            self.server_ready.set()
        self.add(event)
        if event["k"] == "accept":
            self.accepted += 1
            if self.crash and self.accepted >= self.tasks * CRASH_AT_FRACTION:
                self.crash = False
                self.crash_worker(0)

    def on_worker_line(self, slot, line):
        event = parse_log(line)
        if event:
            self.add({**event, "slot": slot})

    def on_tap_line(self, line):
        if line.startswith("{"):
            record = json.loads(line)
            self.add(packet_event(record), raw=record["x"])
        elif line.startswith("[PROXY]"):
            self.tap_ready.set()


class Controller:
    def __init__(self):
        self.lock = threading.Lock()
        self.run = None
        self.count = 0

    def start(self, options):
        with self.lock:
            run = Run(self.count + 1, options)
            if self.run:
                self.run.close("stopped")
            self.count += 1
            self.run = run
            run.start()

    def act(self, action, body):
        if action == "start":
            return self.start(body)
        run = self.run
        if run is None:
            return None
        if action == "stop":
            run.close("stopped")
        elif action == "network":
            run.set_network(body["loss"], body["delay"])
        elif action in ("crash", "restart"):
            slot = int(body["slot"])
            if not 0 <= slot < WORKERS:
                raise ValueError("no such worker")
            (run.crash_worker if action == "crash" else run.start_worker)(slot)
        else:
            raise KeyError(action)

    def events(self, run_id, after):
        run = self.run
        if run is None:
            return {"run": 0, "status": "idle", "events": [], "next": 0, "more": False}
        with run.lock:
            first = after if run_id == run.id else 0
            chunk = run.events[first:first + MAX_EVENTS_PER_REPLY]
            return {"run": run.id, "status": run.status, "events": chunk, "next": first + len(chunk),
                    "more": first + len(chunk) < len(run.events)}

    def packet(self, index):
        run = self.run
        raw = run.raw.get(index) if run else None
        return describe_packet(bytes.fromhex(raw)) if raw else None


def saved_results():
    """The measured experiments in results/, as written by run_experiments.py."""
    sets = []
    for path in sorted((HERE / "results").glob("*/summary.csv")):
        with open(path, newline="", encoding="utf-8") as handle:
            rows = list(csv.DictReader(handle))
        if not rows or min(int(row["runs"]) for row in rows) < 5:
            continue                                # a --quick check, not a full experiment
        linux = "linux" in path.parent.name
        sets.append({"name": path.parent.name, "rows": rows,
                     "label": "Linux, tc netem" if linux else "Windows, seeded proxy"})
    return sets


# ======================================================================= http ===
CONTROLLER = Controller()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def reply(self, body, content_type="application/json", status=200):
        if not isinstance(body, bytes):
            body = json.dumps(body, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def is_local(self):
        """Only this machine's own page may use the API."""
        port = self.server.server_address[1]
        hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        origin = self.headers.get("Origin")
        return (self.headers.get("Host") in hosts
                and (origin is None or origin.removeprefix("http://") in hosts))

    def do_GET(self):
        if not self.is_local():
            return self.reply({"error": "local use only"}, status=403)
        url = urlparse(self.path)
        query = {key: values[0] for key, values in parse_qs(url.query).items()}
        try:
            if url.path in STATIC:
                name, content_type = STATIC[url.path]
                return self.reply((HERE / "dashboard" / name).read_bytes(), content_type)
            if url.path == "/api/events":
                return self.reply(CONTROLLER.events(int(query["run"]), max(0, int(query["after"]))))
            if url.path == "/api/packet":
                packet = CONTROLLER.packet(int(query["i"]))
                return self.reply(packet or {"error": "not found"}, status=200 if packet else 404)
            if url.path == "/api/results":
                return self.reply(saved_results())
        except (KeyError, ValueError) as exc:
            return self.reply({"error": f"bad request: {exc}"}, status=400)
        return self.reply({"error": "not found"}, status=404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(min(length, 10000))
        if not self.is_local() or self.headers.get("Content-Type") != "application/json":
            return self.reply({"error": "local use only"}, status=403)
        try:
            CONTROLLER.act(self.path.removeprefix("/api/"), json.loads(body or b"{}"))
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            return self.reply({"error": f"bad request: {exc}"}, status=400)
        return self.reply({"ok": True})


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = os.name != "nt"     # on Windows this would allow two dashboards on one port


def open_window(url):
    """Prefer a plain application window (Edge/Chrome); otherwise a browser tab."""
    folders = [os.environ.get(name) for name in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA")]
    candidates = [Path(folder) / tail for folder in folders if folder
                  for tail in ("Microsoft/Edge/Application/msedge.exe", "Google/Chrome/Application/chrome.exe")]
    found = [str(path) for path in candidates if path.exists()]
    found += filter(None, map(shutil.which, ("google-chrome", "chromium", "microsoft-edge")))
    if found:
        subprocess.Popen([found[0], f"--app={url}", "--window-size=1440,900"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        webbrowser.open(url)


def main():
    parser = argparse.ArgumentParser(description="RJDAP live dashboard")
    parser.add_argument("--port", type=int, default=8750)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    for port in range(args.port, args.port + 10):
        try:
            http = DashboardServer(("127.0.0.1", port), Handler)
            break
        except OSError:
            continue
    else:
        raise SystemExit(f"No free port between {args.port} and {args.port + 9}")
    url = f"http://127.0.0.1:{port}/"
    atexit.register(lambda: CONTROLLER.run and CONTROLLER.run.close("stopped"))
    print(f"RJDAP dashboard: {url}   (Ctrl+C to quit)", flush=True)
    if not args.no_browser:
        open_window(url)
    try:
        http.serve_forever()
    except KeyboardInterrupt:
        print("Dashboard closed.")


if __name__ == "__main__":
    if sys.argv[1:2] == ["tap"]:
        tap_main(sys.argv[2:])
    else:
        main()
