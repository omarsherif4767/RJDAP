"""RJDAP worker (Compute Node) - final version.

* Registers with WORKER_JOIN, heartbeats every 500 ms (with RTT + current task).
* Reassembles fragmented TASK_DISPATCH (TASK_DISPATCH_FRAG).
* Computes in its own thread, so ACKs and new tasks are handled meanwhile.
* Caches each TASK_RESULT and retransmits it every T_retransmit (= server's
  T_task) until ACK_RESULT, at most MAX_RESULT_RETRIES times.
* Never computes the same (Task_ID, Attempt_Num) twice.
* Logs every packet (CSV), every computation (CSV) and its idle/compute time (JSON).
"""
import argparse
from collections import deque
import csv
import hashlib
import json
import socket
import threading
import time

from rjdap.protocol import (
    ACK_RESULT, HEARTBEAT, HEARTBEAT_ACK, JOB_COMPLETE, JOIN_ACCEPT,
    TASK_DISPATCH, TASK_DISPATCH_FRAG, TASK_RESULT, WORKER_JOIN,
    HEARTBEAT_PERIOD_MS, MAX_RESULT_RETRIES, MAX_RESULT_VALUES, RTT_WINDOW, T_TASK_MIN_MS,
    PacketLogger, ProtocolError, Reassembler, configure_udp_socket, decode_packet,
    encode_packet, pack_heartbeat, pack_task_result, unpack_ack_result,
    unpack_fragment, unpack_heartbeat_ack, unpack_join_accept, unpack_task_dispatch,
)


def sha256_number(number):
    return hashlib.sha256(str(number).encode("ascii")).digest()


def find_hashes(start, end, target_hashes):
    """The 'computation': every number in [start, end] whose SHA-256 is a target."""
    targets = set(target_hashes)
    matches = []
    for number in range(start, end + 1):
        if sha256_number(number) in targets:
            matches.append(number)
            if len(matches) >= MAX_RESULT_VALUES:
                break
    return matches


def now_ms():
    # Only compared with itself (echoed back by the server), so monotonic is safe.
    return int(time.monotonic() * 1000)


class RJDAPWorker:
    def __init__(self, server_host, port, idle_exit_seconds=10.0,
                 packet_log=None, compute_log=None, stats_file=None):
        self.server = (server_host, port)
        self.idle_exit_seconds = idle_exit_seconds
        self.sock = configure_udp_socket(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        self.sock.settimeout(0.01)
        self.worker_id = 0
        self.task_timeout_ms = T_TASK_MIN_MS        # T_retransmit = T_task

        self.lock = threading.Lock()
        self.current = None      # (task_id, attempt) being computed
        self.pending = {}        # (task_id, attempt) -> {"packet", "next_retry", "sends"}
        self.acked = set()       # (task_id, attempt) acknowledged
        self.reassembler = Reassembler()

        self.rtt_samples = deque(maxlen=RTT_WINDOW)
        self.stop_event = threading.Event()
        self.last_activity = time.monotonic()
        self.registered_at = None
        self.compute_seconds = 0.0
        self.max_sends_one_result = 0
        self.stats = {"tasks_computed": 0, "results_acked": 0, "result_retransmissions": 0,
                      "results_abandoned": 0, "fragments_received": 0,
                      "dispatches_reassembled": 0, "duplicate_fragments": 0}

        self.packets = PacketLogger(packet_log, "worker")
        self.stats_file = stats_file
        self.compute_handle = open(compute_log, "w", newline="", encoding="utf-8",
                                   buffering=1) if compute_log else None
        self.compute_writer = csv.writer(self.compute_handle) if self.compute_handle else None
        if self.compute_writer:
            self.compute_writer.writerow(["worker_id", "task_id", "attempt", "start_epoch_ms",
                                          "end_epoch_ms", "compute_ms", "matches"])

    def log(self, message):
        print(f"{time.time() * 1000:.1f} [WORKER {self.worker_id}] {message}", flush=True)

    def send(self, datagram):
        try:
            self.sock.sendto(datagram, self.server)
            self.packets.log("TX", self.server, datagram)
        except OSError:
            pass

    @property
    def state(self):
        with self.lock:
            if self.current is not None:
                return "BUSY"
            return "RESULT_PENDING" if self.pending else "IDLE"

    # ------------------------------------------------------ registration ---
    def register(self):
        join = encode_packet(WORKER_JOIN)
        for attempt in range(1, 21):
            self.log(f"REGISTERING: sending WORKER_JOIN (attempt {attempt})")
            self.send(join)
            deadline = time.monotonic() + 0.3
            while time.monotonic() < deadline:
                try:
                    data, source = self.sock.recvfrom(2048)
                except (socket.timeout, ConnectionResetError):
                    continue
                if source != self.server:
                    continue
                try:
                    packet = decode_packet(data)
                except ProtocolError as exc:
                    self.packets.log("RX", source, data, note=f"dropped: {exc}")
                    continue
                self.packets.log("RX", source, data)
                if packet.message_type != JOIN_ACCEPT:
                    continue
                worker_id, timeout_ms = unpack_join_accept(packet.payload)
                if packet.worker_id != worker_id:
                    raise ProtocolError("JOIN_ACCEPT header and payload Worker_ID differ")
                self.worker_id, self.task_timeout_ms = worker_id, timeout_ms
                self.registered_at = time.monotonic()
                self.last_activity = self.registered_at
                self.log(f"JOIN_ACCEPT: Worker_ID={self.worker_id}, T_task={timeout_ms}ms -> IDLE")
                return
        raise TimeoutError("Could not register after 20 WORKER_JOIN attempts")

    # --------------------------------------------------------- heartbeat ---
    def mean_rtt_ms(self):
        samples = list(self.rtt_samples)
        return round(sum(samples) / len(samples)) if samples else 0

    def heartbeat_loop(self):
        interval = HEARTBEAT_PERIOD_MS / 1000.0
        while not self.stop_event.wait(interval):
            with self.lock:
                task_id, attempt = self.current or (0, 0)
            self.send(encode_packet(
                HEARTBEAT, worker_id=self.worker_id,
                payload=pack_heartbeat(now_ms(), self.mean_rtt_ms(), task_id, attempt)))

    def handle_heartbeat_ack(self, packet):
        try:
            echoed, timeout_ms = unpack_heartbeat_ack(packet.payload)
        except ProtocolError:
            return
        rtt = now_ms() - echoed
        if 0 <= rtt < 60000:
            self.rtt_samples.append(rtt)
        if timeout_ms != self.task_timeout_ms:
            self.log(f"T_retransmit updated {self.task_timeout_ms}ms -> {timeout_ms}ms "
                     f"(mean RTT {self.mean_rtt_ms()}ms)")
            self.task_timeout_ms = timeout_ms

    # ---------------------------------------------------------- dispatch ---
    def already_handled(self, key):
        """True if this (task, attempt) needs no new computation."""
        with self.lock:
            if key in self.acked or self.current == key:
                return True
            if key in self.pending:
                self.pending[key]["next_retry"] = 0.0   # server still waiting: resend now
                return True
        return False

    def handle_fragment(self, packet):
        key = (packet.task_id, packet.attempt_num)
        self.stats["fragments_received"] += 1
        if self.already_handled(key):
            return
        try:
            index, total, data = unpack_fragment(packet.payload)
        except ProtocolError as exc:
            self.log(f"Dropped invalid TASK_DISPATCH_FRAG: {exc}")
            return
        before = self.reassembler.duplicates
        payload = self.reassembler.add(key, index, total, data)
        self.stats["duplicate_fragments"] += self.reassembler.duplicates - before
        if payload is not None:
            self.stats["dispatches_reassembled"] += 1
            self.start_task(key, payload, fragments=total)

    def handle_dispatch(self, packet):
        key = (packet.task_id, packet.attempt_num)
        if not self.already_handled(key):
            self.start_task(key, packet.payload, fragments=1)

    def start_task(self, key, payload, fragments):
        try:
            start, end, target_hashes = unpack_task_dispatch(payload)
        except ProtocolError as exc:
            self.log(f"Dropped invalid TASK_DISPATCH: {exc}")
            return
        with self.lock:
            if key in self.acked or key in self.pending or self.current == key:
                return
            busy_with = self.current
            if busy_with is None:
                self.current = key
        if busy_with is not None:
            self.log(f"Busy with Task_ID={busy_with[0]}; ignoring dispatch of Task_ID={key[0]}")
            return
        self.log(f"TASK_DISPATCH: Task_ID={key[0]}, range=[{start},{end}], Attempt={key[1]}, "
                 f"{len(target_hashes)} targets, {fragments} fragment(s) -> BUSY")
        threading.Thread(target=self.compute, args=(key, start, end, target_hashes),
                         daemon=True).start()

    def compute(self, key, start, end, target_hashes):
        started_epoch, started = time.time() * 1000, time.monotonic()
        matches = find_hashes(start, end, target_hashes)
        duration = time.monotonic() - started
        packet = encode_packet(TASK_RESULT, task_id=key[0], worker_id=self.worker_id,
                               attempt_num=key[1], payload=pack_task_result(matches))
        with self.lock:
            # Registered BEFORE sending, so the ACK can never arrive "too early".
            self.pending[key] = {"packet": packet, "sends": 1,
                                 "next_retry": time.monotonic() + self.task_timeout_ms / 1000.0}
            self.current = None
            self.stats["tasks_computed"] += 1
            self.compute_seconds += duration
            self.max_sends_one_result = max(self.max_sends_one_result, 1)
            if self.compute_writer:
                self.compute_writer.writerow([self.worker_id, key[0], key[1],
                                              f"{started_epoch:.3f}", f"{time.time() * 1000:.3f}",
                                              f"{duration * 1000:.3f}", ";".join(map(str, matches))])
        self.send(packet)
        self.last_activity = time.monotonic()
        self.log(f"Computation complete: Task_ID={key[0]}, matches={matches}; "
                 f"TASK_RESULT sent -> RESULT_PENDING")

    # ---------------------------------------------------- retransmission ---
    def retransmit_pending(self):
        now = time.monotonic()
        to_send = []
        with self.lock:
            for key, entry in list(self.pending.items()):
                if now < entry["next_retry"]:
                    continue
                if entry["sends"] > MAX_RESULT_RETRIES:
                    del self.pending[key]
                    self.stats["results_abandoned"] += 1
                    self.log(f"Giving up on Task_ID={key[0]} Attempt={key[1]} "
                             f"after {MAX_RESULT_RETRIES} retransmissions")
                    continue
                entry["sends"] += 1
                entry["next_retry"] = now + self.task_timeout_ms / 1000.0
                self.stats["result_retransmissions"] += 1
                self.max_sends_one_result = max(self.max_sends_one_result, entry["sends"])
                to_send.append((key, entry["packet"]))
        for key, packet in to_send:
            self.send(packet)
            self.log(f"T_retransmit expired: TASK_RESULT resent for Task_ID={key[0]}, Attempt={key[1]}")

    def handle_ack(self, packet):
        try:
            ack_task, ack_attempt = unpack_ack_result(packet.payload)
        except ProtocolError:
            return
        if (packet.worker_id != self.worker_id or ack_task != packet.task_id
                or ack_attempt != packet.attempt_num):
            return
        key = (ack_task, ack_attempt)
        with self.lock:
            entry = self.pending.pop(key, None)
            if entry is not None:
                self.acked.add(key)
                self.stats["results_acked"] += 1
        if entry is not None:
            self.log(f"ACK_RESULT received for Task_ID={key[0]}, Attempt={key[1]}")

    # ---------------------------------------------------------- main loop ---
    def write_stats(self, reason):
        session = time.monotonic() - self.registered_at if self.registered_at else 0.0
        stats = {
            "worker_id": self.worker_id,
            "exit_reason": reason,
            "session_ms": round(session * 1000, 1),
            "compute_ms": round(self.compute_seconds * 1000, 1),
            "worker_idle_time_ms": round(max(0.0, session - self.compute_seconds) * 1000, 1),
            "max_sends_one_result": self.max_sends_one_result,
            "final_t_retransmit_ms": self.task_timeout_ms,
            "mean_rtt_ms": self.mean_rtt_ms(),
            **self.stats,
        }
        self.log(f"Exiting ({reason}); stats={stats}")
        if self.stats_file:
            with open(self.stats_file, "w", encoding="utf-8") as handle:
                json.dump(stats, handle, indent=2)

    def run(self):
        self.register()
        heartbeat = threading.Thread(target=self.heartbeat_loop, daemon=True)
        heartbeat.start()
        self.log(f"Ready; heartbeat every {HEARTBEAT_PERIOD_MS}ms")
        reason = "idle timeout"
        try:
            while True:
                self.retransmit_pending()
                if (self.state == "IDLE"
                        and time.monotonic() - self.last_activity >= self.idle_exit_seconds):
                    break
                try:
                    data, source = self.sock.recvfrom(2048)
                except (socket.timeout, ConnectionResetError):
                    continue
                if source != self.server:
                    continue
                try:
                    packet = decode_packet(data)
                except ProtocolError as exc:
                    self.packets.log("RX", source, data, note=f"dropped: {exc}")
                    self.log(f"Dropped invalid packet: {exc}")
                    continue
                self.packets.log("RX", source, data)

                if packet.message_type in (TASK_DISPATCH, TASK_DISPATCH_FRAG):
                    if packet.worker_id == self.worker_id:
                        self.last_activity = time.monotonic()
                        if packet.message_type == TASK_DISPATCH:
                            self.handle_dispatch(packet)
                        else:
                            self.handle_fragment(packet)
                elif packet.message_type == ACK_RESULT:
                    self.last_activity = time.monotonic()
                    self.handle_ack(packet)
                elif packet.message_type == HEARTBEAT_ACK:
                    self.handle_heartbeat_ack(packet)
                elif packet.message_type == JOB_COMPLETE:
                    reason = "JOB_COMPLETE received"
                    break
            self.write_stats(reason)
        finally:
            self.stop_event.set()
            heartbeat.join(timeout=1.0)
            self.sock.close()
            self.packets.close()
            if self.compute_handle:
                self.compute_handle.close()


def main():
    parser = argparse.ArgumentParser(description="RJDAP worker (Compute Node)")
    parser.add_argument("--server", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5005)
    parser.add_argument("--idle-exit-seconds", type=float, default=10.0)
    parser.add_argument("--packet-log", help="CSV log of every datagram sent/received")
    parser.add_argument("--compute-log", help="CSV of every computation performed")
    parser.add_argument("--stats-file", help="JSON with idle/compute time and counters")
    args = parser.parse_args()
    RJDAPWorker(args.server, args.port, args.idle_exit_seconds, args.packet_log,
                args.compute_log, args.stats_file).run()


if __name__ == "__main__":
    main()
