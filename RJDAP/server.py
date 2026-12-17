"""RJDAP server (Command Hub) - final version.

Implements RJDAP_Mini_RFC_v3.pdf: registration, heartbeats with adaptive
T_task, fragmented TASK_DISPATCH, dispatch retransmission + reassignment,
attempt-aware exactly-once result acceptance, result verification, metrics,
a CSV log of every packet and a CSV of the task distribution.
"""
import argparse
from collections import deque
import csv
from dataclasses import dataclass, field
import hashlib
import json
import random
import socket
import time
from typing import List, Optional

from rjdap.protocol import (
    ACK_RESULT, HEARTBEAT, HEARTBEAT_ACK, JOB_COMPLETE, JOIN_ACCEPT,
    TASK_RESULT, WORKER_JOIN, MESSAGE_NAMES,
    MAX_DISPATCH_RETRIES, MAX_TARGETS, T_TASK_HARD_LIMIT_MS, T_TASK_MIN_MS, T_WORKER_MS,
    PacketLogger, ProtocolError, adaptive_task_timeout, configure_udp_socket,
    decode_packet, dispatch_datagrams, encode_packet, pack_ack_result,
    pack_heartbeat_ack, pack_join_accept, pack_task_dispatch, unpack_heartbeat,
    unpack_task_result,
)

PENDING = "PENDING"
ASSIGNED = "ASSIGNED"
REASSIGNMENT_PENDING = "REASSIGNMENT_PENDING"
COMPLETED = "COMPLETED"


def sha256_number(number):
    return hashlib.sha256(str(number).encode("ascii")).digest()


def now_epoch_ms():
    return time.time() * 1000.0


@dataclass
class Worker:
    worker_id: int
    address: tuple
    last_heartbeat: float
    busy_task: int = 0
    alive: bool = True
    rtt_ms: int = 0
    task_timeout_ms: int = T_TASK_MIN_MS
    idle_time: float = 0.0
    tasks_completed: int = 0


@dataclass
class Task:
    task_id: int
    start: int
    end: int
    state: str = PENDING
    attempt_num: int = 0
    worker_id: int = 0
    address: Optional[tuple] = None
    last_dispatch: float = 0.0
    dispatch_retries: int = 0
    excluded_worker_id: int = 0
    confirmed: bool = False
    confirmed_at: float = 0.0
    matches: List[int] = field(default_factory=list)
    workers_tried: List[int] = field(default_factory=list)
    first_dispatch_ms: float = 0.0
    completed_ms: float = 0.0


class RJDAPServer:
    def __init__(self, host, port, task_count, range_size, targets, max_workers,
                 adaptive=True, linger_seconds=1.0, metrics_file=None,
                 packet_log=None, task_csv=None):
        if task_count < 1 or range_size < 1 or max_workers < 1:
            raise ValueError("tasks, range size and max workers must be positive")
        if task_count * range_size > 0xFFFFFFFF:
            raise ValueError("ranges must fit in the 32-bit range fields")
        targets = sorted(set(targets))
        if not 1 <= len(targets) <= MAX_TARGETS:
            raise ValueError(f"need 1..{MAX_TARGETS} distinct targets")
        if targets[0] < 1 or targets[-1] > task_count * range_size:
            raise ValueError("every target must fall inside the generated task ranges")
        self.host = host
        self.task_count, self.range_size = task_count, range_size
        self.targets = targets
        self.target_hashes = [sha256_number(t) for t in targets]
        self.target_hash_set = set(self.target_hashes)
        self.max_workers = max_workers
        self.adaptive = adaptive
        self.linger_seconds = linger_seconds
        self.metrics_file = metrics_file
        self.task_csv = task_csv
        self.packets = PacketLogger(packet_log, "server")

        self.workers_by_address = {}
        self.workers_by_id = {}
        self.next_worker_id = 1

        self.tasks = {
            i + 1: Task(i + 1, i * range_size + 1, (i + 1) * range_size)
            for i in range(task_count)
        }
        self.pending = deque(self.tasks)
        self.reassign_queue = deque()
        self.assigned = set()
        self.completed = 0
        self.found_values = []

        self.metrics = {
            "dispatches": 0,
            "dispatch_datagrams_sent": 0,
            "dispatch_retransmissions": 0,
            "reassignments": 0,
            "worker_timeouts": 0,
            "worker_revivals": 0,
            "duplicate_results_dropped": 0,
            "stale_results_dropped": 0,
            "invalid_packets_dropped": 0,
            "invalid_results_rejected": 0,
            "unknown_task_results": 0,
            "joins_rejected": 0,
        }
        self.first_dispatch_time = None
        self.finish_time = None
        self.last_tick = time.monotonic()

        self.sock = configure_udp_socket(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.sock.settimeout(0.01)
        self.port = self.sock.getsockname()[1]

    # ---------------------------------------------------------- helpers ---
    @staticmethod
    def log(message):
        print(f"{now_epoch_ms():.1f} [SERVER] {message}", flush=True)

    def send_datagram(self, address, datagram):
        try:
            self.sock.sendto(datagram, address)
            self.packets.log("TX", address, datagram)
        except OSError as exc:
            self.log(f"sendto {address} failed: {exc}")

    def send(self, address, message_type, task_id=0, worker_id=0, attempt_num=0, payload=b""):
        self.send_datagram(address, encode_packet(message_type, task_id, worker_id,
                                                  attempt_num, payload))

    def alive_worker_count(self):
        return sum(w.alive for w in self.workers_by_id.values())

    # ------------------------------------------------------- handlers ---
    def handle_join(self, packet, address, now):
        worker = self.workers_by_address.get(address)
        if worker is None:
            # Only ALIVE workers use capacity, so a crashed worker's slot is reusable.
            if self.alive_worker_count() >= self.max_workers:
                self.metrics["joins_rejected"] += 1
                self.log(f"Rejecting extra worker at {address}; capacity reached")
                return
            worker = Worker(self.next_worker_id, address, now)
            self.next_worker_id += 1
            self.workers_by_address[address] = worker
            self.workers_by_id[worker.worker_id] = worker
            self.log(f"Registered Worker_ID={worker.worker_id} from {address}")
        else:
            self.revive(worker, now)       # repeated JOIN: our JOIN_ACCEPT was lost
        self.send(address, JOIN_ACCEPT, worker_id=worker.worker_id,
                  payload=pack_join_accept(worker.worker_id, worker.task_timeout_ms))
        self.log(f"JOIN_ACCEPT sent to Worker_ID={worker.worker_id}")

    def revive(self, worker, now):
        worker.last_heartbeat = now
        if not worker.alive:
            worker.alive = True
            self.metrics["worker_revivals"] += 1
            self.log(f"Worker_ID={worker.worker_id} heard again; marked available")

    def handle_heartbeat(self, packet, address, now):
        worker = self.workers_by_address.get(address)
        if worker is None or packet.worker_id != worker.worker_id:
            return
        try:
            timestamp, rtt_ms, cur_task, cur_attempt = unpack_heartbeat(packet.payload)
        except ProtocolError as exc:
            self.metrics["invalid_packets_dropped"] += 1
            self.log(f"Dropped invalid HEARTBEAT: {exc}")
            return
        self.revive(worker, now)

        worker.rtt_ms = rtt_ms
        new_timeout = adaptive_task_timeout(rtt_ms) if self.adaptive else T_TASK_MIN_MS
        if new_timeout != worker.task_timeout_ms:
            self.log(f"Worker_ID={worker.worker_id} mean RTT={rtt_ms}ms -> T_task={new_timeout}ms")
            worker.task_timeout_ms = new_timeout

        # Dispatch confirmation: the worker is computing this attempt, so its
        # TASK_DISPATCH arrived and must not be retransmitted.
        if cur_task:
            task = self.tasks.get(cur_task)
            if (task is not None and task.state == ASSIGNED and not task.confirmed
                    and task.worker_id == worker.worker_id
                    and task.attempt_num == cur_attempt):
                task.confirmed = True
                task.confirmed_at = now

        self.send(address, HEARTBEAT_ACK, worker_id=worker.worker_id,
                  payload=pack_heartbeat_ack(timestamp, worker.task_timeout_ms))

    def handle_result(self, packet, address, now):
        task = self.tasks.get(packet.task_id)
        try:
            values = unpack_task_result(packet.payload)
        except ProtocolError as exc:
            self.metrics["invalid_packets_dropped"] += 1
            self.log(f"Dropped invalid TASK_RESULT: {exc}")
            return
        if task is None:
            self.metrics["unknown_task_results"] += 1
            self.send_ack(address, packet)        # stop the worker retransmitting
            return

        # Idempotent acceptance: a COMPLETED task is never recorded twice.
        if task.state == COMPLETED:
            self.metrics["duplicate_results_dropped"] += 1
            self.send_ack(address, packet)
            self.log(f"Duplicate result for completed Task_ID={task.task_id} "
                     f"Attempt={packet.attempt_num}; ACK resent")
            return

        # Attempt-aware ownership: only the current attempt's owner completes it.
        worker = self.workers_by_address.get(address)
        if (task.state != ASSIGNED or packet.attempt_num != task.attempt_num
                or packet.worker_id != task.worker_id or worker is None
                or worker.worker_id != task.worker_id or task.address != address):
            self.metrics["stale_results_dropped"] += 1
            self.send_ack(address, packet)
            self.log(f"Stale/unmatched result for Task_ID={task.task_id} "
                     f"Attempt={packet.attempt_num} (current Attempt={task.attempt_num}); "
                     f"ACK sent without recording")
            return

        # Verification: each claimed match must be in range and hash to a target.
        if any(not (task.start <= v <= task.end and sha256_number(v) in self.target_hash_set)
               for v in values):
            self.metrics["invalid_results_rejected"] += 1
            self.send_ack(address, packet)
            self.requeue(task, "claimed match failed verification")
            return

        task.state = COMPLETED
        task.matches = values
        task.completed_ms = now_epoch_ms()
        self.assigned.discard(task.task_id)
        self.completed += 1
        worker.busy_task = 0
        worker.tasks_completed += 1
        for value in values:
            self.found_values.append(value)
            self.log(f"TARGET FOUND: value={value} in Task_ID={task.task_id}")
        self.log(f"Accepted Task_ID={task.task_id}, Attempt={task.attempt_num}, "
                 f"Worker_ID={worker.worker_id}, matches={values}; "
                 f"completed={self.completed}/{self.task_count}")
        self.send_ack(address, packet)

    def send_ack(self, address, packet):
        self.send(address, ACK_RESULT, task_id=packet.task_id,
                  worker_id=packet.worker_id, attempt_num=packet.attempt_num,
                  payload=pack_ack_result(packet.task_id, packet.attempt_num))

    # ----------------------------------------------- task state changes ---
    def send_dispatch(self, task):
        payload = pack_task_dispatch(task.start, task.end, self.target_hashes)
        for datagram in dispatch_datagrams(task.task_id, task.worker_id, task.attempt_num, payload):
            self.send_datagram(task.address, datagram)
            self.metrics["dispatch_datagrams_sent"] += 1

    def assign(self, task, worker, now):
        task.state = ASSIGNED
        task.worker_id = worker.worker_id
        task.address = worker.address
        task.attempt_num += 1
        task.dispatch_retries = 0
        task.confirmed = False
        task.last_dispatch = now
        task.workers_tried.append(worker.worker_id)
        if not task.first_dispatch_ms:
            task.first_dispatch_ms = now_epoch_ms()
        worker.busy_task = task.task_id
        self.assigned.add(task.task_id)
        self.metrics["dispatches"] += 1
        if self.first_dispatch_time is None:
            self.first_dispatch_time = now
        self.send_dispatch(task)
        self.log(f"TASK_DISPATCH Task_ID={task.task_id} range=[{task.start},{task.end}] "
                 f"Worker_ID={worker.worker_id} Attempt={task.attempt_num}")

    def requeue(self, task, reason):
        old = self.workers_by_id.get(task.worker_id)
        if old is not None and old.busy_task == task.task_id:
            old.busy_task = 0
        task.state = REASSIGNMENT_PENDING
        task.excluded_worker_id = task.worker_id
        task.worker_id = 0
        task.address = None
        task.dispatch_retries = 0
        task.confirmed = False
        self.assigned.discard(task.task_id)
        self.reassign_queue.append(task.task_id)
        self.metrics["reassignments"] += 1
        self.log(f"Task_ID={task.task_id} -> REASSIGNMENT_PENDING ({reason})")

    def next_task_for(self, worker):
        for index, task_id in enumerate(self.reassign_queue):
            if self.tasks[task_id].excluded_worker_id != worker.worker_id:
                del self.reassign_queue[index]
                return self.tasks[task_id]
        if self.pending:
            return self.tasks[self.pending.popleft()]
        if self.reassign_queue:
            return self.tasks[self.reassign_queue.popleft()]
        return None

    def dispatch_pending(self, now):
        for worker in self.workers_by_id.values():
            if not worker.alive or worker.busy_task:
                continue
            task = self.next_task_for(worker)
            if task is None:
                return
            self.assign(task, worker, now)

    def check_timeouts(self, now):
        worker_timeout = T_WORKER_MS / 1000.0
        for worker in self.workers_by_id.values():
            if worker.alive and now - worker.last_heartbeat > worker_timeout:
                worker.alive = False
                self.metrics["worker_timeouts"] += 1
                self.log(f"Worker_ID={worker.worker_id} timed out (T_worker); marking unavailable")
                if worker.busy_task:
                    task = self.tasks[worker.busy_task]
                    if task.state == ASSIGNED and task.worker_id == worker.worker_id:
                        self.requeue(task, "T_worker expired")
                    worker.busy_task = 0

        hard_limit = T_TASK_HARD_LIMIT_MS / 1000.0
        for task_id in list(self.assigned):
            task = self.tasks[task_id]
            worker = self.workers_by_id.get(task.worker_id)
            if worker is None or not worker.alive:
                self.requeue(task, "assigned worker unavailable")
                continue
            if task.confirmed:
                if now - task.confirmed_at > hard_limit:
                    self.requeue(task, "exceeded T_task hard limit")
                continue
            if now - task.last_dispatch < worker.task_timeout_ms / 1000.0:
                continue
            if task.dispatch_retries < MAX_DISPATCH_RETRIES:
                task.dispatch_retries += 1
                task.last_dispatch = now
                self.metrics["dispatch_retransmissions"] += 1
                self.send_dispatch(task)
                self.log(f"Retransmitted TASK_DISPATCH Task_ID={task.task_id} "
                         f"(retry {task.dispatch_retries}/{MAX_DISPATCH_RETRIES}, "
                         f"T_task={worker.task_timeout_ms}ms)")
            else:
                self.requeue(task, "MAX_DISPATCH_RETRIES exhausted")

    def account_idle_time(self, now):
        if self.first_dispatch_time is not None and self.finish_time is None:
            elapsed = now - self.last_tick
            for worker in self.workers_by_id.values():
                if worker.alive and not worker.busy_task:
                    worker.idle_time += elapsed
        self.last_tick = now

    # ---------------------------------------------------------- main loop ---
    def poll_once(self):
        try:
            datagram, address = self.sock.recvfrom(2048)
        except (socket.timeout, ConnectionResetError):
            return
        now = time.monotonic()
        try:
            packet = decode_packet(datagram)
        except ProtocolError as exc:
            self.packets.log("RX", address, datagram, note=f"dropped: {exc}")
            self.metrics["invalid_packets_dropped"] += 1
            self.log(f"Dropped invalid datagram from {address}: {exc}")
            return
        self.packets.log("RX", address, datagram)
        if packet.message_type == WORKER_JOIN:
            self.handle_join(packet, address, now)
        elif packet.message_type == HEARTBEAT:
            self.handle_heartbeat(packet, address, now)
        elif packet.message_type == TASK_RESULT:
            self.handle_result(packet, address, now)
        else:
            self.log(f"Ignored unexpected {MESSAGE_NAMES[packet.message_type]}")

    def linger(self):
        """Answer late duplicates for a moment and tell workers the job is done."""
        end = time.monotonic() + self.linger_seconds
        next_notice = 0.0
        while time.monotonic() < end:
            now = time.monotonic()
            if now >= next_notice:
                for worker in self.workers_by_id.values():
                    if worker.alive:
                        self.send(worker.address, JOB_COMPLETE, worker_id=worker.worker_id)
                next_notice = now + 0.2
            self.poll_once()

    def write_task_csv(self):
        if not self.task_csv:
            return
        with open(self.task_csv, "w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["task_id", "range_start", "range_end", "attempts",
                             "workers_tried", "final_worker", "reassigned",
                             "first_dispatch_epoch_ms", "completed_epoch_ms",
                             "task_latency_ms", "matches"])
            for task in self.tasks.values():
                writer.writerow([
                    task.task_id, task.start, task.end, task.attempt_num,
                    ";".join(map(str, task.workers_tried)),
                    task.workers_tried[-1] if task.workers_tried else "",
                    int(len(set(task.workers_tried)) > 1),
                    f"{task.first_dispatch_ms:.3f}", f"{task.completed_ms:.3f}",
                    f"{task.completed_ms - task.first_dispatch_ms:.3f}" if task.completed_ms else "",
                    ";".join(map(str, task.matches)),
                ])

    def report(self):
        end = self.finish_time if self.finish_time is not None else time.monotonic()
        completion = end - self.first_dispatch_time if self.first_dispatch_time is not None else 0.0
        workers = [
            {"worker_id": w.worker_id, "tasks_completed": w.tasks_completed,
             "server_seen_idle_time_s": round(w.idle_time, 3), "mean_rtt_ms": w.rtt_ms,
             "final_t_task_ms": w.task_timeout_ms, "alive_at_end": w.alive}
            for w in self.workers_by_id.values()
        ]
        found = sorted(set(self.found_values))
        report = {
            "tasks": self.task_count,
            "tasks_completed": self.completed,
            "range_size": self.range_size,
            "targets": self.targets,
            "found_values": found,
            "all_targets_found": found == self.targets,
            "adaptive_timeout": self.adaptive,
            "total_completion_time_s": round(completion, 3),
            "reassigned_task_count": sum(len(set(t.workers_tried)) > 1 for t in self.tasks.values()),
            "workers_registered": len(self.workers_by_id),
            **self.metrics,
            "workers": workers,
        }
        self.log("=========== RUN SUMMARY ===========")
        for key, value in report.items():
            if key not in ("workers", "targets", "found_values"):
                self.log(f"{key}: {value}")
        for w in workers:
            self.log(f"worker {w}")
        if self.metrics_file:
            with open(self.metrics_file, "w", encoding="utf-8") as handle:
                json.dump(report, handle, indent=2)
        self.write_task_csv()
        return report

    def run(self):
        self.log(f"RJDAP v2 listening on {self.host}:{self.port}")
        self.log(f"Workload: {self.task_count} tasks x {self.range_size} numbers, "
                 f"{len(self.targets)} target hash(es), max_workers={self.max_workers}, "
                 f"adaptive T_task={self.adaptive}, T_worker={T_WORKER_MS}ms, "
                 f"max dispatch retries={MAX_DISPATCH_RETRIES}")
        try:
            while self.completed < self.task_count:
                self.poll_once()
                now = time.monotonic()
                self.check_timeouts(now)
                self.dispatch_pending(now)
                self.account_idle_time(now)
            self.finish_time = time.monotonic()
            self.log(f"ALL TASKS COMPLETE: {self.completed}/{self.task_count} tasks completed.")
            self.linger()
            self.report()
            return 0
        except KeyboardInterrupt:
            self.log("Stopped by user.")
            return 130
        finally:
            self.sock.close()
            self.packets.close()


def choose_targets(count, seed, task_count, range_size):
    return random.Random(seed).sample(range(1, task_count * range_size + 1), count)


def main():
    parser = argparse.ArgumentParser(description="RJDAP UDP server (Command Hub)")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=5005)
    parser.add_argument("--tasks", type=int, default=1000)
    parser.add_argument("--range-size", type=int, default=100)
    parser.add_argument("--targets", type=int, default=16,
                        help="number of target hashes per task (16 -> 522-byte dispatch, 2 fragments)")
    parser.add_argument("--target", type=int, action="append",
                        help="explicit target value (repeatable); overrides --targets")
    parser.add_argument("--seed", type=int, default=1, help="seed for choosing the targets")
    parser.add_argument("--max-workers", type=int, default=4)
    parser.add_argument("--fixed-timeout", action="store_true",
                        help="disable adaptive T_task (always 200 ms)")
    parser.add_argument("--linger-seconds", type=float, default=1.0)
    parser.add_argument("--metrics-file", help="write the run summary as JSON")
    parser.add_argument("--packet-log", help="CSV log of every datagram sent/received")
    parser.add_argument("--task-csv", help="CSV of the task distribution")
    args = parser.parse_args()
    targets = args.target or choose_targets(args.targets, args.seed, args.tasks, args.range_size)
    server = RJDAPServer(
        args.host, args.port, args.tasks, args.range_size, targets, args.max_workers,
        adaptive=not args.fixed_timeout, linger_seconds=args.linger_seconds,
        metrics_file=args.metrics_file, packet_log=args.packet_log, task_csv=args.task_csv,
    )
    raise SystemExit(server.run())


if __name__ == "__main__":
    main()
