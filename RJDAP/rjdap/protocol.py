"""RJDAP wire format - final version.

Based on Mini-RFC v2 plus the Phase 2 extensions (see RJDAP_Mini_RFC_v3.pdf):
  * Version 2.
  * HEARTBEAT carries the worker's mean RTT and the task it is computing.
  * HEARTBEAT_ACK (0x07): RTT measurement + server's current T_task.
  * JOB_COMPLETE (0x08): workload finished, workers may exit.
  * TASK_DISPATCH carries a LIST of target hashes ("threat signatures").
    If the payload is larger than one datagram allows, it is sent as
    TASK_DISPATCH_FRAG (0x09) fragments (RFC v2 section 3.4 layout).
  * TASK_RESULT carries the list of matching values (empty = nothing found).
  * Adaptive T_task = max(200 ms, 2 x mean_heartbeat_RTT).
  * PacketLogger: CSV log of every datagram sent / received, with timestamps.
"""
import csv
from dataclasses import dataclass
import socket
import struct
import threading
import time
import zlib

# ---------------------------------------------------------------- header ---
PROTOCOL_ID = 0x524A          # ASCII "RJ"
VERSION = 2                   # Phase 1 used 1
HEADER_FORMAT = "!HBBIHHHI"   # 18 bytes, unchanged from RFC v2
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)
MAX_DATAGRAM_SIZE = 512       # project constraint: <= 512 bytes per task packet
MAX_PAYLOAD_SIZE = MAX_DATAGRAM_SIZE - HEADER_SIZE      # 494

# --------------------------------------------------------- message types ---
WORKER_JOIN = 0x01
HEARTBEAT = 0x02
TASK_DISPATCH = 0x03
TASK_RESULT = 0x04
ACK_RESULT = 0x05
JOIN_ACCEPT = 0x06
HEARTBEAT_ACK = 0x07
JOB_COMPLETE = 0x08
TASK_DISPATCH_FRAG = 0x09

MESSAGE_NAMES = {
    WORKER_JOIN: "WORKER_JOIN",
    HEARTBEAT: "HEARTBEAT",
    TASK_DISPATCH: "TASK_DISPATCH",
    TASK_RESULT: "TASK_RESULT",
    ACK_RESULT: "ACK_RESULT",
    JOIN_ACCEPT: "JOIN_ACCEPT",
    HEARTBEAT_ACK: "HEARTBEAT_ACK",
    JOB_COMPLETE: "JOB_COMPLETE",
    TASK_DISPATCH_FRAG: "TASK_DISPATCH_FRAG",
}

# Task_ID 0 / Worker_ID 0 are reserved for control messages (RFC v2 3.6).
TASK_BEARING = {TASK_DISPATCH, TASK_DISPATCH_FRAG, TASK_RESULT, ACK_RESULT}

# ---------------------------------------------------------------- timers ---
T_TASK_MIN_MS = 200
T_TASK_MAX_MS = 5000
HEARTBEAT_PERIOD_MS = 500
T_WORKER_MS = 3 * HEARTBEAT_PERIOD_MS
MAX_DISPATCH_RETRIES = 3
T_TASK_HARD_LIMIT_MS = 30000
RTT_WINDOW = 10
MAX_RESULT_RETRIES = 50
FRAGMENT_TIMEOUT_MS = 10000    # incomplete reassembly buffers are discarded after this

# -------------------------------------------------------------- payloads ---
JOIN_ACCEPT_FORMAT = "!HH"       # assigned_worker_id, task_timeout_ms
HEARTBEAT_FORMAT = "!QHIH"       # send_timestamp_ms, mean_rtt_ms, current_task_id, current_attempt
HEARTBEAT_ACK_FORMAT = "!QH"     # echoed_timestamp_ms, task_timeout_ms
DISPATCH_FIXED_FORMAT = "!IIH"   # range_start, range_end, target_count  (+ 32 bytes per target)
FRAGMENT_HEADER_FORMAT = "!HH"   # fragment_index, total_fragments      (+ up to 490 bytes)
RESULT_FIXED_FORMAT = "!H"       # match_count                          (+ 4 bytes per value)
ACK_RESULT_FORMAT = "!IH"        # accepted_task_id, accepted_attempt_num

JOIN_ACCEPT_SIZE = struct.calcsize(JOIN_ACCEPT_FORMAT)          # 4
HEARTBEAT_SIZE = struct.calcsize(HEARTBEAT_FORMAT)              # 16
HEARTBEAT_ACK_SIZE = struct.calcsize(HEARTBEAT_ACK_FORMAT)      # 10
DISPATCH_FIXED_SIZE = struct.calcsize(DISPATCH_FIXED_FORMAT)    # 10
FRAGMENT_HEADER_SIZE = struct.calcsize(FRAGMENT_HEADER_FORMAT)  # 4
RESULT_FIXED_SIZE = struct.calcsize(RESULT_FIXED_FORMAT)        # 2
ACK_RESULT_SIZE = struct.calcsize(ACK_RESULT_FORMAT)            # 6
HASH_SIZE = 32

MAX_FRAGMENT_DATA = MAX_PAYLOAD_SIZE - FRAGMENT_HEADER_SIZE      # 490
MAX_TARGETS = 120              # 10 + 120*32 = 3850 bytes = 8 fragments
MAX_FRAGMENTS = 16
MAX_RESULT_VALUES = (MAX_PAYLOAD_SIZE - RESULT_FIXED_SIZE) // 4  # 123  (>= MAX_TARGETS)


class ProtocolError(ValueError):
    """Invalid RJDAP datagram or payload."""


@dataclass(frozen=True)
class Packet:
    message_type: int
    task_id: int
    worker_id: int
    attempt_num: int
    payload: bytes


# ------------------------------------------------------- header encoding ---
def encode_packet(message_type, task_id=0, worker_id=0, attempt_num=0, payload=b""):
    if not isinstance(payload, bytes):
        raise TypeError("payload must be bytes")
    if len(payload) > MAX_PAYLOAD_SIZE:
        raise ProtocolError(f"payload exceeds {MAX_PAYLOAD_SIZE}-byte limit; fragment it")
    checksum = zlib.crc32(payload) & 0xFFFFFFFF
    header = struct.pack(HEADER_FORMAT, PROTOCOL_ID, VERSION, message_type, task_id,
                         worker_id, attempt_num, len(payload), checksum)
    return header + payload


def decode_packet(datagram):
    if len(datagram) < HEADER_SIZE:
        raise ProtocolError("datagram shorter than 18-byte header")
    if len(datagram) > MAX_DATAGRAM_SIZE:
        raise ProtocolError("datagram exceeds 512-byte limit")
    (protocol_id, version, message_type, task_id, worker_id,
     attempt_num, payload_length, payload_checksum) = struct.unpack(
        HEADER_FORMAT, datagram[:HEADER_SIZE])
    if protocol_id != PROTOCOL_ID:
        raise ProtocolError(f"wrong Protocol_ID: 0x{protocol_id:04X}")
    if version != VERSION:
        raise ProtocolError(f"unsupported Version: {version}")
    if message_type not in MESSAGE_NAMES:
        raise ProtocolError(f"unknown Message_Type: 0x{message_type:02X}")
    payload = datagram[HEADER_SIZE:]
    if payload_length != len(payload):
        raise ProtocolError("Payload_Length does not match received payload")
    if (zlib.crc32(payload) & 0xFFFFFFFF) != payload_checksum:
        raise ProtocolError("Payload_Checksum CRC32 mismatch")
    if message_type in TASK_BEARING and (task_id == 0 or worker_id == 0):
        raise ProtocolError("Task_ID/Worker_ID 0 is reserved for control messages")
    return Packet(message_type, task_id, worker_id, attempt_num, payload)


def peek_header(datagram):
    """Best-effort header fields for logging, no validation. None if too short."""
    if len(datagram) < HEADER_SIZE:
        return None
    return struct.unpack(HEADER_FORMAT, datagram[:HEADER_SIZE])


# ---------------------------------------------------- payload helpers ---
def _check_size(payload, size, name):
    if len(payload) != size:
        raise ProtocolError(f"{name} payload must be {size} bytes")


def pack_join_accept(worker_id, task_timeout_ms=T_TASK_MIN_MS):
    return struct.pack(JOIN_ACCEPT_FORMAT, worker_id, task_timeout_ms)


def unpack_join_accept(payload):
    _check_size(payload, JOIN_ACCEPT_SIZE, "JOIN_ACCEPT")
    return struct.unpack(JOIN_ACCEPT_FORMAT, payload)


def pack_heartbeat(timestamp_ms, mean_rtt_ms=0, current_task_id=0, current_attempt=0):
    mean_rtt_ms = max(0, min(0xFFFF, int(mean_rtt_ms)))
    return struct.pack(HEARTBEAT_FORMAT, timestamp_ms, mean_rtt_ms,
                       current_task_id, current_attempt)


def unpack_heartbeat(payload):
    """Returns (timestamp_ms, mean_rtt_ms, current_task_id, current_attempt)."""
    _check_size(payload, HEARTBEAT_SIZE, "HEARTBEAT")
    return struct.unpack(HEARTBEAT_FORMAT, payload)


def pack_heartbeat_ack(echoed_timestamp_ms, task_timeout_ms):
    return struct.pack(HEARTBEAT_ACK_FORMAT, echoed_timestamp_ms, task_timeout_ms)


def unpack_heartbeat_ack(payload):
    """Returns (echoed_timestamp_ms, task_timeout_ms)."""
    _check_size(payload, HEARTBEAT_ACK_SIZE, "HEARTBEAT_ACK")
    return struct.unpack(HEARTBEAT_ACK_FORMAT, payload)


def pack_task_dispatch(start, end, target_hashes):
    """Full (unfragmented) dispatch payload: 10 bytes + 32 bytes per target.
    It may be longer than one datagram; use dispatch_datagrams() to send it."""
    target_hashes = list(target_hashes)
    if not 1 <= len(target_hashes) <= MAX_TARGETS:
        raise ProtocolError(f"target count must be 1..{MAX_TARGETS}")
    if any(len(h) != HASH_SIZE for h in target_hashes):
        raise ProtocolError("each target hash must be 32 bytes (SHA-256)")
    if start > end:
        raise ProtocolError("range_start must be <= range_end")
    return struct.pack(DISPATCH_FIXED_FORMAT, start, end, len(target_hashes)) + b"".join(target_hashes)


def unpack_task_dispatch(payload):
    """Returns (range_start, range_end, [target_hash, ...])."""
    if len(payload) < DISPATCH_FIXED_SIZE:
        raise ProtocolError("TASK_DISPATCH payload too short")
    start, end, count = struct.unpack(DISPATCH_FIXED_FORMAT, payload[:DISPATCH_FIXED_SIZE])
    if not 1 <= count <= MAX_TARGETS:
        raise ProtocolError(f"target_count must be 1..{MAX_TARGETS}")
    if len(payload) != DISPATCH_FIXED_SIZE + count * HASH_SIZE:
        raise ProtocolError("TASK_DISPATCH length does not match target_count")
    if start > end:
        raise ProtocolError("range_start must be <= range_end")
    body = payload[DISPATCH_FIXED_SIZE:]
    return start, end, [body[i:i + HASH_SIZE] for i in range(0, len(body), HASH_SIZE)]


# ---------------------------------------------------------- fragmentation ---
def fragment_payload(payload):
    """Split a payload into fragment payloads: !HH(index, total) + <= 490 bytes."""
    chunks = [payload[i:i + MAX_FRAGMENT_DATA] for i in range(0, len(payload), MAX_FRAGMENT_DATA)]
    if not chunks or len(chunks) > MAX_FRAGMENTS:
        raise ProtocolError(f"payload needs 1..{MAX_FRAGMENTS} fragments")
    total = len(chunks)
    return [struct.pack(FRAGMENT_HEADER_FORMAT, index, total) + chunk
            for index, chunk in enumerate(chunks)]


def unpack_fragment(payload):
    """Returns (fragment_index, total_fragments, data)."""
    if len(payload) <= FRAGMENT_HEADER_SIZE:
        raise ProtocolError("fragment has no data")
    index, total = struct.unpack(FRAGMENT_HEADER_FORMAT, payload[:FRAGMENT_HEADER_SIZE])
    if not 2 <= total <= MAX_FRAGMENTS:
        raise ProtocolError(f"Total_Fragments must be 2..{MAX_FRAGMENTS}")
    if index >= total:
        raise ProtocolError("Fragment_Index must be < Total_Fragments")
    data = payload[FRAGMENT_HEADER_SIZE:]
    if len(data) > MAX_FRAGMENT_DATA:
        raise ProtocolError("fragment data longer than 490 bytes")
    if index < total - 1 and len(data) != MAX_FRAGMENT_DATA:
        raise ProtocolError("only the last fragment may be shorter than 490 bytes")
    return index, total, data


def dispatch_datagrams(task_id, worker_id, attempt_num, dispatch_payload):
    """Encode a TASK_DISPATCH, fragmenting into TASK_DISPATCH_FRAG when needed."""
    if len(dispatch_payload) <= MAX_PAYLOAD_SIZE:
        return [encode_packet(TASK_DISPATCH, task_id, worker_id, attempt_num, dispatch_payload)]
    return [encode_packet(TASK_DISPATCH_FRAG, task_id, worker_id, attempt_num, fragment)
            for fragment in fragment_payload(dispatch_payload)]


class Reassembler:
    """Rebuilds fragmented payloads, keyed by (Task_ID, Attempt_Num).
    Duplicate fragments are ignored; a retransmitted set fills the gaps;
    unfinished buffers expire after FRAGMENT_TIMEOUT_MS."""

    def __init__(self, timeout_ms=FRAGMENT_TIMEOUT_MS):
        self.timeout = timeout_ms / 1000.0
        self.buffers = {}   # key -> {"total": n, "parts": {index: data}, "started": t}
        self.duplicates = 0
        self.expired = 0

    def add(self, key, index, total, data, now=None):
        now = time.monotonic() if now is None else now
        self.expire(now)
        buf = self.buffers.get(key)
        if buf is None or buf["total"] != total:
            buf = {"total": total, "parts": {}, "started": now}
            self.buffers[key] = buf
        if index in buf["parts"]:
            self.duplicates += 1
            return None
        buf["parts"][index] = data
        if len(buf["parts"]) < total:
            return None
        del self.buffers[key]
        return b"".join(buf["parts"][i] for i in range(total))

    def discard(self, key):
        self.buffers.pop(key, None)

    def expire(self, now):
        for key in [k for k, b in self.buffers.items() if now - b["started"] > self.timeout]:
            del self.buffers[key]
            self.expired += 1


# ------------------------------------------------------------- results ---
def pack_task_result(values):
    values = sorted(set(values))
    if len(values) > MAX_RESULT_VALUES:
        raise ProtocolError(f"at most {MAX_RESULT_VALUES} result values")
    return struct.pack(RESULT_FIXED_FORMAT, len(values)) + b"".join(struct.pack("!I", v) for v in values)


def unpack_task_result(payload):
    """Returns the list of matching values (empty list = no match in the range)."""
    if len(payload) < RESULT_FIXED_SIZE:
        raise ProtocolError("TASK_RESULT payload too short")
    (count,) = struct.unpack(RESULT_FIXED_FORMAT, payload[:RESULT_FIXED_SIZE])
    if count > MAX_RESULT_VALUES:
        raise ProtocolError("match_count too large")
    if len(payload) != RESULT_FIXED_SIZE + 4 * count:
        raise ProtocolError("TASK_RESULT length does not match match_count")
    values = list(struct.unpack(f"!{count}I", payload[RESULT_FIXED_SIZE:])) if count else []
    if len(set(values)) != len(values):
        raise ProtocolError("duplicate values in TASK_RESULT")
    return values


def pack_ack_result(task_id, attempt_num):
    return struct.pack(ACK_RESULT_FORMAT, task_id, attempt_num)


def unpack_ack_result(payload):
    _check_size(payload, ACK_RESULT_SIZE, "ACK_RESULT")
    return struct.unpack(ACK_RESULT_FORMAT, payload)


# ---------------------------------------------------------- timer rules ---
def adaptive_task_timeout(mean_rtt_ms):
    """T_task = max(200 ms, 2 x mean_heartbeat_RTT), capped at 5000 ms."""
    if not mean_rtt_ms or mean_rtt_ms < 0:
        return T_TASK_MIN_MS
    return int(min(T_TASK_MAX_MS, max(T_TASK_MIN_MS, 2 * mean_rtt_ms)))


# -------------------------------------------------------- socket helper ---
def configure_udp_socket(sock):
    """Windows only: stop recvfrom() raising ConnectionResetError after a send
    to a closed port (e.g. a crashed worker). Harmless no-op on Linux."""
    flag = getattr(socket, "SIO_UDP_CONNRESET", None)
    if flag is not None:
        try:
            sock.ioctl(flag, False)
        except (OSError, ValueError):
            pass
    return sock


# --------------------------------------------------------- packet logging ---
class PacketLogger:
    """Writes one CSV row per datagram sent (TX) or received (RX).
    time_epoch_ms is wall-clock time, so logs of different processes line up."""

    FIELDS = ["time_epoch_ms", "role", "direction", "peer", "msg_type", "task_id",
              "worker_id", "attempt", "payload_len", "datagram_len", "note"]

    def __init__(self, path, role):
        self.role = role
        self.lock = threading.Lock()
        self.handle = open(path, "w", newline="", encoding="utf-8", buffering=1) if path else None
        self.writer = csv.writer(self.handle) if self.handle else None
        if self.writer:
            self.writer.writerow(self.FIELDS)

    def log(self, direction, peer, datagram, note=""):
        if self.writer is None:
            return
        header = peek_header(datagram)
        if header is None:
            fields = ["?", "", "", "", ""]
        else:
            _, _, mtype, task_id, worker_id, attempt, plen, _ = header
            fields = [MESSAGE_NAMES.get(mtype, f"0x{mtype:02X}"), task_id, worker_id, attempt, plen]
        row = [f"{time.time() * 1000:.3f}", self.role, direction,
               f"{peer[0]}:{peer[1]}" if peer else "", *fields, len(datagram), note]
        with self.lock:
            self.writer.writerow(row)

    def close(self):
        if self.handle:
            with self.lock:
                self.handle.close()
                self.handle = None
                self.writer = None
