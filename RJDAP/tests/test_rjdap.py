"""RJDAP unit tests (38 tests).
  Part 1: wire format, payloads, fragmentation, timeout formula.
  Part 2: server reliability rules. The test plays the worker: it builds packets and
          calls the server handlers directly with a fake clock, so timeouts are instant.
Run from RJDAP/:   python -m unittest tests.test_rjdap -v
"""
import hashlib
import os
import socket
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from rjdap import protocol as p  # noqa: E402
from rjdap.protocol import Packet  # noqa: E402
import server as srv  # noqa: E402

srv.RJDAPServer.log = staticmethod(lambda message: None)   # keep the test output clean


def h(n):
    return hashlib.sha256(str(n).encode()).digest()


class HeaderTests(unittest.TestCase):
    def test_header_is_18_bytes(self):
        self.assertEqual(p.HEADER_SIZE, 18)

    def test_round_trip(self):
        raw = p.encode_packet(p.TASK_RESULT, task_id=7, worker_id=3, attempt_num=2,
                              payload=p.pack_task_result([42]))
        packet = p.decode_packet(raw)
        self.assertEqual((packet.message_type, packet.task_id, packet.worker_id, packet.attempt_num),
                         (p.TASK_RESULT, 7, 3, 2))
        self.assertEqual(p.unpack_task_result(packet.payload), [42])

    def test_big_endian_layout(self):
        raw = p.encode_packet(p.WORKER_JOIN)
        self.assertEqual(raw[:2], b"\x52\x4A")    # "RJ"
        self.assertEqual(raw[2], p.VERSION)
        self.assertEqual(raw[3], p.WORKER_JOIN)

    def test_corrupted_payload_is_rejected(self):
        raw = bytearray(p.encode_packet(p.TASK_RESULT, 1, 1, 1, p.pack_task_result([5])))
        raw[-1] ^= 0x01
        with self.assertRaisesRegex(p.ProtocolError, "CRC32"):
            p.decode_packet(bytes(raw))

    def test_wrong_protocol_id(self):
        with self.assertRaises(p.ProtocolError):
            p.decode_packet(b"\x00\x00" + p.encode_packet(p.WORKER_JOIN)[2:])

    def test_old_version_rejected(self):
        raw = bytearray(p.encode_packet(p.WORKER_JOIN))
        raw[2] = 1
        with self.assertRaisesRegex(p.ProtocolError, "Version"):
            p.decode_packet(bytes(raw))

    def test_truncated_datagram(self):
        with self.assertRaises(p.ProtocolError):
            p.decode_packet(b"\x52\x4A\x02")

    def test_length_mismatch(self):
        raw = p.encode_packet(p.TASK_RESULT, 1, 1, 1, p.pack_task_result([]))
        with self.assertRaisesRegex(p.ProtocolError, "Payload_Length"):
            p.decode_packet(raw + b"\x00")

    def test_unknown_message_type(self):
        header = struct.pack(p.HEADER_FORMAT, p.PROTOCOL_ID, p.VERSION, 0x7F, 0, 0, 0, 0, 0)
        with self.assertRaisesRegex(p.ProtocolError, "Message_Type"):
            p.decode_packet(header)

    def test_reserved_ids_in_task_messages(self):
        raw = p.encode_packet(p.TASK_RESULT, task_id=0, worker_id=1, attempt_num=1,
                              payload=p.pack_task_result([]))
        with self.assertRaisesRegex(p.ProtocolError, "reserved"):
            p.decode_packet(raw)

    def test_payload_limit(self):
        with self.assertRaises(p.ProtocolError):
            p.encode_packet(p.TASK_RESULT, 1, 1, 1, b"x" * (p.MAX_PAYLOAD_SIZE + 1))


class PayloadTests(unittest.TestCase):
    def test_fixed_sizes(self):
        self.assertEqual(p.JOIN_ACCEPT_SIZE, 4)
        self.assertEqual(p.HEARTBEAT_SIZE, 16)
        self.assertEqual(p.HEARTBEAT_ACK_SIZE, 10)
        self.assertEqual(p.DISPATCH_FIXED_SIZE, 10)
        self.assertEqual(p.ACK_RESULT_SIZE, 6)
        self.assertEqual(p.MAX_FRAGMENT_DATA, 490)

    def test_dispatch_round_trip(self):
        targets = [h(1), h(2), h(3)]
        payload = p.pack_task_dispatch(1, 100, targets)
        self.assertEqual(len(payload), 10 + 3 * 32)
        self.assertEqual(p.unpack_task_dispatch(payload), (1, 100, targets))

    def test_dispatch_rejects_bad_count(self):
        payload = p.pack_task_dispatch(1, 100, [h(1)])
        with self.assertRaises(p.ProtocolError):
            p.unpack_task_dispatch(payload[:-1])

    def test_result_round_trip(self):
        self.assertEqual(p.unpack_task_result(p.pack_task_result([9, 3])), [3, 9])
        self.assertEqual(p.unpack_task_result(p.pack_task_result([])), [])

    def test_result_rejects_duplicates(self):
        with self.assertRaises(p.ProtocolError):
            p.unpack_task_result(struct.pack("!HII", 2, 5, 5))

    def test_heartbeat_round_trip(self):
        self.assertEqual(p.unpack_heartbeat(p.pack_heartbeat(123456, 37, 15, 2)), (123456, 37, 15, 2))

    def test_heartbeat_ack_round_trip(self):
        self.assertEqual(p.unpack_heartbeat_ack(p.pack_heartbeat_ack(99, 300)), (99, 300))


class FragmentationTests(unittest.TestCase):
    def dispatch(self, n_targets):
        return p.pack_task_dispatch(1, 1000, [h(i) for i in range(n_targets)])

    def test_small_dispatch_is_not_fragmented(self):
        datagrams = p.dispatch_datagrams(5, 1, 1, self.dispatch(1))
        self.assertEqual(len(datagrams), 1)
        self.assertEqual(p.decode_packet(datagrams[0]).message_type, p.TASK_DISPATCH)

    def test_16_targets_need_two_fragments(self):
        payload = self.dispatch(16)
        self.assertEqual(len(payload), 522)                  # > 494-byte payload limit
        datagrams = p.dispatch_datagrams(5, 1, 1, payload)
        self.assertEqual(len(datagrams), 2)
        for d in datagrams:
            self.assertLessEqual(len(d), p.MAX_DATAGRAM_SIZE)
            self.assertEqual(p.decode_packet(d).message_type, p.TASK_DISPATCH_FRAG)

    def test_reassembly_out_of_order_with_duplicates(self):
        payload = self.dispatch(40)                           # 1290 bytes -> 3 fragments
        frags = [p.unpack_fragment(f) for f in p.fragment_payload(payload)]
        self.assertEqual(len(frags), 3)
        r = p.Reassembler()
        key = (5, 1)
        self.assertIsNone(r.add(key, *frags[2]))
        self.assertIsNone(r.add(key, *frags[0]))
        self.assertIsNone(r.add(key, *frags[0]))              # duplicate
        self.assertEqual(r.duplicates, 1)
        self.assertEqual(r.add(key, *frags[1]), payload)

    def test_lost_fragment_filled_by_retransmission(self):
        payload = self.dispatch(40)
        frags = [p.unpack_fragment(f) for f in p.fragment_payload(payload)]
        r = p.Reassembler()
        r.add((5, 1), *frags[0])                              # fragment 1 lost, 2 arrives
        r.add((5, 1), *frags[2])
        # server retransmits the whole set; only the missing piece is new
        self.assertIsNone(r.add((5, 1), *frags[0]))
        self.assertEqual(r.add((5, 1), *frags[1]), payload)

    def test_attempts_are_kept_apart(self):
        payload = self.dispatch(16)
        frags = [p.unpack_fragment(f) for f in p.fragment_payload(payload)]
        r = p.Reassembler()
        self.assertIsNone(r.add((5, 1), *frags[0]))
        self.assertIsNone(r.add((5, 2), *frags[1]))           # different attempt: not mixed

    def test_incomplete_buffer_expires(self):
        frags = [p.unpack_fragment(f) for f in p.fragment_payload(self.dispatch(16))]
        r = p.Reassembler(timeout_ms=100)
        r.add((5, 1), *frags[0], now=0.0)
        r.expire(now=1.0)
        self.assertEqual(r.expired, 1)
        self.assertEqual(r.buffers, {})

    def test_invalid_fragments(self):
        with self.assertRaises(p.ProtocolError):
            p.unpack_fragment(struct.pack("!HH", 2, 2) + b"x")      # index >= total
        with self.assertRaises(p.ProtocolError):
            p.unpack_fragment(struct.pack("!HH", 0, 1) + b"x")      # total must be >= 2
        with self.assertRaises(p.ProtocolError):
            p.unpack_fragment(struct.pack("!HH", 0, 2) + b"x" * 10)  # non-last must be full


class AdaptiveTimeoutTests(unittest.TestCase):
    def test_formula(self):
        self.assertEqual(p.adaptive_task_timeout(0), 200)
        self.assertEqual(p.adaptive_task_timeout(50), 200)
        self.assertEqual(p.adaptive_task_timeout(150), 300)
        self.assertEqual(p.adaptive_task_timeout(10000), p.T_TASK_MAX_MS)


# ===================================================== server logic ===
class FakeWorker:
    """A real UDP socket so the server has an address to send ACKs to."""
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.5)
        self.address = self.sock.getsockname()

    def receive(self):
        return p.decode_packet(self.sock.recvfrom(2048)[0])

    def receive_type(self, message_type):
        while True:
            packet = self.receive()
            if packet.message_type == message_type:
                return packet

    def close(self):
        self.sock.close()


class ServerLogicTests(unittest.TestCase):
    def setUp(self):
        self.server = srv.RJDAPServer("127.0.0.1", 0, task_count=5, range_size=10,
                                      targets=[42], max_workers=2, linger_seconds=0)
        self.fakes = []
        self.now = 1000.0

    def tearDown(self):
        self.server.sock.close()
        for fake in self.fakes:
            fake.close()

    # helpers
    def join(self):
        fake = FakeWorker()
        self.fakes.append(fake)
        self.server.handle_join(Packet(p.WORKER_JOIN, 0, 0, 0, b""), fake.address, self.now)
        return fake, self.server.workers_by_address[fake.address]

    def result(self, fake, worker, task_id, attempt, values=()):
        packet = Packet(p.TASK_RESULT, task_id, worker.worker_id, attempt,
                        p.pack_task_result(list(values)))
        self.server.handle_result(packet, fake.address, self.now)

    # tests
    def test_join_assigns_ids(self):
        fake1, w1 = self.join()
        fake2, w2 = self.join()
        self.assertEqual((w1.worker_id, w2.worker_id), (1, 2))
        accept = fake1.receive_type(p.JOIN_ACCEPT)
        self.assertEqual(p.unpack_join_accept(accept.payload), (1, 200))

    def test_duplicate_result_recorded_once_but_acked_twice(self):
        fake, worker = self.join()
        self.server.dispatch_pending(self.now)
        task_id = worker.busy_task
        self.result(fake, worker, task_id, 1)
        self.result(fake, worker, task_id, 1)          # e.g. our first ACK was lost
        self.assertEqual(self.server.completed, 1)
        self.assertEqual(self.server.metrics["duplicate_results_dropped"], 1)
        fake.receive_type(p.ACK_RESULT)
        fake.receive_type(p.ACK_RESULT)                 # both got an ACK

    def test_stale_attempt_is_acked_but_not_recorded(self):
        fake1, w1 = self.join()
        fake2, w2 = self.join()
        self.server.dispatch_pending(self.now)
        task_id = w1.busy_task
        w1.last_heartbeat = self.now - 2.0              # w1 silent > T_worker
        w2.last_heartbeat = self.now
        self.server.check_timeouts(self.now)
        self.assertFalse(w1.alive)
        w2.busy_task = 0                                 # let w2 take the reassigned task
        self.server.dispatch_pending(self.now)
        task = self.server.tasks[task_id]
        self.assertEqual((task.worker_id, task.attempt_num), (w2.worker_id, 2))

        self.result(fake1, w1, task_id, 1)               # late answer from attempt 1
        self.assertEqual(self.server.metrics["stale_results_dropped"], 1)
        self.assertNotEqual(task.state, srv.COMPLETED)

        self.result(fake2, w2, task_id, 2)               # current attempt wins
        self.assertEqual(task.state, srv.COMPLETED)

    def test_dispatch_retransmitted_then_reassigned(self):
        fake, worker = self.join()
        worker.last_heartbeat = 10 ** 9                  # keep it "alive"
        self.server.dispatch_pending(self.now)
        task = self.server.tasks[worker.busy_task]
        for retry in range(1, p.MAX_DISPATCH_RETRIES + 1):
            self.now += 0.25                             # > T_task (200 ms)
            self.server.check_timeouts(self.now)
            self.assertEqual(task.dispatch_retries, retry)
        self.now += 0.25
        self.server.check_timeouts(self.now)
        self.assertEqual(task.state, srv.REASSIGNMENT_PENDING)
        self.assertEqual(self.server.metrics["dispatch_retransmissions"], 3)
        self.assertEqual(self.server.metrics["reassignments"], 1)

    def test_confirmed_task_is_not_retransmitted(self):
        fake, worker = self.join()
        worker.last_heartbeat = 10 ** 9
        self.server.dispatch_pending(self.now)
        task = self.server.tasks[worker.busy_task]
        heartbeat = Packet(p.HEARTBEAT, 0, worker.worker_id, 0,
                           p.pack_heartbeat(1, 0, task.task_id, task.attempt_num))
        self.server.handle_heartbeat(heartbeat, fake.address, self.now)
        worker.last_heartbeat = 10 ** 9
        self.assertTrue(task.confirmed)
        self.now += 5.0                                  # long computation
        self.server.check_timeouts(self.now)
        self.assertEqual(task.state, srv.ASSIGNED)
        self.assertEqual(self.server.metrics["dispatch_retransmissions"], 0)

    def test_heartbeat_rtt_sets_adaptive_timeout_and_is_acked(self):
        fake, worker = self.join()
        heartbeat = Packet(p.HEARTBEAT, 0, worker.worker_id, 0, p.pack_heartbeat(777, 150, 0, 0))
        self.server.handle_heartbeat(heartbeat, fake.address, self.now)
        self.assertEqual(worker.task_timeout_ms, 300)
        ack = fake.receive_type(p.HEARTBEAT_ACK)
        self.assertEqual(p.unpack_heartbeat_ack(ack.payload), (777, 300))

    def test_fixed_timeout_mode_ignores_rtt(self):
        self.server.adaptive = False
        fake, worker = self.join()
        heartbeat = Packet(p.HEARTBEAT, 0, worker.worker_id, 0, p.pack_heartbeat(1, 150, 0, 0))
        self.server.handle_heartbeat(heartbeat, fake.address, self.now)
        self.assertEqual(worker.task_timeout_ms, 200)

    def test_dead_worker_frees_capacity(self):
        _, w1 = self.join()
        self.join()
        extra = FakeWorker()
        self.fakes.append(extra)
        self.server.handle_join(Packet(p.WORKER_JOIN, 0, 0, 0, b""), extra.address, self.now)
        self.assertNotIn(extra.address, self.server.workers_by_address)   # full
        w1.alive = False                                                  # w1 crashed
        self.server.handle_join(Packet(p.WORKER_JOIN, 0, 0, 0, b""), extra.address, self.now)
        self.assertIn(extra.address, self.server.workers_by_address)      # slot reused

    def test_false_found_claim_is_rejected(self):
        fake, worker = self.join()
        self.server.dispatch_pending(self.now)
        task_id = worker.busy_task
        self.result(fake, worker, task_id, 1, values=[3])   # hash(3) is not a target
        self.assertEqual(self.server.metrics["invalid_results_rejected"], 1)
        self.assertEqual(self.server.tasks[task_id].state, srv.REASSIGNMENT_PENDING)

    def test_target_is_found_and_stored(self):
        fake, worker = self.join()
        task = self.server.tasks[5]                  # range [41, 50] contains 42
        self.server.pending.remove(5)
        self.server.assign(task, worker, self.now)
        self.result(fake, worker, 5, 1, values=[42])
        self.assertEqual(self.server.found_values, [42])
        self.assertTrue(self.server.report()["all_targets_found"])   # the only target is 42
        self.assertEqual(self.server.tasks[5].matches, [42])

    def test_reassigned_task_count_counts_second_worker(self):
        fake1, w1 = self.join()
        fake2, w2 = self.join()
        self.server.dispatch_pending(self.now)
        task_id = w1.busy_task
        w1.last_heartbeat = self.now - 2.0
        w2.last_heartbeat = self.now
        self.server.check_timeouts(self.now)
        w2.busy_task = 0
        self.server.dispatch_pending(self.now)
        self.assertEqual(self.server.tasks[task_id].workers_tried, [w1.worker_id, w2.worker_id])
        self.assertEqual(self.server.report()["reassigned_task_count"], 1)

    def test_fragmented_dispatch_is_sent(self):
        self.server.sock.close()
        self.server = srv.RJDAPServer("127.0.0.1", 0, task_count=5, range_size=10,
                                      targets=list(range(1, 17)), max_workers=2, linger_seconds=0)
        fake, worker = self.join()
        self.server.dispatch_pending(self.now)
        types = [fake.receive().message_type for _ in range(3)]     # JOIN_ACCEPT + 2 fragments
        self.assertEqual(types, [p.JOIN_ACCEPT, p.TASK_DISPATCH_FRAG, p.TASK_DISPATCH_FRAG])
        self.assertEqual(self.server.metrics["dispatch_datagrams_sent"], 2)


if __name__ == "__main__":
    unittest.main()
