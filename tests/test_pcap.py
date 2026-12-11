"""PCAP streaming import / MTU export tests (stdlib unittest, real server).

Covers the spec's pcap contract: microsecond big/little-endian magic handling,
Ethernet/IPv4/UDP validation with offsets, IPv4 fragmentation rules,
equal-byte overlap merge vs conflict, whole-file atomic rejection without
sequence consumption, completion-order commit, MTU export round-trips,
shared slots/hotfix/staging budget under slow concurrent streams, and
SIGKILL restart durability.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import threading
import time
import unittest
import urllib.error
import urllib.request

from app import pcap as P
from tests.harness import digest, post_json
from tests.support import Env, Server, free_port, wait_for


# ---------------------------------------------------------------- builders
def make_big_interleaved(blocks=36, payload_size=8000, mtu=300, seed=7):
    """A large interleaved capture: all first/middle fragments round-robin,
    final fragments in order, plus verbatim retransmissions."""
    payloads = []
    for i in range(blocks):
        marker = f"BLOCK-{seed}-{i:04d}-".encode()
        buf = bytearray()
        j = 0
        while len(buf) < payload_size:
            buf.extend(marker)
            buf.extend(f"{j:08x}".encode())
            j += 1
        payloads.append(bytes(buf[:payload_size]))

    per_dg = [
        P.fragment_udp_payload(pl, mtu, ip_id=1000 + i) for i, pl in enumerate(payloads)
    ]
    out = [P.pcap_global_header()]
    rec = 0

    def emit(frame):
        nonlocal rec
        out.append(P.pcap_record(frame, ts_sec=1700000000 + rec, ts_usec=0))
        rec += 1

    max_parts = max(len(fr) for fr in per_dg)
    # Interleave every fragment round across datagrams (skip missing).
    for part in range(max_parts):
        for i in range(blocks):
            if part < len(per_dg[i]):
                emit(per_dg[i][part])
        if part == 0:
            emit(per_dg[0][0])  # verbatim retransmission of first fragment
    emit(per_dg[blocks // 2][-1])  # retransmit one tail
    return b"".join(out), payloads


class PcapRawClient:
    """Minimal raw-socket PUT client for /api/pcap/import with pacing control."""

    def __init__(self, host, port, length, label="pcap-slow", path="/api/pcap/import"):
        self.sock = socket.create_connection((host, port), timeout=30)
        self.sock.sendall(
            (
                f"PUT {path} HTTP/1.1\r\nHost: {host}:{port}\r\n"
                f"X-Request-Label: {label}\r\n"
                f"Content-Type: application/vnd.tcpdump.pcap\r\n"
                f"Content-Length: {length}\r\n\r\n"
            ).encode()
        )
        self.sent = 0

    def send(self, data: bytes):
        self.sock.sendall(data)
        self.sent += len(data)

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def response(self, timeout=30):
        self.sock.settimeout(timeout)
        buf = b""
        while b"\r\n\r\n" not in buf:
            piece = self.sock.recv(65536)
            if not piece:
                raise RuntimeError("connection closed before response")
            buf += piece
        head, rest = buf.split(b"\r\n\r\n", 1)
        lines = head.decode().split("\r\n")
        status = int(lines[0].split()[1])
        headers = {}
        for line in lines[1:]:
            k, _, v = line.partition(":")
            headers[k.strip().lower()] = v.strip()
        need = int(headers.get("content-length", "0"))
        while len(rest) < need:
            piece = self.sock.recv(65536)
            if not piece:
                break
            rest += piece
        return status, json.loads(rest or b"{}")


def http_get(host, port, path, timeout=20):
    try:
        with urllib.request.urlopen(f"http://{host}:{port}{path}", timeout=timeout) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


def http_put(host, port, path, data, headers=None, timeout=30):
    req = urllib.request.Request(
        f"http://{host}:{port}{path}", data=data, method="PUT", headers=headers or {}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


# ---------------------------------------------------------------- library
class PcapLibraryTests(unittest.TestCase):
    def test_interleaved_sample_completion_order_and_dedup(self):
        raw = P.build_interleaved_sample()
        doc = P.parse_pcap_bytes(raw)
        self.assertEqual(len(doc.blocks), 4)
        self.assertEqual(doc.record_count, 15)
        self.assertGreaterEqual(doc.duplicate_fragments, 2)
        payloads = doc.payloads()
        for i, pl in enumerate(payloads):
            self.assertTrue(pl.startswith(f"GSB-PCAP-SAMPLE-BLOCK-{i:02d}-".encode()))

    def test_export_import_roundtrip_across_mtus_and_sizes(self):
        cases = [
            (b"", 68),
            (b"a", 68),
            (bytes(range(256)), 68),
            (b"x" * 250, 128),
            (b"y" * 1500, 1500),
            (b"z" * 65507, 65535),
            (b"w" * 4000, 96),
        ]
        payloads = [c[0] for c in cases]
        for payload, mtu in cases:
            exported = P.build_export_pcap([payload], mtu)
            doc = P.parse_pcap_bytes(exported)
            self.assertEqual(doc.payloads(), [payload], f"mtu={mtu} len={len(payload)}")
            plan_len, plan_recs = P.export_pcap_plan([len(payload)], mtu)
            self.assertEqual(plan_len, len(exported))
            self.assertEqual(plan_recs, doc.record_count)

    def test_both_endians_accepted_on_import(self):
        be = P.build_export_pcap([b"endian-check"], 1500, endian=">")
        le = P.build_export_pcap([b"endian-check"], 1500, endian="<")
        self.assertEqual(P.parse_pcap_bytes(be).payloads(), [b"endian-check"])
        self.assertEqual(P.parse_pcap_bytes(le).payloads(), [b"endian-check"])

    def test_feed_in_arbitrary_chunks(self):
        raw = P.build_interleaved_sample()
        want = P.parse_pcap_bytes(raw).payloads()
        for cut in (1, 7, 33, 4096):
            r = P.PcapReassembler()
            for i in range(0, len(raw), cut):
                r.feed(raw[i : i + cut])
            self.assertEqual(r.finish().payloads(), want, f"cut={cut}")

    def test_every_malformed_sample_has_expected_reason_and_offset(self):
        for name, (_title, expected) in P.MALFORMED_SAMPLES.items():
            raw = P.build_malformed_sample(name)
            with self.subTest(name=name):
                try:
                    P.parse_pcap_bytes(raw)
                except P.PcapError as exc:
                    self.assertEqual(exc.reason, expected, msg=str(exc))
                    self.assertIsInstance(exc.offset, int)
                    self.assertGreaterEqual(exc.offset, 0)
                    self.assertLess(exc.offset, len(raw) + 1)
                else:
                    self.fail(f"{name} was accepted")

    def test_bad_mtu_and_oversized_block_rejected_at_export(self):
        for mtu in (67, 65536, 0, -1, "1500"):
            with self.assertRaises(P.PcapError) as ctx:
                P.build_export_pcap([b"x"], mtu)  # type: ignore[arg-type]
            self.assertEqual(ctx.exception.reason, P.REASON_BAD_MTU)
        with self.assertRaises(P.PcapError) as ctx:
            P.build_export_pcap([b"a" * 65508], 1500)
        self.assertEqual(ctx.exception.reason, P.REASON_BLOCK_TOO_LARGE)

    def test_overlap_conflict_reports_conflicting_record_offset(self):
        raw = P.build_malformed_sample("overlap_conflict")
        with self.assertRaises(P.PcapError) as ctx:
            P.parse_pcap_bytes(raw)
        err = ctx.exception
        self.assertEqual(err.reason, P.REASON_OVERLAP_CONFLICT)
        # The conflicting replay is record #1, whose header starts at 24 +
        # the first record's 114-ish-byte framing; offset must point at a
        # real record boundary inside the file.
        self.assertEqual(err.record, 1)
        self.assertGreater(err.offset, 24)


# ---------------------------------------------------------------- HTTP API
class PcapHttpTestCase(unittest.TestCase):
    server_kwargs = {}

    def setUp(self):
        self.env = Env(self.__class__.__name__)
        self.server = self.env.server(**self.server_kwargs).start()
        self.host, self.port = "127.0.0.1", self.server.port

    def tearDown(self):
        try:
            self.server.stop()
        finally:
            self.env.cleanup()

    def status(self):
        return self.server.status()

    def pcap_put(self, data, path="/api/pcap/import", headers=None):
        h = {"Content-Type": "application/vnd.tcpdump.pcap"}
        h.update(headers or {})
        return http_put(self.host, self.port, path, data, h)

    def pcap_export(self, query):
        return http_get(self.host, self.port, "/api/pcap/export?" + query)

    def import_sample(self, name):
        code, raw, _ = http_get(self.host, self.port, f"/api/pcap/samples/{name}.pcap")
        self.assertEqual(code, 200)
        return self.pcap_put(raw)

    def test_samples_catalog_and_selftest(self):
        code, body, _ = http_get(self.host, self.port, "/api/pcap/samples")
        catalog = json.loads(body)["samples"]
        names = {s["name"] for s in catalog}
        self.assertIn("interleaved", names)
        self.assertIn("overlap_conflict", names)
        code, body, _ = http_get(self.host, self.port, "/api/pcap/selftest")
        st = json.loads(body)
        self.assertEqual(code, 200)
        self.assertTrue(st["ok"], [r for r in st["malformed"] if not r["ok"]])
        self.assertTrue(st["interleaved"]["ok"])

    def test_import_interleaved_assigns_consecutive_seqs_and_readback(self):
        raw = P.build_interleaved_sample()
        code, body, _ = self.pcap_put(raw, headers={"X-Request-Label": "inter"})
        self.assertEqual(code, 201, body)
        imp = json.loads(body)
        self.assertEqual(imp["count"], 4)
        self.assertEqual(imp["seqs"], [1, 2, 3, 4])
        self.assertEqual(imp["start_seq"], 1)
        self.assertEqual(len(imp["blocks"]), 4)
        want = P.parse_pcap_bytes(raw).payloads()
        for seq, payload in zip(imp["seqs"], want):
            code, data, _ = http_get(self.host, self.port, f"/api/chunks/{seq}")
            self.assertEqual(code, 200)
            self.assertEqual(data, payload)
        st = self.status()
        self.assertEqual(st["stored"]["count"], 4)
        self.assertEqual(st["stored"]["next_seq"], 5)
        self.assertTrue(st["idle"])

    def test_chunked_browser_style_pcap_import(self):
        import http.client

        raw = P.build_interleaved_sample()
        conn = http.client.HTTPConnection(self.host, self.port, timeout=15)
        conn.putrequest("PUT", "/api/pcap/import")
        conn.putheader("X-Request-Label", "chunked-pcap")
        conn.putheader("Transfer-Encoding", "chunked")
        conn.endheaders()
        cut = 997
        for off in range(0, len(raw), cut):
            part = raw[off : off + cut]
            conn.send(b"%x\r\n" % len(part) + part + b"\r\n")
        conn.send(b"0\r\n\r\n")
        resp = conn.getresponse()
        body = json.loads(resp.read())
        conn.close()
        self.assertEqual(resp.status, 201, body)
        self.assertEqual(body["seqs"], [1, 2, 3, 4])
        want = P.parse_pcap_bytes(raw).payloads()
        for seq, payload in zip(body["seqs"], want):
            code, data, _ = http_get(self.host, self.port, f"/api/chunks/{seq}")
            self.assertEqual(data, payload)

    def test_all_malformed_samples_rejected_with_offset_no_number(self):
        before = self.status()["stored"]["next_seq"]
        for name, (_title, expected) in P.MALFORMED_SAMPLES.items():
            code, body, _ = self.import_sample(name)
            j = json.loads(body)
            self.assertEqual(code, 422, f"{name}: {body[:200]}")
            self.assertEqual(j["reason"], expected, f"{name}: {j}")
            self.assertIsInstance(j["offset"], int)
            self.assertIn("offset=", j["error"])
        # Empty stream through the endpoint as well.
        code, body, _ = self.pcap_put(b"")
        j = json.loads(body)
        self.assertEqual(code, 422)
        self.assertEqual(j["reason"], P.REASON_EMPTY)
        after = self.status()
        self.assertEqual(after["stored"]["next_seq"], before)
        self.assertEqual(after["stored"]["count"], 0)
        self.assertTrue(after["idle"])
        # Process is alive and still serves a valid import; rejects consumed
        # no sequence numbers, so the four sample blocks take 1..4.
        code, body, _ = self.import_sample("interleaved")
        self.assertEqual(code, 201, body)
        self.assertEqual(json.loads(body)["seqs"], [1, 2, 3, 4])

    def test_export_roundtrip_and_reimport_block_identical(self):
        raw = P.build_interleaved_sample()
        code, body, _ = self.pcap_put(raw)
        self.assertEqual(code, 201)
        want = P.parse_pcap_bytes(raw).payloads()
        for mtu in (68, 128, 1500, 65535):
            code, exported, headers = self.pcap_export(f"start=1&end=4&mtu={mtu}")
            self.assertEqual(code, 200, exported[:200])
            self.assertEqual(headers.get("Content-Type"), "application/vnd.tcpdump.pcap")
            doc = P.parse_pcap_bytes(exported)
            self.assertEqual(doc.payloads(), want, f"mtu={mtu}")
        # Re-import the MTU-68 export: per-block bytes identical, new seqs.
        code, exported, _ = self.pcap_export("start=1&end=4&mtu=68")
        code, body, _ = self.pcap_put(exported)
        imp = json.loads(body)
        self.assertEqual(code, 201, body)
        self.assertEqual(imp["seqs"], [5, 6, 7, 8])
        for seq, payload in zip(imp["seqs"], want):
            _, data, _ = http_get(self.host, self.port, f"/api/chunks/{seq}")
            self.assertEqual(data, payload)

    def test_export_post_json(self):
        self.pcap_put(P.build_interleaved_sample())
        req = urllib.request.Request(
            f"http://{self.host}:{self.port}/api/pcap/export",
            data=json.dumps({"start": 1, "end": 4, "mtu": 256}).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as r:
            exported = r.read()
            self.assertEqual(r.status, 200)
        self.assertEqual(P.parse_pcap_bytes(exported).payloads(),
                         P.parse_pcap_bytes(P.build_interleaved_sample()).payloads())

    def test_export_validation_cases(self):
        self.pcap_put(P.build_interleaved_sample())
        cases = [
            ("start=1&end=9&mtu=1500", 400, P.REASON_MISSING_SEQ),
            ("start=1&end=4&mtu=67", 400, P.REASON_BAD_MTU),
            ("start=1&end=4&mtu=65536", 400, P.REASON_BAD_MTU),
            ("start=4&end=1&mtu=1500", 400, None),
            ("start=abc&end=4&mtu=1500", 400, P.REASON_BAD_MTU),
        ]
        for query, want_code, reason in cases:
            code, body, _ = self.pcap_export(query)
            self.assertEqual(code, want_code, query)
            if reason:
                self.assertEqual(json.loads(body)["reason"], reason, query)

    def test_export_rejects_block_over_65507(self):
        # Legacy raw chunk larger than a UDP payload can carry.
        import http.client

        big = b"Q" * 65508
        c = http.client.HTTPConnection(self.host, self.port, timeout=30)
        c.request(
            "PUT", "/api/chunks", body=big,
            headers={
                "X-Chunk-Length": str(len(big)),
                "X-Chunk-SHA256": digest(big),
                "X-Request-Label": "too-big",
            },
        )
        r = c.getresponse()
        self.assertEqual(r.status, 201, r.read())
        c.close()
        code, body, _ = self.pcap_export("start=1&end=1&mtu=1500")
        self.assertEqual(code, 422)
        self.assertEqual(json.loads(body)["reason"], P.REASON_BLOCK_TOO_LARGE)

    def test_import_accepts_alias_paths(self):
        raw = P.build_interleaved_sample()
        for path in ("/api/pcap/import", "/api/pcap", "/api/pcaps"):
            code, body, _ = self.pcap_put(raw, path=path)
            self.assertEqual(code, 201, (path, body[:200]))


# ---------------------------------------------------------------- concurrency
class PcapBudgetTests(unittest.TestCase):
    server_kwargs = {"slots": 4, "staging_limit": 65536}

    def setUp(self):
        self.env = Env(self.__class__.__name__)
        self.server = self.env.server(**self.server_kwargs).start()
        self.host, self.port = "127.0.0.1", self.server.port

    def tearDown(self):
        try:
            self.server.stop()
        finally:
            self.env.cleanup()

    def _drive_slow(self, client, data, chunk=8192, delay=0.01):
        def worker():
            for off in range(0, len(data), chunk):
                client.send(data[off : off + chunk])
                time.sleep(delay)
        t = threading.Thread(target=worker, daemon=True)
        t.start()
        return t

    def test_concurrent_slow_pcap_imports_share_memory_cap(self):
        raw1, want1 = make_big_interleaved(blocks=30, payload_size=6000, mtu=256, seed=1)
        raw2, want2 = make_big_interleaved(blocks=24, payload_size=7000, mtu=320, seed=2)
        c1 = PcapRawClient(self.host, self.port, len(raw1), label="slow-pcap-1")
        c2 = PcapRawClient(self.host, self.port, len(raw2), label="slow-pcap-2")
        t1 = self._drive_slow(c1, raw1)
        t2 = self._drive_slow(c2, raw2)

        max_mem = 0
        max_disk = 0
        saw_pcap = False
        deadline = time.time() + 20
        while time.time() < deadline and (t1.is_alive() or t2.is_alive()):
            st = self.server.status()
            max_mem = max(max_mem, st["staging"]["memory_bytes"])
            max_disk = max(max_disk, st["staging"]["spill_bytes"])
            if st["pcap_jobs"]:
                saw_pcap = True
            self.assertLessEqual(
                st["staging"]["memory_bytes"], 65536,
                f"memory ceiling violated: {st['staging']}",
            )
            time.sleep(0.02)
        t1.join(5)
        t2.join(5)
        self.assertTrue(saw_pcap)
        self.assertLessEqual(max_mem, 65536)
        # The captures are far larger than the ceiling; spilling must happen.
        tmp_files = os.listdir(os.path.join(self.env.volume, "tmp")) if os.path.isdir(
            os.path.join(self.env.volume, "tmp")
        ) else []
        self.assertTrue(max_disk > 0 or tmp_files, (max_disk, tmp_files))

        s1, b1 = c1.response(timeout=30)
        s2, b2 = c2.response(timeout=30)
        c1.close()
        c2.close()
        self.assertEqual(s1, 201, b1)
        self.assertEqual(s2, 201, b2)
        self.assertEqual(b1["count"], len(want1))
        self.assertEqual(b2["count"], len(want2))
        # Sequences are consecutive and globally ordered by commit completion.
        all_seqs = b1["seqs"] + b2["seqs"]
        self.assertEqual(sorted(all_seqs), list(range(1, len(all_seqs) + 1)))
        # Every reassembled block is byte-identical to the generated payload.
        for seq, payload in zip(b1["seqs"], want1):
            _, data, _ = http_get(self.host, self.port, f"/api/chunks/{seq}")
            self.assertEqual(data, payload)
        for seq, payload in zip(b2["seqs"], want2):
            _, data, _ = http_get(self.host, self.port, f"/api/chunks/{seq}")
            self.assertEqual(data, payload)
        wait_for(lambda: self.server.status()["idle"], timeout=10, message="quiescent")
        st = self.server.status()
        self.assertEqual(st["staging"]["memory_bytes"], 0)
        self.assertEqual(st["staging"]["spill_bytes"], 0)

    def test_lowering_limit_spills_inflight_pcap(self):
        raw, _want = make_big_interleaved(blocks=20, payload_size=9000, mtu=400, seed=3)
        client = PcapRawClient(self.host, self.port, len(raw), label="lower-me")
        # Send a substantial prefix so several incomplete groups are resident.
        prefix = raw[: min(len(raw), 120_000)]
        client.send(prefix)
        wait_for(lambda: any(
            j["label"] == "lower-me" and j["mem_bytes"] > 0
            for j in self.server.status()["pcap_jobs"]
        ), timeout=10, message="pcap holdings staged")
        code, body = post_json(self.host, self.port, "/api/staging", {"limit": 4096})
        self.assertEqual(code, 200, body)
        st = self.server.status()
        self.assertLessEqual(st["staging"]["memory_bytes"], 4096)
        self.assertGreater(st["staging"]["spill_bytes"], 0)
        # Drain the rest and finish successfully.
        client.send(raw[len(prefix) :])
        status, resp = client.response(timeout=30)
        client.close()
        self.assertEqual(status, 201, resp)
        wait_for(lambda: self.server.status()["idle"], timeout=10)


class PcapSlotAndHotfixTests(unittest.TestCase):
    server_kwargs = {"slots": 2, "staging_limit": 4 << 20}

    def setUp(self):
        self.env = Env(self.__class__.__name__)
        self.server = self.env.server(**self.server_kwargs).start()
        self.host, self.port = "127.0.0.1", self.server.port

    def tearDown(self):
        try:
            self.server.stop()
        finally:
            self.env.cleanup()

    def test_pcap_queues_behind_full_chunk_slots_and_shares_capacity(self):
        from tests.harness import RawUpload, digest, payload

        data = payload(100_000, 800)
        holds = []
        for i in range(2):
            up = RawUpload(self.host, self.port, len(data), digest(data), f"hold{i}")
            up.send_some(data, 200)
            holds.append(up)
        wait_for(lambda: self.server.status()["slots"]["used"] == 2, message="slots full")

        sample = P.build_interleaved_sample()
        pcap = PcapRawClient(self.host, self.port, len(sample), label="queued-pcap")
        wait_for(
            lambda: self.server.status()["slots"]["pcap_queued"] == 1,
            message="pcap queued",
        )
        queued = [j for j in self.server.status()["pcap_jobs"] if j["label"] == "queued-pcap"]
        self.assertEqual(len(queued), 1)
        self.assertEqual(queued[0]["state"], "queued")
        self.assertFalse(queued[0]["slot"])

        # Free both chunk slots; the queued pcap is admitted and completes.
        holds[0].close()
        holds[1].close()
        wait_for(
            lambda: any(j["label"] == "queued-pcap" for j in self.server.status()["pcap_jobs"]),
            message="pcap admitted",
        )
        pcap.send(sample)
        status, body = pcap.response(timeout=20)
        pcap.close()
        self.assertEqual(status, 201, body)
        self.assertEqual(body["seqs"], [1, 2, 3, 4])
        wait_for(lambda: self.server.status()["idle"], timeout=10)

    def test_hotfix_admits_pcap_without_slot_and_keeps_pid(self):
        pid = self.server.status()["pid"]
        code, body = post_json(self.host, self.port, "/api/hotfix", {"enabled": True})
        self.assertEqual(code, 200, body)
        raw, _ = make_big_interleaved(blocks=8, payload_size=4000, mtu=200, seed=9)
        client = PcapRawClient(self.host, self.port, len(raw), label="hotfix-pcap")
        client.send(raw[: 20_000])
        wait_for(
            lambda: any(j["label"] == "hotfix-pcap" for j in self.server.status()["pcap_jobs"]),
            message="hotfix pcap visible",
        )
        view = [j for j in self.server.status()["pcap_jobs"] if j["label"] == "hotfix-pcap"][0]
        self.assertFalse(view["slot"])
        self.assertEqual(self.server.status()["pid"], pid)
        client.send(raw[20_000:])
        status, resp = client.response(timeout=30)
        client.close()
        self.assertEqual(status, 201, resp)
        self.assertEqual(resp["count"], 8)


# ---------------------------------------------------------------- persistence
class PcapPersistenceTests(unittest.TestCase):
    def setUp(self):
        self.env = Env(self.__class__.__name__)
        self.port = free_port()
        self.server = Server(self.env.volume, self.port, slots=4, staging_limit=1 << 20)
        self.server.start()
        self.host = "127.0.0.1"

    def tearDown(self):
        try:
            self.server.stop()
        finally:
            self.env.cleanup()

    def test_kill_restart_keeps_receipted_pcap_blocks_only(self):
        sample = P.build_interleaved_sample()
        code, body, _ = http_put(self.host, self.port, "/api/pcap/import", sample,
                                 {"Content-Type": "application/vnd.tcpdump.pcap"})
        self.assertEqual(code, 201, body)
        imp = json.loads(body)
        want = P.parse_pcap_bytes(sample).payloads()
        self.assertEqual(imp["seqs"], [1, 2, 3, 4])

        # A large slow pcap is in flight (never receipted) when SIGKILL lands.
        big, _ = make_big_interleaved(blocks=20, payload_size=5000, mtu=256, seed=11)
        slow = PcapRawClient(self.host, self.port, len(big), label="inflight-pcap")
        slow.send(big[: 30_000])
        wait_for(lambda: self.server.status()["pcap_jobs"], message="inflight pcap")
        self.server.kill()
        slow.close()

        self.server = Server(self.env.volume, self.port, slots=4, staging_limit=1 << 20)
        self.server.start()
        st = self.server.status()
        self.assertEqual(st["stored"]["count"], 4)
        self.assertEqual(st["stored"]["last_seq"], 4)
        self.assertEqual(st["staging"]["memory_bytes"], 0)
        self.assertTrue(st["idle"])
        self.assertEqual(os.listdir(os.path.join(self.env.volume, "tmp")), [])
        for seq, payload in zip(imp["seqs"], want):
            _, data, _ = http_get(self.host, self.port, f"/api/chunks/{seq}")
            self.assertEqual(data, payload)

        # Sequence continues; a fresh pcap import gets 5..8.
        code, body, _ = http_put(self.host, self.port, "/api/pcap/import", sample,
                                 {"Content-Type": "application/vnd.tcpdump.pcap"})
        self.assertEqual(code, 201, body)
        self.assertEqual(json.loads(body)["seqs"], [5, 6, 7, 8])


# ---------------------------------------------------------------- web shell
class PcapUiTests(unittest.TestCase):
    def setUp(self):
        self.env = Env(self.__class__.__name__)
        self.server = self.env.server().start()
        self.host, self.port = "127.0.0.1", self.server.port

    def tearDown(self):
        try:
            self.server.stop()
        finally:
            self.env.cleanup()

    def test_index_and_assets_reference_pcap_console(self):
        code, html, _ = http_get(self.host, self.port, "/")
        self.assertEqual(code, 200)
        text = html.decode()
        for marker in ("pcap-file", "pcap-export", "pcap-samples", "pcap-jobs"):
            self.assertIn(marker, text, marker)
        code, js, _ = http_get(self.host, self.port, "/app.js")
        self.assertEqual(code, 200)
        self.assertIn("/api/pcap/import", js.decode())
        self.assertIn("/api/pcap/export", js.decode())
        code, css, _ = http_get(self.host, self.port, "/style.css")
        self.assertEqual(code, 200)


if __name__ == "__main__":
    unittest.main()
