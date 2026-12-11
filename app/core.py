"""Upload admission, legacy batch commits and the online hotfix.

Two modes share one process and one persistent volume.

*Legacy (default)* -- a connection takes one of a fixed number of write slots
and joins the current batch.  The batch publishes all of its chunks at once,
and only after every member has finished.  A slow stream that stops sending
therefore holds back every fast chunk in the same batch: those requests stay
open without a receipt.  Once every slot is taken, new connections wait in a
FIFO queue.

*Hotfix* -- switched on without restarting and without dropping a stream.  A
verified chunk is published on its own as soon as it is complete, so fast
requests stuck behind a slow batch land on the volume and receive a sequence
number immediately.  Slow streams keep their sockets and buffered bytes; when
they finally finish and verify they are appended behind the fast chunks.
Disconnects and digest/length mismatches are discarded and never take a
number.

Received-but-uncommitted payload lives in RAM up to a configurable global
budget; anything beyond it is spilled to ``tmp/`` inside the volume.  A set of
slow streams larger than the budget therefore neither blocks a fast writer
nor makes a legitimate upload fail, and the in-RAM staging number never
exceeds the configured limit.
"""

from __future__ import annotations

import collections
import hashlib
import os
import select
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from . import model, pcap
from .store import StagedChunk, Volume

READ_CHUNK = 256 * 1024


class UploadRejected(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class Stream:
    id: int
    label: str
    declared_total: int
    sha_expected: str
    started_at: float
    last_activity: float
    state: str = "queued"  # queued|streaming|waiting|ready|done|rejected|aborted|failed
    received: int = 0
    batch_id: int = 0
    slot: bool = False
    queue_since: float = 0.0
    ready_at: float = 0.0
    terminal_at: float = 0.0
    mem_bytes: int = 0
    spool_bytes: int = 0
    spool_path: Optional[str] = None
    spool_fh: object = None
    buffer: List[bytes] = field(default_factory=list)
    hasher: "hashlib._Hash" = field(default_factory=hashlib.sha256)
    error: str = ""
    seq: int = -1
    probe: bool = False
    future: model.Future = field(default_factory=lambda: model.Future(key=""))

    @staticmethod
    def terminal_state(state: str) -> bool:
        return state in ("done", "rejected", "aborted", "failed")

    def is_terminal(self) -> bool:
        return Stream.terminal_state(self.state)


@dataclass
class Batch:
    id: int
    created_at: float
    state: str = "open"  # open | committing | closed
    members: List[Stream] = field(default_factory=list)


@dataclass
class PcapJob:
    """One streaming .pcap import.

    A pcap import is one admission participant (it takes one shared write slot
    exactly like a chunk upload) but its outcome is a whole atomic commit of the
    reassembled UDP payloads in completion order.  Its held fragment/block bytes
    are charged to the same process-wide staging budget as chunk streams.
    """

    id: int
    label: str
    total: int
    started_at: float
    last_activity: float
    state: str = "queued"  # queued|streaming|committing|done|rejected|aborted|failed
    slot: bool = False
    queue_since: float = 0.0
    terminal_at: float = 0.0
    received: int = 0
    records: int = 0
    packets: int = 0
    groups: int = 0
    incomplete: int = 0
    blocks: int = 0
    mem_bytes: int = 0
    disk_bytes: int = 0
    error: str = ""
    reason: str = ""
    code: int = 422
    offset: int = 0
    byte_offset: int = -1
    record: int = -1
    detail: Dict = field(default_factory=dict)
    reassembler: Optional["pcap.PcapReassembler"] = None
    budget: Optional["_PcapBudget"] = None
    doc: Optional["pcap.PcapDocument"] = None
    seqs: List[int] = field(default_factory=list)
    start_seq: int = -1
    future: model.Future = field(default_factory=lambda: model.Future(key=""))

    @staticmethod
    def terminal_state(state: str) -> bool:
        return state in ("done", "rejected", "aborted", "failed")

    def is_terminal(self) -> bool:
        return PcapJob.terminal_state(self.state)


class _PcapBudget:
    """Bridge between :class:`pcap.PcapReassembler` holdings and the global
    staging ceiling / counters shared with legacy chunk streams."""

    def __init__(self, service: "ArchiveService", job: PcapJob):
        self.service = service
        self.job = job

    def charge(self, n: int) -> str:
        with self.service.cv:
            if self.service.staging_mem + n <= self.service.staging_limit:
                self.service.staging_mem += n
                self.job.mem_bytes += n
                if self.service.staging_mem > self.service.peak_staging_mem:
                    self.service.peak_staging_mem = self.service.staging_mem
                return "mem"
            self.service.staging_disk += n
            self.job.disk_bytes += n
            return "disk"

    def release(self, n: int, where: str) -> None:
        with self.service.cv:
            if where == "mem":
                self.service.staging_mem = max(0, self.service.staging_mem - n)
                self.job.mem_bytes = max(0, self.job.mem_bytes - n)
            else:
                self.service.staging_disk = max(0, self.service.staging_disk - n)
                self.job.disk_bytes = max(0, self.job.disk_bytes - n)

    def move_to_disk(self, n: int) -> None:
        """Move ``n`` already-RAM-charged bytes to disk accounting."""
        with self.service.cv:
            self.service.staging_mem = max(0, self.service.staging_mem - n)
            self.job.mem_bytes = max(0, self.job.mem_bytes - n)
            self.service.staging_disk += n
            self.job.disk_bytes += n


class ArchiveService:
    def __init__(self, volume_root: str, slots: int = 4, staging_limit: int = 8 << 20):
        self.volume = Volume(volume_root)
        self.lock = threading.RLock()
        self.cv = threading.Condition(self.lock)
        self.slot_capacity = max(1, slots)
        self.staging_limit = max(1, staging_limit)
        self.staging_mem = 0
        self.staging_disk = 0
        self.peak_staging_mem = 0
        self.slots_used = 0
        self.hotfix_enabled = False

        self._next_stream_id = 1
        self._next_batch_id = 1
        self._streams: Dict[int, Stream] = {}
        self._queued: "collections.OrderedDict[int, Stream]" = collections.OrderedDict()
        self._batch: Optional[Batch] = None
        self._batches: Dict[int, Batch] = {}
        self._committing = 0
        self._stopping = False

        # PCAP imports share slots, hotfix admission and the staging budget.
        self._next_pcap_id = 1
        self._pcap_jobs: Dict[int, PcapJob] = {}
        self._pcap_queued: "collections.OrderedDict[int, PcapJob]" = collections.OrderedDict()
        self._pcap_imports_total = 0
        self._pcap_blocks_total = 0

    # ============================================================== intake
    def create_stream(
        self,
        label: str,
        declared_total: int,
        sha_expected: str,
    ) -> Stream:
        if declared_total < 0:
            raise UploadRejected(400, "declared length must be non-negative")
        if not _looks_like_sha256(sha_expected):
            raise UploadRejected(400, "sha256 must be 64 hexadecimal characters")
        now = time.time()
        with self.cv:
            sid = self._next_stream_id
            self._next_stream_id += 1
            stream = Stream(
                id=sid,
                label=label or f"req-{sid}",
                declared_total=declared_total,
                sha_expected=sha_expected.lower(),
                started_at=now,
                last_activity=now,
                state="queued",
                queue_since=now,
            )
            stream.future.key = str(sid)
            self._streams[sid] = stream
            self._queued[sid] = stream
            self._admit_locked()
            self.cv.notify_all()
            return stream

    def open_stream(
        self,
        label: str,
        declared_total: int,
        sha_expected: str,
        peer: Optional[socket.socket] = None,
        cancel: Optional[threading.Event] = None,
    ) -> Stream:
        stream = self.create_stream(label, declared_total, sha_expected)
        self.wait_admitted(stream, peer, cancel)
        return stream

    def wait_admitted(
        self,
        stream: Stream,
        peer: Optional[socket.socket] = None,
        cancel: Optional[threading.Event] = None,
    ) -> None:
        """Block until the stream owns a legacy slot (or hotfix admits it)."""
        while True:
            with self.cv:
                if stream.is_terminal():
                    raise UploadRejected(499, stream.error or "stream finished")
                if stream.state != "queued":
                    # Admitted concurrently with a detected disconnect: give
                    # the slot back and tell the caller the client is gone.
                    if cancel is not None and cancel.is_set():
                        self.abort_locked(stream, "client disconnected before upload")
                        raise UploadRejected(499, "client disconnected before upload")
                    return
                if self._stopping:
                    raise UploadRejected(503, "service stopping")
                if cancel is not None and cancel.is_set():
                    self.abort_locked(stream, "client disconnected while queued")
                    raise UploadRejected(499, "client disconnected while queued")
                self.cv.wait(0.05)
            if peer is not None and _peer_gone(peer):
                with self.cv:
                    self.abort_locked(stream, "client disconnected while queued")
                raise UploadRejected(499, "client disconnected while queued")

    def probe_stream(
        self, label: str, declared_total: int, sha_expected: str
    ) -> Stream:
        """A stream that skips admission (read-only diagnostics)."""
        with self.cv:
            sid = self._next_stream_id
            self._next_stream_id += 1
            now = time.time()
            stream = Stream(
                id=sid,
                label=label,
                declared_total=declared_total,
                sha_expected=sha_expected.lower(),
                started_at=now,
                last_activity=now,
                state="streaming",
                probe=True,
            )
            stream.future.key = str(sid)
            self._streams[sid] = stream
            return stream

    def _admit_locked(self) -> None:
        while self._queued and not self._stopping:
            if self.hotfix_enabled:
                sid, stream = next(iter(self._queued.items()))
                self._queued.pop(sid)
                self._admit_one_locked(stream, take_slot=False)
                continue
            if self.slots_used >= self.slot_capacity:
                break
            sid, stream = next(iter(self._queued.items()))
            self._queued.pop(sid)
            self.slots_used += 1
            self._admit_one_locked(stream, take_slot=True)
        # PCAP imports draw from the same slot capacity and are admitted by the
        # same hotfix switch.  Chunk queue is drained first (legacy behaviour);
        # pcap jobs take whatever capacity remains.
        while self._pcap_queued and not self._stopping:
            pid, job = next(iter(self._pcap_queued.items()))
            if self.hotfix_enabled:
                self._pcap_queued.pop(pid)
                self._admit_pcap_locked(job, take_slot=False)
                continue
            if self.slots_used >= self.slot_capacity:
                break
            self._pcap_queued.pop(pid)
            self.slots_used += 1
            self._admit_pcap_locked(job, take_slot=True)
        self.cv.notify_all()

    def _admit_pcap_locked(self, job: PcapJob, take_slot: bool) -> None:
        job.state = "streaming"
        job.queue_since = 0.0
        job.slot = take_slot

    def _admit_one_locked(self, stream: Stream, take_slot: bool) -> None:
        stream.state = "streaming"
        stream.queue_since = 0.0
        stream.slot = take_slot
        if not self.hotfix_enabled:
            if self._batch is None or self._batch.state != "open":
                batch = Batch(id=self._next_batch_id, created_at=time.time())
                self._next_batch_id += 1
                self._batch = batch
                self._batches[batch.id] = batch
            stream.batch_id = self._batch.id
            self._batch.members.append(stream)

    # ============================================================= receive
    def feed(self, stream: Stream, data: bytes) -> None:
        n = len(data)
        if n == 0:
            return
        with self.cv:
            if stream.is_terminal():
                return
            stream.received += n
            stream.last_activity = time.time()
            stream.hasher.update(data)
            # Once a stream has spilled it stays spilled; the memory ceiling
            # applies to new bytes, and only to streams still fully in RAM.
            if stream.spool_path is None and self.staging_mem + n <= self.staging_limit:
                stream.buffer.append(data)
                stream.mem_bytes += n
                self.staging_mem += n
                if self.staging_mem > self.peak_staging_mem:
                    self.peak_staging_mem = self.staging_mem
                return
            if stream.spool_path is None:
                self._spill_locked(stream)
            # Append through a per-stream handle.  Reopening and fsyncing on
            # every socket read would serialise all writers behind this lock;
            # the commit path fsyncs the completed spill before publishing.
            if stream.spool_fh is None:
                stream.spool_fh = open(stream.spool_path, "ab")
            stream.spool_fh.write(data)
            stream.spool_bytes += n
            self.staging_disk += n
            if self.staging_mem > self.peak_staging_mem:
                self.peak_staging_mem = self.staging_mem
            self.cv.notify_all()

    def _maybe_reaccount_peak_locked(self) -> None:
        if self.staging_mem > self.peak_staging_mem:
            self.peak_staging_mem = self.staging_mem

    def _spill_locked(self, stream: Stream) -> None:
        """Move this stream's buffered bytes to a volume spill file."""
        path = os.path.join(self.volume.tmp_dir, f"stream-{stream.id}-{os.getpid()}.spill")
        with open(path, "wb") as fh:
            for block in stream.buffer:
                fh.write(block)
            fh.flush()
            os.fsync(fh.fileno())
        freed = stream.mem_bytes
        stream.buffer.clear()
        stream.mem_bytes = 0
        stream.spool_path = path
        stream.spool_bytes = freed
        self.staging_mem -= freed
        self.staging_disk += freed
        self.cv.notify_all()

    # ============================================================== finish
    def finish(self, stream: Stream) -> model.Future:
        """Wait for the commit that carries ``stream`` and return its future."""
        with self.cv:
            if stream.is_terminal():
                return stream.future
            if stream.received != stream.declared_total:
                self._reject_locked(stream, "length mismatch", 422)
                return stream.future
            digest = stream.hasher.hexdigest()
            if digest != stream.sha_expected:
                self._reject_locked(stream, "sha256 mismatch", 422)
                return stream.future
            stream.last_activity = time.time()
            if self.hotfix_enabled:
                # Publish this chunk on its own; the worker holds no lock while
                # it copies/fsyncs the payload.
                stream.state = "ready"
                stream.ready_at = time.time()
                self._committing += 1
                self._dispatch_commit_locked([stream])
            else:
                stream.state = "waiting"
                stream.ready_at = time.time()
                batch = self._batches.get(stream.batch_id)
                if batch is not None:
                    self._maybe_commit_batch_locked(batch)
            # Wait for whichever commit covers us, then return.  A mode switch
            # to hotfix is observed here so an already-waiting chunk is not
            # left behind a slow batch.
            promoted = False
            while not stream.is_terminal():
                if (
                    not promoted
                    and self.hotfix_enabled
                    and stream.state == "waiting"
                ):
                    stream.state = "ready"
                    stream.ready_at = time.time()
                    self._committing += 1
                    self._dispatch_commit_locked([stream])
                    promoted = True
                self.cv.wait(0.1)
            return stream.future

    # ------------------------------------------------------------- batches
    def _maybe_commit_batch_locked(self, batch: Batch) -> None:
        if batch.state != "open" or self.hotfix_enabled:
            return
        active = [m for m in batch.members if not m.is_terminal()]
        if not active:
            self._close_batch_locked(batch, wake=True)
            return
        if all(m.state == "waiting" for m in active):
            batch.state = "committing"
            self._committing += 1
            self._dispatch_commit_locked(list(active))

    def _dispatch_commit_locked(self, streams: List[Stream]) -> None:
        # Snapshot the staged items while holding the lock (cheap: joins in-RAM
        # buffers / seals a spill handle), then commit on a worker thread so
        # neither diagnostics nor other uploads are blocked by disk I/O.
        items = [self._staged_item(s) for s in streams]
        batch_id = streams[0].batch_id
        threading.Thread(
            target=self._commit_worker,
            args=(batch_id, streams, items),
            name=f"commit-{streams[0].id}",
            daemon=True,
        ).start()

    def _commit_worker(self, batch_id: int, streams: List[Stream], items) -> None:
        try:
            seqs = self.volume.commit(items)
            with self.cv:
                for stream in streams:
                    self._mark_done_locked(stream, seqs[str(stream.id)])
                self._committing -= 1
                self._close_batch_if_done_locked(batch_id)
                self._sweep_pending_locked()
                self.cv.notify_all()
        except Exception as exc:
            with self.cv:
                for stream in streams:
                    self._mark_failed_locked(stream, f"commit failed: {exc}")
                self._committing -= 1
                self._close_batch_if_done_locked(batch_id)
                self._sweep_pending_locked()
                self.cv.notify_all()

    def _close_batch_if_done_locked(self, batch_id: int) -> None:
        batch = self._batches.get(batch_id)
        if batch is not None and all(m.is_terminal() for m in batch.members):
            self._close_batch_locked(batch, wake=True)

    def _sweep_pending_locked(self) -> None:
        """Re-examine batches after hotfix was switched off while idle.

        A batch can be left with members in ``ready`` (verified but never
        committed because hotfix was on) once the mode flips back; no new
        ``finish`` will arrive to trigger its commit, so do it here.
        """
        for batch in list(self._batches.values()):
            if batch.state != "open" or self.hotfix_enabled:
                continue
            active = [m for m in batch.members if not m.is_terminal()]
            if active and all(m.state == "waiting" for m in active):
                self._maybe_commit_batch_locked(batch)

    def _mark_done_locked(self, stream: Stream, seq: int) -> None:
        stream.seq = seq
        stream.state = "done"
        stream.terminal_at = time.time()
        stream.future.seq = seq
        stream.future.state = "committed"
        self._release_staging_locked(stream)
        self._streams.pop(stream.id, None)
        self._free_slot_locked(stream)
        self.cv.notify_all()

    def _mark_failed_locked(self, stream: Stream, message: str) -> None:
        stream.state = "failed"
        stream.error = message
        stream.terminal_at = time.time()
        stream.future.state = "failed"
        stream.future.error = message
        self._release_staging_locked(stream)
        self._streams.pop(stream.id, None)
        self._free_slot_locked(stream)
        self.cv.notify_all()

    def _staged_item(self, stream: Stream) -> StagedChunk:
        if stream.spool_path is not None:
            self._seal_spill(stream)
            return StagedChunk(
                key=str(stream.id),
                length=stream.received,
                sha256=stream.sha_expected,
                received_at=stream.started_at,
                spool=stream.spool_path,
                hold=stream.spool_bytes,
            )
        return StagedChunk(
            key=str(stream.id),
            length=stream.received,
            sha256=stream.sha_expected,
            received_at=stream.started_at,
            data=b"".join(stream.buffer),
            hold=stream.mem_bytes,
        )

    def _seal_spill(self, stream: Stream) -> None:
        """Flush and fsync a spilled stream's handle before it is read."""
        fh = stream.spool_fh
        if fh is None:
            return
        try:
            fh.flush()
            os.fsync(fh.fileno())
        finally:
            try:
                fh.close()
            except OSError:
                pass
            stream.spool_fh = None

    def _release_staging_locked(self, stream: Stream) -> None:
        spool = stream.spool_path
        fh = stream.spool_fh
        stream.spool_fh = None
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass
        stream.buffer.clear()
        stream.spool_path = None
        self.staging_mem -= stream.mem_bytes
        self.staging_disk -= stream.spool_bytes
        stream.mem_bytes = 0
        stream.spool_bytes = 0
        if spool:
            try:
                os.unlink(spool)
            except FileNotFoundError:
                pass

    def _free_slot_locked(self, stream: Stream) -> None:
        if stream.slot:
            stream.slot = False
            self.slots_used = max(0, self.slots_used - 1)
        self._admit_locked()

    def _close_batch_locked(self, batch: Batch, wake: bool = False) -> None:
        if batch.state == "closed":
            return
        batch.state = "closed"
        if self._batch is batch:
            self._batch = None
        self._batches.pop(batch.id, None)
        if wake:
            self.cv.notify_all()

    # ------------------------------------------------------------ rejection
    def _reject_locked(self, stream: Stream, message: str, code: int = 422) -> None:
        stream.state = "rejected"
        stream.error = message
        stream.terminal_at = time.time()
        stream.future.state = "failed"
        stream.future.error = message
        stream.future.code = code
        self._release_staging_locked(stream)
        self._queued.pop(stream.id, None)
        self._streams.pop(stream.id, None)
        if not stream.probe:
            batch = self._batches.get(stream.batch_id)
            if batch is not None:
                self._maybe_commit_batch_locked(batch)
                self._close_batch_if_done_locked(batch.id)
        # Freeing the slot may admit a queued request into a fresh batch; do it
        # only after batch bookkeeping so the old batch's members are settled.
        self._free_slot_locked(stream)
        self.cv.notify_all()

    def reject(self, stream: Stream, code: int, message: str) -> None:
        with self.cv:
            self._reject_locked(stream, message, code)

    def abort_locked(self, stream: Stream, message: str = "client disconnected") -> None:
        if stream.is_terminal():
            return
        stream.state = "aborted"
        stream.error = message
        stream.terminal_at = time.time()
        stream.future.state = "failed"
        stream.future.error = message
        stream.future.code = 499
        self._release_staging_locked(stream)
        self._queued.pop(stream.id, None)
        self._streams.pop(stream.id, None)
        batch = self._batches.get(stream.batch_id)
        if batch is not None:
            self._maybe_commit_batch_locked(batch)
            self._close_batch_if_done_locked(batch.id)
        self._free_slot_locked(stream)
        self.cv.notify_all()

    def abort(self, stream: Stream, message: str = "client disconnected") -> None:
        with self.cv:
            self.abort_locked(stream, message)

    # ============================================================ pcap imports
    def create_pcap_job(self, label: str, total: int) -> PcapJob:
        now = time.time()
        with self.cv:
            pid = self._next_pcap_id
            self._next_pcap_id += 1
            job = PcapJob(
                id=pid,
                label=label or f"pcap-{pid}",
                total=max(0, int(total or 0)),
                started_at=now,
                last_activity=now,
                state="queued",
                queue_since=now,
            )
            job.future.key = f"pcap-{pid}"
            job.budget = _PcapBudget(self, job)
            job.reassembler = pcap.PcapReassembler(
                tmp_dir=self.volume.tmp_dir, account=job.budget, tag=f"job{pid}"
            )
            self._pcap_jobs[pid] = job
            self._pcap_queued[pid] = job
            self._admit_locked()
            self.cv.notify_all()
            return job

    def open_pcap_job(
        self,
        label: str,
        total: int,
        peer: Optional[socket.socket] = None,
        cancel: Optional[threading.Event] = None,
    ) -> PcapJob:
        job = self.create_pcap_job(label, total)
        self._wait_pcap_admitted(job, peer, cancel)
        return job

    def _wait_pcap_admitted(
        self,
        job: PcapJob,
        peer: Optional[socket.socket],
        cancel: Optional[threading.Event],
    ) -> None:
        while True:
            with self.cv:
                if job.is_terminal():
                    raise UploadRejected(job.code or 499, job.error or "pcap import finished")
                if job.state != "queued":
                    if cancel is not None and cancel.is_set():
                        self.pcap_abort_locked(job, "client disconnected before pcap upload")
                        raise UploadRejected(499, "client disconnected before pcap upload")
                    return
                if self._stopping:
                    raise UploadRejected(503, "service stopping")
                if cancel is not None and cancel.is_set():
                    self.pcap_abort_locked(job, "client disconnected while pcap queued")
                    raise UploadRejected(499, "client disconnected while pcap queued")
                self.cv.wait(0.05)
            if peer is not None and _peer_gone(peer):
                with self.cv:
                    self.pcap_abort_locked(job, "client disconnected while pcap queued")
                raise UploadRejected(499, "client disconnected while pcap queued")

    def pcap_feed(self, job: PcapJob, data: bytes) -> None:
        """Feed raw pcap bytes; a :class:`pcap.PcapError` propagates to the handler."""
        n = len(data)
        if n == 0 or job.is_terminal():
            return
        job.reassembler.feed(data)
        with self.cv:
            job.received += n
            job.last_activity = time.time()
            r = job.reassembler
            job.records = r.record_count
            job.packets = r.packet_count
            job.groups = len(r.groups)
            job.blocks = len(r.blocks)
            job.incomplete = sum(1 for g in r.groups.values() if not g.emitted)
            if self.staging_mem > self.peak_staging_mem:
                self.peak_staging_mem = self.staging_mem
            self.cv.notify_all()

    def pcap_finish(self, job: PcapJob) -> model.Future:
        """Finalize reassembly and atomically commit all blocks in 凑齐 order."""
        with self.cv:
            if job.is_terminal():
                return job.future
        try:
            doc = job.reassembler.finish()
        except pcap.PcapError as exc:
            self.pcap_reject(job, exc)
            return job.future
        job.doc = doc
        if not doc.blocks:
            err = pcap.PcapError(
                pcap.REASON_INCOMPLETE, "pcap 中没有可归档的完整 UDP 数据报", offset=0
            )
            self.pcap_reject(job, err)
            return job.future

        items: List[StagedChunk] = []
        for block in doc.blocks:
            items.append(
                StagedChunk(
                    key=f"pcap-{job.id}-{block.index}",
                    length=block.length,
                    sha256=block.sha256,
                    received_at=job.started_at,
                    data=block.payload,
                    spool=block.spool,
                    hold=block.length,
                )
            )
        with self.cv:
            if job.is_terminal():
                return job.future
            job.state = "committing"
            job.terminal_at = 0.0
            self._committing += 1
            threading.Thread(
                target=self._commit_pcap_worker,
                args=(job, items),
                name=f"pcap-commit-{job.id}",
                daemon=True,
            ).start()
            while not job.is_terminal():
                self.cv.wait(0.1)
        return job.future

    def _commit_pcap_worker(self, job: PcapJob, items: List[StagedChunk]) -> None:
        try:
            seqs = self.volume.commit(items)
        except Exception as exc:  # disk / manifest failure: nothing published
            with self.cv:
                self._pcap_fail_locked(job, f"pcap commit failed: {exc}")
                self._committing = max(0, self._committing - 1)
                self.cv.notify_all()
            return
        with self.cv:
            job.seqs = [seqs[item.key] for item in items]
            job.start_seq = job.seqs[0] if job.seqs else -1
            job.state = "done"
            job.terminal_at = time.time()
            job.future.seq = job.start_seq
            job.future.seqs = list(job.seqs)
            job.future.state = "committed"
            job.future.error = ""
            # The volume copied every payload into blocks/<seq>.blk; release the
            # shared-budget holds and remove this import's spill files.
            for block in job.doc.blocks if job.doc else []:
                if job.budget is not None:
                    job.budget.release(block.length, block.hold_where)
                if block.spool:
                    try:
                        os.unlink(block.spool)
                    except FileNotFoundError:
                        pass
            try:
                job.reassembler.discard()
            except Exception:
                pass
            self._committing = max(0, self._committing - 1)
            self._pcap_remove_locked(job)
            self._pcap_imports_total += 1
            self._pcap_blocks_total += len(items)
            self.cv.notify_all()

    def pcap_reject(self, job: PcapJob, err: pcap.PcapError) -> None:
        with self.cv:
            self.pcap_reject_locked(job, err)

    def pcap_reject_locked(self, job: PcapJob, err: pcap.PcapError) -> None:
        if job.is_terminal():
            return
        job.state = "rejected"
        job.terminal_at = time.time()
        job.error = str(err)
        job.reason = err.reason
        job.code = 422
        job.offset = err.offset
        job.byte_offset = err.byte_offset
        job.record = err.record
        job.detail = err.to_dict()
        job.future.state = "failed"
        job.future.error = str(err)
        job.future.code = 422
        self._pcap_cleanup_holds_locked(job)
        self._pcap_remove_locked(job)
        self.cv.notify_all()

    def pcap_abort(self, job: PcapJob, message: str = "client disconnected") -> None:
        with self.cv:
            self.pcap_abort_locked(job, message)

    def pcap_abort_locked(self, job: PcapJob, message: str = "client disconnected") -> None:
        if job.is_terminal():
            return
        job.state = "aborted"
        job.terminal_at = time.time()
        job.error = message
        job.code = 499
        job.future.state = "failed"
        job.future.error = message
        job.future.code = 499
        self._pcap_cleanup_holds_locked(job)
        self._pcap_remove_locked(job)
        self.cv.notify_all()

    def _pcap_fail_locked(self, job: PcapJob, message: str) -> None:
        job.state = "failed"
        job.terminal_at = time.time()
        job.error = message
        job.code = 500
        job.future.state = "failed"
        job.future.error = message
        job.future.code = 500
        self._pcap_cleanup_holds_locked(job)
        self._pcap_remove_locked(job)

    def _pcap_cleanup_holds_locked(self, job: PcapJob) -> None:
        """Return this job's outstanding budget charges and delete spill files."""
        self.staging_mem = max(0, self.staging_mem - job.mem_bytes)
        self.staging_disk = max(0, self.staging_disk - job.disk_bytes)
        job.mem_bytes = 0
        job.disk_bytes = 0
        if job.reassembler is not None:
            try:
                job.reassembler.discard()
            except OSError:
                pass

    def _pcap_remove_locked(self, job: PcapJob) -> None:
        self._pcap_jobs.pop(job.id, None)
        self._pcap_queued.pop(job.id, None)
        if job.slot:
            job.slot = False
            self.slots_used = max(0, self.slots_used - 1)
        self._admit_locked()

    def pcap_spill_all_locked(self, job: PcapJob) -> None:
        """Move every RAM-held fragment/block of a pcap job to its spill files."""
        r = job.reassembler
        if r is None or job.budget is None:
            return
        for group in r.groups.values():
            if group.emitted:
                continue
            for frag in group.fragments:
                if frag.data is not None:
                    piece = frag.data
                    ref = r._write_frag_spill(piece)
                    frag.spool = ref
                    frag.data = None
                    frag.where = "disk"
                    job.budget.move_to_disk(len(piece))
        for block in r.blocks:
            if block.payload is not None and r.tmp_dir:
                path = os.path.join(
                    r.tmp_dir, f"pcap-block-{r.tag}-spill-{block.index}.bin"
                )
                with open(path, "wb") as fh:
                    fh.write(block.payload)
                    fh.flush()
                    os.fsync(fh.fileno())
                block.spool = path
                block.payload = None
                block.hold_where = "disk"
                job.budget.move_to_disk(block.length)

    # ============================================================== hotfix
    def enable_hotfix(self) -> bool:
        with self.cv:
            if self.hotfix_enabled:
                return False
            self.hotfix_enabled = True
            self._admit_locked()  # queued requests are admitted without a slot
            self.cv.notify_all()
            return True

    def disable_hotfix(self) -> None:
        with self.cv:
            if not self.hotfix_enabled:
                return
            if self._in_flight_locked() or self._committing:
                raise UploadRejected(409, "hotfix cannot be turned off while streams are in flight")
            self.hotfix_enabled = False
            self._sweep_pending_locked()
            self.cv.notify_all()

    def _in_flight_locked(self) -> bool:
        return (
            self.slots_used > 0
            or bool(self._queued)
            or bool(self._pcap_queued)
            or bool(self._pcap_jobs)
            or self.staging_mem > 0
            or self.staging_disk > 0
            or self._committing > 0
        )

    def set_staging_limit(self, limit: int) -> None:
        if limit < 1:
            raise UploadRejected(400, "staging limit must be positive")
        with self.cv:
            self.staging_limit = limit
            # Bring current memory usage under the new ceiling immediately.
            # Chunk streams and pcap imports share the budget; spill whichever
            # participants hold the most RAM first.
            participants: List[tuple] = [
                ("chunk", s, s.mem_bytes)
                for s in list(self._streams.values())
                if s.mem_bytes and not s.is_terminal()
            ]
            participants += [
                ("pcap", j, j.mem_bytes)
                for j in list(self._pcap_jobs.values())
                if j.mem_bytes and not j.is_terminal()
            ]
            for kind, participant, _mem in sorted(
                participants, key=lambda item: item[2], reverse=True
            ):
                if self.staging_mem <= limit:
                    break
                if kind == "chunk":
                    self._spill_locked(participant)
                else:
                    self.pcap_spill_all_locked(participant)
            # Peak is reported per configured ceiling so an operator lowering
            # the limit is not shown a stale historical peak above it.
            self.peak_staging_mem = self.staging_mem
            self.cv.notify_all()

    # ============================================================== status
    def status(self) -> Dict:
        now = time.time()
        with self.lock:
            active_streams = [
                s for s in sorted(self._streams.values(), key=lambda x: x.id)
                if s.state != "queued"
            ]
            streams = [self._stream_view_locked(s, now) for s in active_streams]
            queued = [
                self._stream_view_locked(s, now)
                for s in sorted(self._queued.values(), key=lambda x: x.id)
            ]
            batches = [
                self._batch_view_locked(b, now)
                for b in sorted(self._batches.values(), key=lambda b: b.id)
            ]
            pcap_jobs = [
                self._pcap_view_locked(j, now)
                for j in sorted(self._pcap_jobs.values(), key=lambda j: j.id)
            ]
            stored = self.volume.snapshot()
            info = {
                "pid": os.getpid(),
                "hotfix_enabled": self.hotfix_enabled,
                "slots": {
                    "used": self.slots_used,
                    "capacity": self.slot_capacity,
                    "queued": len(self._queued) + len(self._pcap_queued),
                    "chunk_queued": len(self._queued),
                    "pcap_queued": len(self._pcap_queued),
                },
                "staging": {
                    "limit": self.staging_limit,
                    "memory_bytes": max(0, self.staging_mem),
                    "spill_bytes": max(0, self.staging_disk),
                    "peak_memory_bytes": self.peak_staging_mem,
                },
                "streams": streams,
                "queued": queued,
                "batches": batches,
                "pcap_jobs": pcap_jobs,
                "pcap": {
                    "active": len(pcap_jobs),
                    "queued": len(self._pcap_queued),
                    "imports_total": self._pcap_imports_total,
                    "blocks_total": self._pcap_blocks_total,
                },
                "committing": self._committing,
                "stored": {
                    "count": len(stored),
                    "payload_bytes": sum(c.length for c in stored),
                    "last_seq": stored[-1].seq if stored else 0,
                    "next_seq": self.volume.next_seq(),
                },
            }
        # Filesystem walks happen outside the bookkeeping lock.
        info["volume_bytes"] = self.volume.volume_bytes()
        info["stored"]["volume_bytes"] = info["volume_bytes"]
        info["idle"] = (
            not info["streams"]
            and not info["queued"]
            and not info["pcap_jobs"]
            and not info["pcap"]["queued"]
            and info["staging"]["memory_bytes"] == 0
            and info["staging"]["spill_bytes"] == 0
            and info["committing"] == 0
        )
        return info

    def _pcap_view_locked(self, job: PcapJob, now: float) -> Dict:
        if job.state == "queued":
            wait_ms = int((now - job.queue_since) * 1000)
        elif job.state == "committing":
            wait_ms = 0
        else:
            wait_ms = 0
        stall_ms = 0 if job.is_terminal() else int((now - job.last_activity) * 1000)
        return {
            "id": job.id,
            "label": job.label,
            "state": job.state,
            "slot": job.slot,
            "received": job.received,
            "total": job.total,
            "records": job.records,
            "packets": job.packets,
            "groups": job.groups,
            "incomplete": job.incomplete,
            "blocks": job.blocks,
            "mem_bytes": job.mem_bytes,
            "spill_bytes": job.disk_bytes,
            "stall_ms": max(0, stall_ms),
            "wait_ms": max(0, wait_ms),
            "seq": job.start_seq,
            "seqs": list(job.seqs),
            "reason": job.reason,
            "offset": job.offset,
            "byte_offset": job.byte_offset,
            "error": job.error,
        }

    def _stream_view_locked(self, s: Stream, now: float) -> Dict:
        if s.state == "queued":
            wait_ms = int((now - s.queue_since) * 1000)
        elif s.state == "waiting":
            wait_ms = int((now - s.ready_at) * 1000) if s.ready_at else 0
        else:
            wait_ms = 0
        stall_ms = 0 if s.is_terminal() else int((now - s.last_activity) * 1000)
        return {
            "id": s.id,
            "label": s.label,
            "state": s.state,
            "batch_id": s.batch_id,
            "slot": s.slot,
            "received": s.received,
            "declared_total": s.declared_total,
            "stall_ms": max(0, stall_ms),
            "wait_ms": max(0, wait_ms),
            "mem_bytes": s.mem_bytes,
            "spill_bytes": s.spool_bytes,
            "seq": s.seq,
            "error": s.error,
        }

    def _batch_view_locked(self, batch: Batch, now: float) -> Dict:
        blocked_slow = []
        waiting_fast = []
        for m in batch.members:
            if m.is_terminal():
                continue
            if m.state == "streaming" and m.received < m.declared_total:
                blocked_slow.append(
                    {
                        "id": m.id,
                        "label": m.label,
                        "received": m.received,
                        "declared_total": m.declared_total,
                        "stall_ms": max(0, int((now - m.last_activity) * 1000)),
                    }
                )
            elif m.state == "waiting":
                waiting_fast.append(
                    {
                        "id": m.id,
                        "label": m.label,
                        "wait_ms": max(0, int((now - m.ready_at) * 1000)) if m.ready_at else 0,
                        "length": m.declared_total,
                    }
                )
        return {
            "id": batch.id,
            "state": batch.state,
            "size": len(batch.members),
            "blocked_slow": blocked_slow,
            "waiting_fast": waiting_fast,
        }

    def stop(self) -> None:
        with self.cv:
            self._stopping = True
            for stream in list(self._streams.values()):
                self.abort_locked(stream, "service stopping")
            for job in list(self._pcap_jobs.values()):
                self.pcap_abort_locked(job, "service stopping")
            self.cv.notify_all()

    @property
    def stopping(self) -> bool:
        with self.lock:
            return self._stopping


def _looks_like_sha256(value: str) -> bool:
    if not value or len(value) != 64:
        return False
    try:
        int(value, 16)
    except ValueError:
        return False
    return True


def _peer_gone(sock: socket.socket) -> bool:
    """True if the peer closed without consuming the queued upload."""
    try:
        readable, _, _ = select.select([sock], [], [], 0)
        if not readable:
            return False
        data = sock.recv(1, socket.MSG_PEEK)
        if data == b"":
            return True
        # Readable data means the client is still connected and streaming into
        # the kernel buffer; leave it for the real body reader.
        return False
    except (OSError, ValueError):
        return True
