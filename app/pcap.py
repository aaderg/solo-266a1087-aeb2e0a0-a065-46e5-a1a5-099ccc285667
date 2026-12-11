"""Classic microsecond .pcap streaming import, IP-fragment reassembly and MTU export.

The module is deliberately stdlib-only and split into three layers:

* :class:`PcapReassembler` is a feed-driven state machine.  You push arbitrary
  byte chunks (as they arrive from a socket) and it consumes whole pcap records
  without ever buffering the whole capture.  Per-packet rules are enforced while
  records arrive; cross-packet reassembly (IPv4 fragments keyed by
  ``(src, dst, proto, ip_id)`` and tagged with the UDP four-tuple from the first
  fragment) merges equal byte overlaps and detects conflicting ones.
* :func:`fragment_udp_payload` / :func:`iter_export_pcap` turn archived block
  bytes back into an Ethernet/IPv4/UDP pcap, fragmenting any UDP datagram that
  exceeds the requested MTU (68..65535) with 8-byte aligned non-last fragments.
* The sample builders produce the bundled interleaved/retransmitted capture and
  one malformed sample per rejection reason, used by the web console and tests.

Every rejection is a :class:`PcapError` carrying a stable ``reason`` code and
file offsets (``offset`` = start of the offending pcap record/structure,
``byte_offset`` = the precise bad field when known).  A malformed capture is
always rejected as a whole; the caller (service layer) commits nothing and
consumes no sequence number.
"""

from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

# ---------------------------------------------------------------- constants
PCAP_MAGIC_USEC_BE = b"\xa1\xb2\xc3\xd4"
PCAP_MAGIC_USEC_LE = b"\xd4\xc3\xb2\xa1"
PCAP_MAGIC_NSEC_BE = b"\xa1\xb2\x3c\x4d"
PCAP_MAGIC_NSEC_LE = b"\x4d\x3c\xb2\xa1"

LINKTYPE_ETHERNET = 1
ETHERTYPE_IPV4 = 0x0800
IPPROTO_UDP = 17

ETHERNET_HDR = 14
IP_HDR_MIN = 20
UDP_HDR = 8
IP_MAX_TOTAL = 65535
MAX_UDP_PAYLOAD = IP_MAX_TOTAL - IP_HDR_MIN - UDP_HDR  # 65507
MTU_MIN = 68          # RFC 791 minimum IPv4 MTU
MTU_MAX = 65535

# A single pcap record payload is bounded by the protocol universe (an Ethernet
# frame carrying a maximal IPv4 datagram is ~65.5 KiB); the cap only guards
# against a hostile declared incl_len making the parser allocate forever.
MAX_RECORD_BYTES = 1 << 20

# Stable reason codes surfaced in JSON and used by the sample self-check.
REASON_EMPTY = "empty_pcap"
REASON_BAD_MAGIC = "bad_magic"
REASON_BAD_LINKTYPE = "non_ethernet_linktype"
REASON_BAD_ETHERTYPE = "non_ipv4_ethertype"
REASON_PACKET_SHORT = "packet_too_short"
REASON_TRUNCATED = "truncated"
REASON_RECORD_TOO_LARGE = "record_too_large"
REASON_IP_RANGE = "ip_length_out_of_bounds"
REASON_BAD_IP_HEADER = "bad_ip_header"
REASON_BAD_IP_CHECKSUM = "bad_ip_checksum"
REASON_NON_UDP = "non_udp_protocol"
REASON_BAD_UDP_HEADER = "bad_udp_header"
REASON_ZERO_UDP_CHECKSUM = "zero_udp_checksum"
REASON_BAD_UDP_CHECKSUM = "bad_udp_checksum"
REASON_DF_FRAGMENT = "df_fragment"
REASON_EMPTY_FRAGMENT = "empty_fragment"
REASON_FRAG_ALIGN = "fragment_not_8_aligned"
REASON_TOO_LARGE = "datagram_too_large"
REASON_OVERLAP_CONFLICT = "overlap_conflict"
REASON_INCOMPLETE = "incomplete_fragments"
REASON_BAD_MTU = "bad_mtu"
REASON_MISSING_SEQ = "missing_sequence"
REASON_BLOCK_TOO_LARGE = "block_too_large"

_REASON_TEXT = {
    REASON_EMPTY: "空 pcap 流（0 字节）",
    REASON_BAD_MAGIC: "坏 pcap 魔数：仅支持经典微秒 pcap（a1b2c3d4 / d4c3b2a1）",
    REASON_BAD_LINKTYPE: "pcap 链路类型不是以太网（linktype=1）",
    REASON_BAD_ETHERTYPE: "以太网帧类型不是 IPv4（0x0800）",
    REASON_PACKET_SHORT: "帧长不足以容纳以太网+IPv4 头",
    REASON_TRUNCATED: "pcap 记录或包数据被截断",
    REASON_RECORD_TOO_LARGE: "记录声明长度超过解析上限",
    REASON_IP_RANGE: "IPv4 总长度超出本帧捕获范围（包残缺越界）",
    REASON_BAD_IP_HEADER: "IPv4 头非法（版本/IHL/长度）",
    REASON_BAD_IP_CHECKSUM: "IPv4 头校验和错误",
    REASON_NON_UDP: "IPv4 协议不是 UDP（17）",
    REASON_BAD_UDP_HEADER: "UDP 头非法或长度与重组结果不一致",
    REASON_ZERO_UDP_CHECKSUM: "UDP 校验和为 0（要求非零校验和）",
    REASON_BAD_UDP_CHECKSUM: "UDP 校验和验证失败",
    REASON_DF_FRAGMENT: "带 DF 位的 IPv4 分片被拒收",
    REASON_EMPTY_FRAGMENT: "空 IPv4 分片（分片载荷长度为 0）",
    REASON_FRAG_ALIGN: "非末片分片载荷长度不是 8 的倍数",
    REASON_TOO_LARGE: "重组后的 IP 数据报超过 65535 字节",
    REASON_OVERLAP_CONFLICT: "重叠分片字节不一致（重叠冲突）",
    REASON_INCOMPLETE: "分片未齐，重组不完整",
    REASON_BAD_MTU: "MTU 必须是 68～65535 的整数",
    REASON_MISSING_SEQ: "导出序号区间内存在未归档序号（缺号）",
    REASON_BLOCK_TOO_LARGE: "块超过 65507 字节，无法装入单个 UDP 数据报",
}


class PcapError(Exception):
    """A rejectable pcap defect with reason code and file offsets."""

    def __init__(
        self,
        reason: str,
        message: Optional[str] = None,
        offset: int = 0,
        record: int = -1,
        byte_offset: int = -1,
        extra: Optional[Dict] = None,
    ):
        self.reason = reason
        self.offset = max(0, int(offset))
        self.record = int(record)
        self.byte_offset = int(byte_offset)
        self.extra = extra or {}
        text = message or _REASON_TEXT.get(reason, reason)
        loc = f"offset={self.offset}"
        if self.record >= 0:
            loc += f" record={self.record}"
        if self.byte_offset >= 0:
            loc += f" byte_offset={self.byte_offset}"
        super().__init__(f"{text} [{loc}]")

    def to_dict(self) -> Dict:
        return {
            "reason": self.reason,
            "error": str(self),
            "message": _REASON_TEXT.get(self.reason, self.reason),
            "offset": self.offset,
            "record": self.record,
            "byte_offset": self.byte_offset,
            **self.extra,
        }


def reason_text(reason: str) -> str:
    return _REASON_TEXT.get(reason, reason)


# ---------------------------------------------------------------- checksums
def _fold16(value: int) -> int:
    while value >> 16:
        value = (value & 0xFFFF) + (value >> 16)
    return value & 0xFFFF


def ip_header_checksum(header: bytes) -> int:
    """Checksum of an IPv4 header with its checksum field treated as zero."""
    buf = bytearray(header[:20])
    buf[10:12] = b"\x00\x00"
    total = 0
    for i in range(0, len(buf) - 1, 2):
        total += (buf[i] << 8) | buf[i + 1]
    if len(buf) % 2:
        total += buf[-1] << 8
    return (~_fold16(total)) & 0xFFFF


def ip_checksum_valid(header: bytes) -> bool:
    total = 0
    for i in range(0, len(header) - 1, 2):
        total += (header[i] << 8) | header[i + 1]
    if len(header) % 2:
        total += header[-1] << 8
    return _fold16(total) == 0xFFFF


def _words(data: bytes) -> int:
    total = 0
    for i in range(0, len(data) - 1, 2):
        total += (data[i] << 8) | data[i + 1]
    if len(data) % 2:
        total += data[-1] << 8
    return total


def udp_checksum(src_ip: bytes, dst_ip: bytes, udp_segment: bytes) -> int:
    """Ones-complement UDP checksum (checksum field must be zeroed in segment)."""
    pseudo = (
        src_ip + dst_ip + b"\x00" + bytes([IPPROTO_UDP])
        + struct.pack(">H", len(udp_segment))
    )
    blob = pseudo + udp_segment
    if len(blob) % 2:
        blob += b"\x00"
    return (~_fold16(_words(blob))) & 0xFFFF


def udp_checksum_valid(src_ip: bytes, dst_ip: bytes, udp_segment: bytes) -> bool:
    """Verify a UDP segment whose checksum field is already populated.

    The receiver sums pseudo-header + segment (including the checksum field);
    a correct checksum folds to 0xFFFF.  A zero checksum is treated as invalid
    here because this archive requires a non-zero UDP checksum.
    """
    if len(udp_segment) < UDP_HDR:
        return False
    if struct.unpack_from(">H", udp_segment, 6)[0] == 0:
        return False
    pseudo = (
        src_ip + dst_ip + b"\x00" + bytes([IPPROTO_UDP])
        + struct.pack(">H", len(udp_segment))
    )
    blob = pseudo + udp_segment
    if len(blob) % 2:
        blob += b"\x00"
    return _fold16(_words(blob)) == 0xFFFF


# ---------------------------------------------------------------- value types
@dataclass
class PcapBlock:
    """One reassembled UDP payload, in completion (凑齐) order."""

    index: int
    payload: Optional[bytes] = None
    spool: Optional[str] = None
    length: int = 0
    sha256: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    src_port: int = 0
    dst_port: int = 0
    ip_id: int = 0
    completed_record: int = -1
    first_record_offset: int = -1
    hold_where: str = "mem"

    def to_meta(self) -> Dict:
        return {
            "index": self.index,
            "length": self.length,
            "sha256": self.sha256,
            "tuple": [self.src_ip, self.src_port, self.dst_ip, self.dst_port],
            "ip_id": self.ip_id,
            "completed_record": self.completed_record,
            "first_record_offset": self.first_record_offset,
        }


@dataclass
class PcapDocument:
    blocks: List[PcapBlock]
    endian: str = ">"
    linktype: int = LINKTYPE_ETHERNET
    snaplen: int = 65535
    record_count: int = 0
    packet_count: int = 0
    group_count: int = 0
    duplicate_fragments: int = 0

    def payloads(self) -> List[bytes]:
        out = []
        for b in self.blocks:
            if b.payload is not None:
                out.append(b.payload)
            elif b.spool:
                with open(b.spool, "rb") as fh:
                    out.append(fh.read())
            else:
                out.append(b"")
        return out


class RamAccount:
    """Default budget: everything stays in RAM (library / self-check use)."""

    def charge(self, n: int) -> str:  # noqa: D401
        return "mem"

    def release(self, n: int, where: str) -> None:
        return None


@dataclass
class _Fragment:
    start: int          # reassembly offset (multiple of 8 at fragment boundaries)
    end: int
    data: Optional[bytes] = None
    spool: Optional[Tuple[str, int, int]] = None  # (path, offset, length)
    rec_offset: int = 0
    rec_index: int = -1
    where: str = "mem"

    @property
    def length(self) -> int:
        return self.end - self.start

    def read(self, tmp_unused=None) -> bytes:
        if self.data is not None:
            return self.data
        path, off, length = self.spool  # type: ignore[misc]
        with open(path, "rb") as fh:
            fh.seek(off)
            return fh.read(length)


@dataclass
class _Group:
    key: Tuple[bytes, bytes, int]          # src ip, dst ip, ip id
    src_ip: bytes = b""
    dst_ip: bytes = b""
    ip_id: int = 0
    fragments: List[_Fragment] = field(default_factory=list)
    has_last: bool = False
    last_end: int = 0
    emitted: bool = False
    completed_record: int = -1
    completion_seq: int = -1
    udp_tuple: Optional[Tuple[int, int]] = None  # sport, dport
    udp_length: int = 0
    udp_checksum: int = -1
    udp_field_offset: int = -1
    first_rec_offset: int = -1
    last_rec_offset: int = -1
    last_rec_index: int = -1
    ihl_first: int = IP_HDR_MIN
    block: Optional["PcapBlock"] = None

    def outstanding_charge(self) -> List[Tuple[int, str]]:
        return [(f.length, f.where) for f in self.fragments]


# ---------------------------------------------------------------- reassembler
class PcapReassembler:
    """Incremental streaming parser + IPv4 fragment reassembler.

    Parameters
    ----------
    tmp_dir:
        Directory for spill files when the budget account decides a hold is
        disk-backed.  ``None`` forces RAM.
    account:
        Object with ``charge(n) -> "mem"|"disk"`` and ``release(n, where)`` used
        to share a process-wide staging ceiling with other uploads.
    tag:
        Unique tag for spill file names (usually the service job id).
    """

    def __init__(
        self,
        tmp_dir: Optional[str] = None,
        account: Optional[object] = None,
        tag: str = "pcap",
    ):
        self.tmp_dir = tmp_dir
        self.account = account or RamAccount()
        self.tag = str(tag)
        self.buf = bytearray()
        self.pos = 0                 # absolute pcap offset of buf[0]
        self.phase = "global"        # global | head | data | done
        self.endian: Optional[str] = None
        self.linktype = LINKTYPE_ETHERNET
        self.snaplen = 65535
        self.record_count = 0
        self.packet_count = 0
        self.duplicate_fragments = 0
        self.groups: Dict[Tuple[bytes, bytes, int], _Group] = {}
        self.completion_order: List[_Group] = []
        self.blocks: List[PcapBlock] = []
        self._block_seq = 0
        self._rec_offset = 0
        self._rec_data_off = 0
        self._incl = 0
        self._rec_index = -1
        self._frag_spill_path: Optional[str] = None
        self._frag_fh = None
        self._spill_counter = 0
        self._closed = False

    # ------------------------------------------------------------- feed core
    def feed(self, data: bytes) -> None:
        if data:
            self.buf.extend(data)
        self._pump()

    def _drop(self, n: int) -> None:
        if n:
            del self.buf[:n]
            self.pos += n

    def _pump(self) -> None:
        while True:
            if self.phase == "global":
                if len(self.buf) < 24:
                    return
                self._consume_global()
            elif self.phase == "head":
                if len(self.buf) < 16:
                    return
                self._consume_head()
            elif self.phase == "data":
                if len(self.buf) < self._incl:
                    return
                frame = bytes(self.buf[: self._incl])
                self._drop(self._incl)
                self.phase = "head"
                self._process_frame(frame)
            else:
                return

    def _consume_global(self) -> None:
        magic = bytes(self.buf[:4])
        if magic == PCAP_MAGIC_USEC_BE:
            self.endian = ">"
        elif magic == PCAP_MAGIC_USEC_LE:
            self.endian = "<"
        elif magic in (PCAP_MAGIC_NSEC_BE, PCAP_MAGIC_NSEC_LE):
            raise PcapError(
                REASON_BAD_MAGIC,
                "纳秒级 pcap 魔数不受支持，本台只收经典微秒 pcap",
                offset=0,
                byte_offset=0,
                extra={"magic": magic.hex(), "variant": "nanosecond"},
            )
        else:
            raise PcapError(
                REASON_BAD_MAGIC,
                f"无法识别的 pcap 魔数 {magic.hex()}",
                offset=0,
                byte_offset=0,
                extra={"magic": magic.hex()},
            )
        _magic, major, minor, _zone, _sigfigs, snaplen, network = struct.unpack_from(
            self.endian + "IHHiIII", self.buf, 0
        )
        self.snaplen = int(snaplen)
        self.linktype = int(network)
        self._drop(24)
        self.phase = "head"
        if self.linktype != LINKTYPE_ETHERNET:
            raise PcapError(
                REASON_BAD_LINKTYPE,
                f"链路类型 linktype={self.linktype}，只支持以太网（1）",
                offset=0,
                byte_offset=20,
                extra={"linktype": self.linktype, "version": f"{major}.{minor}"},
            )

    def _consume_head(self) -> None:
        rec_off = self.pos
        ts_sec, ts_usec, incl, orig = struct.unpack_from(self.endian + "IIII", self.buf, 0)
        self._drop(16)
        self._rec_offset = rec_off
        self._rec_data_off = rec_off + 16
        self._incl = int(incl)
        self._rec_index = self.record_count
        self.record_count += 1
        if self._incl > MAX_RECORD_BYTES:
            raise PcapError(
                REASON_RECORD_TOO_LARGE,
                f"记录 #{self._rec_index} 声明 incl_len={self._incl}，超过上限 {MAX_RECORD_BYTES}",
                offset=rec_off,
                record=self._rec_index,
                byte_offset=rec_off + 8,
                extra={"incl_len": self._incl, "orig_len": int(orig)},
            )
        self.phase = "data"

    # ------------------------------------------------------------- per frame
    def _process_frame(self, frame: bytes) -> None:
        rec_off = self._rec_offset
        data_off = self._rec_data_off
        ridx = self._rec_index
        self.packet_count += 1

        if len(frame) < ETHERNET_HDR + IP_HDR_MIN:
            raise PcapError(
                REASON_PACKET_SHORT,
                f"记录 #{ridx} 帧长 {len(frame)} < {ETHERNET_HDR + IP_HDR_MIN}（以太网+IPv4 头）",
                offset=rec_off,
                record=ridx,
                byte_offset=data_off + len(frame),
                extra={"frame_len": len(frame)},
            )

        ethertype = struct.unpack_from(">H", frame, 12)[0]
        if ethertype != ETHERTYPE_IPV4:
            raise PcapError(
                REASON_BAD_ETHERTYPE,
                f"记录 #{ridx} 以太类型 0x{ethertype:04x} 不是 IPv4 0x0800",
                offset=rec_off,
                record=ridx,
                byte_offset=data_off + 12,
                extra={"ethertype": f"0x{ethertype:04x}"},
            )

        ip = frame[ETHERNET_HDR:]
        version = ip[0] >> 4
        ihl = (ip[0] & 0x0F) * 4
        if version != 4 or ihl < IP_HDR_MIN or ihl > len(ip):
            raise PcapError(
                REASON_BAD_IP_HEADER,
                f"记录 #{ridx} IPv4 头非法 version={version} ihl={ihl} frame_ip_bytes={len(ip)}",
                offset=rec_off,
                record=ridx,
                byte_offset=data_off + ETHERNET_HDR,
                extra={"version": version, "ihl": ihl},
            )

        total = struct.unpack_from(">H", ip, 2)[0]
        if total < ihl:
            raise PcapError(
                REASON_BAD_IP_HEADER,
                f"记录 #{ridx} IPv4 total_length={total} < IHL={ihl}",
                offset=rec_off,
                record=ridx,
                byte_offset=data_off + ETHERNET_HDR + 2,
                extra={"total_length": total, "ihl": ihl},
            )
        if total > len(ip):
            raise PcapError(
                REASON_IP_RANGE,
                f"记录 #{ridx} IPv4 total_length={total} 超出本帧 IP 字节 {len(ip)}（去填充后越界/残缺）",
                offset=rec_off,
                record=ridx,
                byte_offset=data_off + ETHERNET_HDR + 2,
                extra={"total_length": total, "captured_ip_bytes": len(ip)},
            )

        ip_header = ip[:ihl]
        if not ip_checksum_valid(ip_header):
            raise PcapError(
                REASON_BAD_IP_CHECKSUM,
                f"记录 #{ridx} IPv4 头校验和错误",
                offset=rec_off,
                record=ridx,
                byte_offset=data_off + ETHERNET_HDR + 10,
            )

        proto = ip[9]
        if proto != IPPROTO_UDP:
            raise PcapError(
                REASON_NON_UDP,
                f"记录 #{ridx} IPv4 协议号 {proto} 不是 UDP(17)",
                offset=rec_off,
                record=ridx,
                byte_offset=data_off + ETHERNET_HDR + 9,
                extra={"protocol": proto},
            )

        flags_frag = struct.unpack_from(">H", ip, 6)[0]
        df = bool(flags_frag & 0x4000)
        mf = bool(flags_frag & 0x2000)
        frag_off = (flags_frag & 0x1FFF) * 8
        ip_id = struct.unpack_from(">H", ip, 4)[0]
        src_ip = bytes(ip[12:16])
        dst_ip = bytes(ip[16:20])

        seg_payload = ip[ihl:total]   # this fragment's payload (IP payload)
        frag_len = len(seg_payload)
        is_fragment = mf or frag_off != 0

        if is_fragment and df:
            raise PcapError(
                REASON_DF_FRAGMENT,
                f"记录 #{ridx} 的 IPv4 分片（offset={frag_off} mf={int(mf)}）置了 DF 位",
                offset=rec_off,
                record=ridx,
                byte_offset=data_off + ETHERNET_HDR + 6,
                extra={"fragment_offset": frag_off, "mf": mf, "df": True},
            )

        if frag_len == 0:
            raise PcapError(
                REASON_EMPTY_FRAGMENT,
                f"记录 #{ridx} 分片 offset={frag_off} 的载荷为空",
                offset=rec_off,
                record=ridx,
                byte_offset=data_off + ETHERNET_HDR + 2,
                extra={"fragment_offset": frag_off},
            )

        if mf and frag_len % 8 != 0:
            raise PcapError(
                REASON_FRAG_ALIGN,
                f"记录 #{ridx} 非末片 offset={frag_off} 载荷 {frag_len} 字节不是 8 的倍数",
                offset=rec_off,
                record=ridx,
                byte_offset=data_off + ETHERNET_HDR + 2,
                extra={"fragment_offset": frag_off, "fragment_length": frag_len},
            )

        if frag_off + frag_len > IP_MAX_TOTAL:
            raise PcapError(
                REASON_TOO_LARGE,
                f"记录 #{ridx} 分片区间 [{frag_off},{frag_off + frag_len}) 超过 {IP_MAX_TOTAL}",
                offset=rec_off,
                record=ridx,
                byte_offset=data_off + ETHERNET_HDR + 6,
                extra={"end": frag_off + frag_len},
            )

        key = (src_ip, dst_ip, ip_id)
        group = self.groups.get(key)
        if group is None:
            group = _Group(key=key, src_ip=src_ip, dst_ip=dst_ip, ip_id=ip_id, ihl_first=ihl)
            self.groups[key] = group
        if group.first_rec_offset < 0:
            group.first_rec_offset = rec_off
        group.last_rec_offset = rec_off
        group.last_rec_index = ridx

        # The fragment at offset 0 carries the UDP header.
        if frag_off == 0:
            if frag_len < UDP_HDR:
                raise PcapError(
                    REASON_BAD_UDP_HEADER,
                    f"记录 #{ridx} 首片载荷 {frag_len} 字节不足 UDP 头",
                    offset=rec_off,
                    record=ridx,
                    byte_offset=data_off + ihl,
                )
            sport, dport, udp_len, udp_cksum = struct.unpack_from(">HHHH", seg_payload, 0)
            group.udp_tuple = (sport, dport)
            group.udp_length = udp_len
            group.udp_checksum = udp_cksum
            group.udp_field_offset = data_off + ETHERNET_HDR + ihl + 6

        if not group.has_last and not mf:
            group.has_last = True
            group.last_end = frag_off + frag_len
        elif not mf:
            # A second last fragment (retransmission) must agree on the end.
            if group.last_end and group.last_end != frag_off + frag_len:
                raise PcapError(
                    REASON_OVERLAP_CONFLICT,
                    f"记录 #{ridx} 末片终点 {frag_off + frag_len} 与先前末片 {group.last_end} 冲突",
                    offset=rec_off,
                    record=ridx,
                    byte_offset=data_off + ETHERNET_HDR + 6,
                )
            group.has_last = True
            group.last_end = frag_off + frag_len

        # A group that already emitted its block only receives retransmitted
        # fragments (or a conflicting replay).  Validate against the canonical
        # segment instead of storing ranges that would never be released.
        if group.emitted:
            self._check_retransmit(group, frag_off, frag_off + frag_len,
                                   seg_payload, rec_off, ridx)
            return

        self._insert_range(group, frag_off, frag_off + frag_len, seg_payload, rec_off, ridx)

        if self._group_complete(group):
            self._emit_group(group, rec_off, ridx)

    def _canonical_segment(self, group: _Group) -> bytes:
        """Rebuild the exact reassembled UDP segment (header + block payload)."""
        block = group.block
        if block is None:
            return b""
        if block.payload is not None:
            payload = block.payload
        elif block.spool:
            with open(block.spool, "rb") as fh:
                payload = fh.read()
        else:
            payload = b""
        sport, dport = group.udp_tuple or (0, 0)
        header = struct.pack(
            ">HHHH", sport, dport, group.udp_length or UDP_HDR + len(payload),
            group.udp_checksum if group.udp_checksum >= 0 else 0,
        )
        return header + payload

    def _check_retransmit(
        self,
        group: _Group,
        start: int,
        end: int,
        data: bytes,
        rec_off: int,
        ridx: int,
    ) -> None:
        canonical = self._canonical_segment(group)
        if end > len(canonical) or start >= len(canonical):
            raise PcapError(
                REASON_OVERLAP_CONFLICT,
                f"记录 #{ridx} 已齐组 ip_id={group.ip_id} 的重传分片区间 "
                f"[{start},{end}) 超出已重组长度 {len(canonical)}",
                offset=rec_off,
                record=ridx,
                byte_offset=rec_off + ETHERNET_HDR + IP_HDR_MIN + start,
            )
        if canonical[start:end] != data:
            first_bad = next(
                (k for k in range(len(data)) if canonical[start + k] != data[k]), 0
            )
            raise PcapError(
                REASON_OVERLAP_CONFLICT,
                f"记录 #{ridx} 已齐组 ip_id={group.ip_id} 的重传分片与已合并字节冲突 "
                f"(偏移 {start + first_bad})",
                offset=rec_off,
                record=ridx,
                byte_offset=rec_off + ETHERNET_HDR + IP_HDR_MIN + start + first_bad,
                extra={"group": group.key[2], "overlap_start": start},
            )
        self.duplicate_fragments += 1

    # ------------------------------------------------------------- range merge
    def _store_piece(self, piece: bytes) -> _Fragment:
        n = len(piece)
        where = self.account.charge(n)
        if where == "disk":
            ref = self._write_frag_spill(piece)
            return _Fragment(start=0, end=0, spool=ref, where="disk", data=None)  # start patched by caller
        return _Fragment(start=0, end=0, data=piece, where="mem")

    def _write_frag_spill(self, piece: bytes) -> Tuple[str, int, int]:
        if self._frag_fh is None:
            os.makedirs(self.tmp_dir or ".", exist_ok=True)
            self._frag_spill_path = os.path.join(
                self.tmp_dir, f"pcap-frag-{self.tag}-{os.getpid()}.spill"
            )
            self._frag_fh = open(self._frag_spill_path, "ab")
        off = self._frag_fh.tell()
        self._frag_fh.write(piece)
        # Flush so overlap checks that re-open the spill path see the bytes
        # even for tiny captures that never fill the Python buffer.
        self._frag_fh.flush()
        return (self._frag_spill_path, off, len(piece))

    def _read_frag(self, f: _Fragment) -> bytes:
        if f.spool is not None and self._frag_fh is not None:
            try:
                self._frag_fh.flush()
            except OSError:
                pass
        return f.read()

    def _insert_range(
        self,
        group: _Group,
        start: int,
        end: int,
        data: bytes,
        rec_off: int,
        ridx: int,
    ) -> None:
        """Insert [start,end), merging equal overlaps; raise on byte conflicts."""
        # Build the list of non-overlapping pieces still missing after comparing
        # against every existing range.  Existing ranges are kept disjoint.
        pieces: List[Tuple[int, int, bytes]] = [(start, end, data)]
        for existing in list(group.fragments):
            ex_s, ex_e = existing.start, existing.end
            new_pieces: List[Tuple[int, int, bytes]] = []
            ex_bytes = None

            def existing_bytes() -> bytes:
                nonlocal ex_bytes
                if ex_bytes is None:
                    ex_bytes = self._read_frag(existing)
                return ex_bytes

            for ps, pe, pdata in pieces:
                # Intersection with this existing range.
                ov_s = max(ps, ex_s)
                ov_e = min(pe, ex_e)
                if ov_s >= ov_e:
                    new_pieces.append((ps, pe, pdata))
                    continue
                # Compare overlapping bytes.  pdata maps ps..pe; existing maps ex_s..ex_e.
                new_ov = pdata[ov_s - ps : ov_e - ps]
                old_all = existing_bytes()
                old_ov = old_all[ov_s - ex_s : ov_e - ex_s]
                if new_ov != old_ov:
                    conflict_byte = ov_s
                    file_byte = rec_off + ETHERNET_HDR + 20 + (conflict_byte - start)
                    raise PcapError(
                        REASON_OVERLAP_CONFLICT,
                        f"记录 #{ridx} 分片 [{start},{end}) 与已有分片 [{ex_s},{ex_e}) "
                        f"在偏移 {ov_s} 处字节不一致",
                        offset=rec_off,
                        record=ridx,
                        byte_offset=file_byte,
                        extra={
                            "overlap_start": ov_s,
                            "overlap_end": ov_e,
                            "group": group.key[2],
                        },
                    )
                # Equal overlap: keep only the non-overlapping parts.
                if ps < ov_s:
                    new_pieces.append((ps, ov_s, pdata[: ov_s - ps]))
                if ov_e < pe:
                    new_pieces.append((ov_e, pe, pdata[ov_e - ps :]))
                self.duplicate_fragments += 1
            pieces = new_pieces

        for ps, pe, pdata in pieces:
            if pe <= ps:
                continue
            frag = self._store_piece(pdata)
            frag.start = ps
            frag.end = pe
            frag.rec_offset = rec_off
            frag.rec_index = ridx
            group.fragments.append(frag)
        group.fragments.sort(key=lambda f: f.start)

    def _group_complete(self, group: _Group) -> bool:
        if not group.has_last or group.last_end <= 0:
            return False
        covered = 0
        for f in group.fragments:
            if f.start > covered:
                return False
            covered = max(covered, f.end)
        return covered >= group.last_end

    def _missing_ranges(self, group: _Group) -> List[Tuple[int, int]]:
        gaps: List[Tuple[int, int]] = []
        covered = 0
        for f in sorted(group.fragments, key=lambda x: x.start):
            if f.start > covered:
                gaps.append((covered, f.start))
            covered = max(covered, f.end)
        if covered < group.last_end:
            gaps.append((covered, group.last_end))
        return gaps

    # ------------------------------------------------------------- emission
    def _assemble(self, group: _Group) -> bytes:
        buf = bytearray(group.last_end)
        for f in group.fragments:
            chunk = self._read_frag(f)
            buf[f.start : f.end] = chunk
        return bytes(buf)

    def _emit_group(self, group: _Group, rec_off: int, ridx: int) -> None:
        segment = self._assemble(group)
        group.emitted = True
        group.completed_record = ridx
        group.completion_seq = self._block_seq
        self.completion_order.append(group)

        if group.udp_tuple is None:
            raise PcapError(
                REASON_BAD_UDP_HEADER,
                f"重组组 ip_id={group.ip_id} 缺少偏移 0 的 UDP 首片",
                offset=group.first_rec_offset,
                record=group.last_rec_index,
            )
        sport, dport = group.udp_tuple
        if group.udp_length < UDP_HDR or group.udp_length != len(segment):
            raise PcapError(
                REASON_BAD_UDP_HEADER,
                f"UDP 长度字段 {group.udp_length} 与重组段长度 {len(segment)} 不一致 "
                f"(ip_id={group.ip_id})",
                offset=group.udp_field_offset - 6 if group.udp_field_offset > 0 else group.first_rec_offset,
                record=group.first_rec_offset and -1 or -1,
                byte_offset=group.udp_field_offset,
                extra={"udp_length": group.udp_length, "assembled": len(segment)},
            )
        if group.udp_checksum == 0:
            raise PcapError(
                REASON_ZERO_UDP_CHECKSUM,
                f"UDP 四元组 {group.src_ip.decode('latin1')}:{sport}->"
                f"{group.dst_ip.decode('latin1')}:{dport} 校验和为 0",
                offset=group.first_rec_offset,
                record=-1,
                byte_offset=group.udp_field_offset,
            )
        if not udp_checksum_valid(group.src_ip, group.dst_ip, segment):
            raise PcapError(
                REASON_BAD_UDP_CHECKSUM,
                f"UDP 校验和验证失败 ip_id={group.ip_id} "
                f"{_ip_str(group.src_ip)}:{sport} -> {_ip_str(group.dst_ip)}:{dport}",
                offset=group.first_rec_offset,
                record=-1,
                byte_offset=group.udp_field_offset,
            )

        payload = segment[UDP_HDR : group.udp_length]
        if len(payload) > MAX_UDP_PAYLOAD:
            raise PcapError(
                REASON_TOO_LARGE,
                f"UDP 载荷 {len(payload)} 超过 {MAX_UDP_PAYLOAD}",
                offset=group.first_rec_offset,
                byte_offset=group.udp_field_offset,
            )

        digest = hashlib.sha256(payload).hexdigest()
        idx = self._block_seq
        self._block_seq += 1
        where = self.account.charge(len(payload))
        block = PcapBlock(
            index=idx,
            length=len(payload),
            sha256=digest,
            src_ip=_ip_str(group.src_ip),
            dst_ip=_ip_str(group.dst_ip),
            src_port=sport,
            dst_port=dport,
            ip_id=group.ip_id,
            completed_record=ridx,
            first_record_offset=group.first_rec_offset,
            hold_where=where,
        )
        if where == "disk":
            if not self.tmp_dir:
                # Account asked for disk but no directory was configured; fall
                # back to RAM so library callers still work.
                block.payload = payload
                block.hold_where = "mem"
            else:
                path = os.path.join(self.tmp_dir, f"pcap-block-{self.tag}-{idx}.bin")
                with open(path, "wb") as fh:
                    fh.write(payload)
                    fh.flush()
                    os.fsync(fh.fileno())
                block.spool = path
        else:
            block.payload = payload
        self.blocks.append(block)
        group.block = block

        # Fragment bytes are no longer needed: release their accounting and
        # drop RAM references.  The append-only fragment spill is reclaimed by
        # discard()/close() once the whole document is finalized.
        for f in group.fragments:
            self.account.release(f.length, f.where)
            f.data = None
        group.fragments.clear()

    # ------------------------------------------------------------- finish
    def finish(self) -> PcapDocument:
        if self._closed:
            return self._document()
        if self.phase == "global":
            if self.pos == 0 and not self.buf:
                raise PcapError(REASON_EMPTY, "pcap 流为空：没有全局头也没有记录", offset=0)
            raise PcapError(
                REASON_TRUNCATED,
                f"pcap 全局头截断：需要 24 字节，仅有 {len(self.buf)} 字节",
                offset=0,
                byte_offset=self.pos + len(self.buf),
            )
        if self.phase == "head" and self.buf:
            raise PcapError(
                REASON_TRUNCATED,
                f"记录头截断：需要 16 字节，仅有 {len(self.buf)} 字节",
                offset=self.pos,
                byte_offset=self.pos + len(self.buf),
            )
        if self.phase == "data":
            have = len(self.buf)
            raise PcapError(
                REASON_TRUNCATED,
                f"记录 #{self._rec_index} 数据截断：声明 {self._incl} 字节，实收 {have}",
                offset=self._rec_offset,
                record=self._rec_index,
                byte_offset=self._rec_data_off + have,
                extra={"declared": self._incl, "received": have},
            )

        for group in self.groups.values():
            if not group.emitted:
                gaps = self._missing_ranges(group)
                raise PcapError(
                    REASON_INCOMPLETE,
                    f"ip_id={group.ip_id} {_ip_str(group.src_ip)}-> {_ip_str(group.dst_ip)} "
                    f"分片未齐，缺口 {gaps[:8]}（共 {len(gaps)} 段）",
                    offset=group.last_rec_offset or group.first_rec_offset,
                    record=group.last_rec_index,
                    extra={"gaps": gaps[:16], "ip_id": group.ip_id},
                )

        self._close_frag_spill()
        self._closed = True
        return self._document()

    def _document(self) -> PcapDocument:
        return PcapDocument(
            blocks=list(self.blocks),  # own list: discard() may clear the internal one
            endian=self.endian or ">",
            linktype=self.linktype,
            snaplen=self.snaplen,
            record_count=self.record_count,
            packet_count=self.packet_count,
            group_count=len(self.groups),
            duplicate_fragments=self.duplicate_fragments,
        )

    def _close_frag_spill(self) -> None:
        if self._frag_fh is not None:
            try:
                self._frag_fh.flush()
                os.fsync(self._frag_fh.fileno())
                self._frag_fh.close()
            except OSError:
                pass
            self._frag_fh = None

    def discard(self) -> None:
        """Release all spill files and accounting (reject / disconnect path)."""
        self._close_frag_spill()
        if self._frag_spill_path:
            try:
                os.unlink(self._frag_spill_path)
            except FileNotFoundError:
                pass
            self._frag_spill_path = None
        for block in self.blocks:
            if block.spool:
                try:
                    os.unlink(block.spool)
                except FileNotFoundError:
                    pass
                block.spool = None
        self.blocks.clear()
        self.groups.clear()


def parse_pcap_bytes(data: bytes, tmp_dir: Optional[str] = None) -> PcapDocument:
    """Convenience one-shot parser used by tests and the sample self-check."""
    r = PcapReassembler(tmp_dir=tmp_dir, account=RamAccount(), tag="oneshot")
    r.feed(data)
    return r.finish()


def _ip_str(raw: bytes) -> str:
    return ".".join(str(b) for b in raw)


# ---------------------------------------------------------------- writing
def pcap_global_header(endian: str = ">", network: int = LINKTYPE_ETHERNET,
                       snaplen: int = 65535) -> bytes:
    magic = PCAP_MAGIC_USEC_BE if endian == ">" else PCAP_MAGIC_USEC_LE
    return magic + struct.pack(endian + "HHIIII", 2, 4, 0, 0, snaplen, network)


def pcap_record(frame: bytes, ts_sec: int = 0, ts_usec: int = 0,
                endian: str = ">", orig_len: Optional[int] = None) -> bytes:
    return struct.pack(
        endian + "IIII", ts_sec, ts_usec, len(frame), len(frame) if orig_len is None else orig_len
    ) + frame


DEFAULT_SRC_IP = bytes([10, 20, 30, 40])
DEFAULT_DST_IP = bytes([10, 20, 30, 41])
DEFAULT_SRC_MAC = bytes([0x02, 0x42, 0x0A, 0x14, 0x1E, 0x28])
DEFAULT_DST_MAC = bytes([0x02, 0x42, 0x0A, 0x14, 0x1E, 0x29])


def ethernet_frame(ip_packet: bytes, *, src_mac: bytes = DEFAULT_SRC_MAC,
                   dst_mac: bytes = DEFAULT_DST_MAC,
                   ethertype: int = ETHERTYPE_IPV4, pad: bool = True) -> bytes:
    frame = dst_mac + src_mac + struct.pack(">H", ethertype) + ip_packet
    if pad and len(frame) < 60:
        frame += b"\x00" * (60 - len(frame))
    return frame


def build_udp_segment(
    payload: bytes,
    *,
    src_ip: bytes = DEFAULT_SRC_IP,
    dst_ip: bytes = DEFAULT_DST_IP,
    src_port: int = 49152,
    dst_port: int = 51001,
) -> Tuple[bytes, int]:
    """Return a complete UDP segment with a valid, non-zero checksum.

    The source port is nudged when the naive checksum would serialize as zero
    (IPv4 permits a zero UDP checksum, but this archive requires non-zero).
    """
    ulen = UDP_HDR + len(payload)
    sport = src_port
    while True:
        zero_hdr = struct.pack(">HHHH", sport, dst_port, ulen, 0)
        seg0 = zero_hdr + payload
        cksum = udp_checksum(src_ip, dst_ip, seg0)
        if cksum != 0:
            break
        sport += 1
        if sport > 65535:
            sport = 32768
            dst_port += 1
            if dst_port > 65535:
                cksum = 0xFFFF  # mathematically accepted by the verify path
                break
    hdr = struct.pack(">HHHH", sport, dst_port, ulen, cksum)
    return hdr + payload, sport


def build_ip_packet(
    ip_payload: bytes,
    *,
    ip_id: int,
    fragment_offset: int = 0,
    more_fragments: bool = False,
    dont_fragment: bool = False,
    src_ip: bytes = DEFAULT_SRC_IP,
    dst_ip: bytes = DEFAULT_DST_IP,
    protocol: int = IPPROTO_UDP,
    ttl: int = 64,
    total_length: Optional[int] = None,
    checksum: Optional[int] = None,
) -> bytes:
    """Build one IPv4 packet (header + payload) with correct header checksum."""
    flags_frag = (fragment_offset // 8) & 0x1FFF
    if more_fragments:
        flags_frag |= 0x2000
    if dont_fragment:
        flags_frag |= 0x4000
    total = total_length if total_length is not None else IP_HDR_MIN + len(ip_payload)
    if checksum is None:
        probe = struct.pack(
            ">BBHHHBBH4s4s", 0x45, 0, total, ip_id & 0xFFFF, flags_frag,
            ttl, protocol, 0, src_ip, dst_ip,
        )
        checksum = ip_header_checksum(probe)
    return struct.pack(
        ">BBHHHBBH4s4s", 0x45, 0, total, ip_id & 0xFFFF, flags_frag,
        ttl, protocol, checksum, src_ip, dst_ip,
    ) + ip_payload


def fragment_udp_payload(
    payload: bytes,
    mtu: int,
    *,
    ip_id: int,
    src_ip: bytes = DEFAULT_SRC_IP,
    dst_ip: bytes = DEFAULT_DST_IP,
    src_port: int = 49152,
    dst_port: int = 51001,
    pad_frames: bool = True,
) -> List[bytes]:
    """Fragment one block (UDP payload) into a list of Ethernet frames.

    Each returned frame is a complete Ethernet/IPv4/UDP fragment ready to be
    wrapped in a pcap record.  Non-last IP fragment payloads are 8-byte
    aligned; the MTU is the IPv4 link MTU (IP total length never exceeds it).
    """
    if not isinstance(mtu, int) or not (MTU_MIN <= mtu <= MTU_MAX):
        raise PcapError(REASON_BAD_MTU, reason_text(REASON_BAD_MTU), offset=0)
    if len(payload) > MAX_UDP_PAYLOAD:
        raise PcapError(
            REASON_BLOCK_TOO_LARGE,
            f"块长度 {len(payload)} > {MAX_UDP_PAYLOAD}",
            offset=0,
            extra={"length": len(payload), "limit": MAX_UDP_PAYLOAD},
        )
    segment, _sport = build_udp_segment(
        payload, src_ip=src_ip, dst_ip=dst_ip, src_port=src_port, dst_port=dst_port
    )
    max_frag_payload = mtu - IP_HDR_MIN
    aligned = (max_frag_payload // 8) * 8
    if aligned < 8:
        aligned = 8
    frames: List[bytes] = []
    offset = 0
    total_len = len(segment)
    while offset < total_len:
        remaining = total_len - offset
        if remaining > max_frag_payload:
            chunk_len = min(aligned, remaining)
            more = True
        else:
            chunk_len = remaining
            more = False
        chunk = segment[offset : offset + chunk_len]
        ip_pkt = build_ip_packet(
            chunk,
            ip_id=ip_id,
            fragment_offset=offset,
            more_fragments=more,
            src_ip=src_ip,
            dst_ip=dst_ip,
        )
        frames.append(ethernet_frame(ip_pkt, pad=pad_frames))
        offset += chunk_len
    return frames


def export_pcap_plan(lengths: Sequence[int], mtu: int) -> Tuple[int, int]:
    """Return ``(total_pcap_bytes, record_count)`` for blocks of given lengths."""
    if not isinstance(mtu, int) or not (MTU_MIN <= mtu <= MTU_MAX):
        raise PcapError(REASON_BAD_MTU, reason_text(REASON_BAD_MTU), offset=0)
    total = len(pcap_global_header())
    records = 0
    for i, block_len in enumerate(lengths):
        if block_len > MAX_UDP_PAYLOAD:
            raise PcapError(
                REASON_BLOCK_TOO_LARGE,
                f"第 {i} 块长度 {block_len} > {MAX_UDP_PAYLOAD}",
                offset=0,
                extra={"index": i, "length": block_len},
            )
        # Fragment count mirrors fragment_udp_payload exactly.
        seg_len = UDP_HDR + block_len
        max_fp = mtu - IP_HDR_MIN
        aligned = max(8, (max_fp // 8) * 8)
        off = 0
        while off < seg_len:
            remaining = seg_len - off
            if remaining > max_fp:
                chunk_len = min(aligned, remaining)
            else:
                chunk_len = remaining
            frame_len = ETHERNET_HDR + IP_HDR_MIN + chunk_len
            if frame_len < 60:
                frame_len = 60
            total += 16 + frame_len
            records += 1
            off += chunk_len
    return total, records


def iter_export_pcap(
    blocks: Iterable[bytes],
    mtu: int,
    *,
    endian: str = ">",
    base_ts_sec: int = 1700000000,
) -> Iterator[bytes]:
    """Yield the pcap byte stream for ``blocks`` in sequence order."""
    if not isinstance(mtu, int) or not (MTU_MIN <= mtu <= MTU_MAX):
        raise PcapError(REASON_BAD_MTU, reason_text(REASON_BAD_MTU), offset=0)
    yield pcap_global_header(endian=endian)
    record_index = 0
    for block_index, payload in enumerate(blocks):
        frames = fragment_udp_payload(payload, mtu, ip_id=(block_index + 1) & 0xFFFF)
        for frame in frames:
            micros = record_index * 1000
            ts_sec = base_ts_sec + micros // 1_000_000
            ts_usec = micros % 1_000_000
            yield pcap_record(frame, ts_sec=ts_sec, ts_usec=ts_usec, endian=endian)
            record_index += 1


def build_export_pcap(blocks: Sequence[bytes], mtu: int, *, endian: str = ">") -> bytes:
    return b"".join(iter_export_pcap(blocks, mtu, endian=endian))


# ---------------------------------------------------------------- samples
def _sample_record(frame: bytes, idx: int, endian: str = ">",
                   ts_step_us: int = 1000) -> bytes:
    micros = idx * ts_step_us
    return pcap_record(
        frame,
        ts_sec=1700000000 + micros // 1_000_000,
        ts_usec=micros % 1_000_000,
        endian=endian,
    )


def _frag_records_for_payload(
    payload: bytes,
    mtu: int,
    ip_id: int,
    *,
    start_idx: int,
    endian: str = ">",
    corrupt: Optional[Dict] = None,
) -> List[bytes]:
    """Build pcap record bytes for one payload's fragments (in order).

    ``corrupt`` may tweak individual fragments by key::

        {"ip_checksum": {frag_no: True}, "udp_checksum": True (frag 0),
         "zero_udp": True, "df": {frag_no: True}, "bad_ethertype": True,
         "bad_version": True, "proto": 6, "udp_len": 999,
         "frag_len_override": ...}
    """
    frames = fragment_udp_payload(payload, mtu, ip_id=ip_id)
    # fragment_udp_payload builds valid checksums; for corruption we rebuild
    # from the segment pieces manually when needed.
    records: List[bytes] = []
    for fi, frame in enumerate(frames):
        rec_idx = start_idx + fi
        records.append(_sample_record(frame, rec_idx, endian=endian))
    return records


def build_interleaved_sample(*, endian: str = ">", mtu: int = 128) -> bytes:
    """Interleaved, out-of-order, retransmitted fragmented capture of 4 blocks.

    Four UDP payloads (250 bytes each, recognizable markers) are fragmented at
    ``mtu=128`` into 3 IP fragments each.  First/middle fragments are emitted
    round-robin across datagrams (interleaving), a first fragment is
    retransmitted verbatim (equal overlap merge), and final fragments arrive in
    datagram order so the completion order is block 0..3.  Some frames carry
    Ethernet tail padding.
    """
    payloads = []
    for i in range(4):
        marker = f"GSB-PCAP-SAMPLE-BLOCK-{i:02d}-".encode()
        body = bytearray()
        j = 0
        while len(body) < 250:
            body.extend(marker)
            body.extend(struct.pack(">I", (i << 16) | j))
            j += 1
        payloads.append(bytes(body[:250]))

    # Build the raw fragment frames per datagram with stable IP ids.
    per_dg: List[List[bytes]] = []
    for i, pl in enumerate(payloads):
        per_dg.append(fragment_udp_payload(pl, mtu, ip_id=100 + i))

    out = [pcap_global_header(endian=endian)]
    rec_no = 0

    def emit(frame: bytes) -> None:
        nonlocal rec_no
        out.append(_sample_record(frame, rec_no, endian=endian))
        rec_no += 1

    # Round 1: first fragments (offset 0) of all four datagrams.
    for i in range(4):
        emit(per_dg[i][0])
    # Retransmit d0's first fragment verbatim -> equal-overlap merge.
    emit(per_dg[0][0])
    # Round 2: middle fragments of all four.
    for i in range(4):
        if len(per_dg[i]) > 1:
            emit(per_dg[i][1])
    # Retransmit d2's middle fragment.
    if len(per_dg[2]) > 1:
        emit(per_dg[2][1])
    # Round 3: last fragments in datagram order (completion order 0..3).
    for i in range(4):
        emit(per_dg[i][-1])
    # One more duplicate of d1's last fragment (retransmission of tail).
    emit(per_dg[1][-1])
    return b"".join(out)


def _raw_frame(*, ethertype=ETHERTYPE_IPV4, ip_bytes: bytes, pad_to: int = 60,
               src_mac=DEFAULT_SRC_MAC, dst_mac=DEFAULT_DST_MAC) -> bytes:
    frame = dst_mac + src_mac + struct.pack(">H", ethertype) + ip_bytes
    if pad_to and len(frame) < pad_to:
        frame += b"\x00" * (pad_to - len(frame))
    return frame


def _udp_packet_bytes(payload: bytes, *, sport=40000, dport=5000, ip_id=7,
                      udp_cksum: Optional[int] = None, zero_udp=False,
                      udp_len: Optional[int] = None, ip_cksum: Optional[int] = None,
                      proto=IPPROTO_UDP, version_ihl=0x45, total=None,
                      flags_frag=0, src_ip=DEFAULT_SRC_IP, dst_ip=DEFAULT_DST_IP,
                      dont_fragment=False) -> bytes:
    ulen = udp_len if udp_len is not None else UDP_HDR + len(payload)
    if zero_udp:
        cksum = 0
    elif udp_cksum is not None:
        cksum = udp_cksum
    else:
        seg0 = struct.pack(">HHHH", sport, dport, ulen, 0) + payload
        cksum = udp_checksum(src_ip, dst_ip, seg0)
    udp_seg = struct.pack(">HHHH", sport, dport, ulen, cksum) + payload
    if total is None:
        total = IP_HDR_MIN + len(udp_seg)
    ff = flags_frag
    if dont_fragment:
        ff |= 0x4000
    probe = struct.pack(
        ">BBHHHBBH4s4s", version_ihl, 0, total, ip_id, ff, 64, proto,
        0, src_ip, dst_ip,
    )
    ic = ip_header_checksum(probe) if ip_cksum is None else ip_cksum
    return struct.pack(
        ">BBHHHBBH4s4s", version_ihl, 0, total, ip_id, ff, 64, proto,
        ic, src_ip, dst_ip,
    ) + udp_seg


def build_malformed_sample(name: str) -> bytes:
    """Build one named malformed pcap.  See :data:`MALFORMED_SAMPLES`."""
    g = pcap_global_header()
    if name == "empty":
        return b""
    if name == "bad_magic":
        return b"BADMAGIC" + b"\x00" * 16  # 24-byte global header, bad magic
    if name == "nano_magic":
        return PCAP_MAGIC_NSEC_BE + struct.pack(">HHIIII", 2, 4, 0, 0, 65535, 1)
    if name == "bad_linktype":
        hdr = PCAP_MAGIC_USEC_BE + struct.pack(">HHIIII", 2, 4, 0, 0, 65535, 101)
        return hdr
    if name == "bad_ethertype":
        ip = _udp_packet_bytes(b"hello")
        frame = _raw_frame(ethertype=0x86DD, ip_bytes=ip)
        return g + pcap_record(frame, 0, 0)
    if name == "bad_ip_version":
        ip = _udp_packet_bytes(b"hello", version_ihl=0x65)
        frame = _raw_frame(ip_bytes=ip)
        return g + pcap_record(frame)
    if name == "truncated_record":
        # Record header declares 200 bytes; only 40 frame bytes follow.
        frame = _raw_frame(ip_bytes=_udp_packet_bytes(b"x" * 10))[:40]
        return g + struct.pack(">IIII", 0, 0, 200, 200) + frame
    if name == "ip_length_oob":
        ip = _udp_packet_bytes(b"hello", total=400)  # claims 400, frame has ~40
        frame = _raw_frame(ip_bytes=ip)
        return g + pcap_record(frame)
    if name == "bad_ip_checksum":
        ip = _udp_packet_bytes(b"hello", ip_cksum=0xDEAD)
        frame = _raw_frame(ip_bytes=ip)
        return g + pcap_record(frame)
    if name == "non_udp":
        ip = _udp_packet_bytes(b"tcp-ish", proto=6)
        frame = _raw_frame(ip_bytes=ip)
        return g + pcap_record(frame)
    if name == "bad_udp_checksum":
        ip = _udp_packet_bytes(b"hello", udp_cksum=0x1234)
        frame = _raw_frame(ip_bytes=ip)
        return g + pcap_record(frame)
    if name == "zero_udp_checksum":
        ip = _udp_packet_bytes(b"hello", zero_udp=True)
        frame = _raw_frame(ip_bytes=ip)
        return g + pcap_record(frame)
    if name == "bad_udp_length":
        ip = _udp_packet_bytes(b"hello", udp_len=999)
        frame = _raw_frame(ip_bytes=ip)
        return g + pcap_record(frame)
    if name == "df_fragment":
        # Two fragments of one datagram, both carrying DF (first also MF).
        payload = b"A" * 200
        seg, _ = build_udp_segment(payload, src_port=40001)
        f0 = build_ip_packet(seg[:64], ip_id=42, fragment_offset=0,
                            more_fragments=True, dont_fragment=True)
        f1 = build_ip_packet(seg[64:], ip_id=42, fragment_offset=64,
                            more_fragments=False, dont_fragment=True)
        return g + pcap_record(_raw_frame(ip_bytes=f0)) + pcap_record(_raw_frame(ip_bytes=f1))
    if name == "empty_fragment":
        # MF fragment with zero IP payload (total == IHL).
        ip = build_ip_packet(b"", ip_id=43, fragment_offset=0, more_fragments=True)
        frame = _raw_frame(ip_bytes=ip)
        return g + pcap_record(frame)
    if name == "frag_not_8_aligned":
        seg, _ = build_udp_segment(b"B" * 100, src_port=40002)
        # Non-last fragment payload of 20 bytes (not multiple of 8).
        f0 = build_ip_packet(seg[:20], ip_id=44, fragment_offset=0, more_fragments=True)
        f1 = build_ip_packet(seg[20:], ip_id=44, fragment_offset=20, more_fragments=False)
        return g + pcap_record(_raw_frame(ip_bytes=f0)) + pcap_record(_raw_frame(ip_bytes=f1))
    if name == "too_large":
        # Fragment at the maximum offset with a payload that runs past 65535.
        f0 = build_ip_packet(b"C" * 16, ip_id=45, fragment_offset=65528,
                             more_fragments=False)
        return g + pcap_record(_raw_frame(ip_bytes=f0))
    if name == "overlap_conflict":
        seg_a, _ = build_udp_segment(b"D" * 120, src_port=40003)
        seg_b, _ = build_udp_segment(b"E" * 120, src_port=40003)
        f0a = build_ip_packet(seg_a[:64], ip_id=46, fragment_offset=0, more_fragments=True)
        f0b = build_ip_packet(seg_b[:64], ip_id=46, fragment_offset=0, more_fragments=True)
        f1 = build_ip_packet(seg_a[64:], ip_id=46, fragment_offset=64, more_fragments=False)
        return (
            g
            + pcap_record(_raw_frame(ip_bytes=f0a))
            + pcap_record(_raw_frame(ip_bytes=f0b))
            + pcap_record(_raw_frame(ip_bytes=f1))
        )
    if name == "incomplete":
        seg, _ = build_udp_segment(b"F" * 200, src_port=40004)
        f0 = build_ip_packet(seg[:64], ip_id=47, fragment_offset=0, more_fragments=True)
        f2 = build_ip_packet(seg[128:], ip_id=47, fragment_offset=128, more_fragments=False)
        return g + pcap_record(_raw_frame(ip_bytes=f0)) + pcap_record(_raw_frame(ip_bytes=f2))
    raise KeyError(f"unknown malformed sample: {name}")


# name -> (Chinese title, expected reason)
MALFORMED_SAMPLES: Dict[str, Tuple[str, str]] = {
    "empty": ("空流", REASON_EMPTY),
    "bad_magic": ("坏魔数", REASON_BAD_MAGIC),
    "nano_magic": ("纳秒魔数", REASON_BAD_MAGIC),
    "bad_linktype": ("非以太网链路", REASON_BAD_LINKTYPE),
    "bad_ethertype": ("非 IPv4 以太类型", REASON_BAD_ETHERTYPE),
    "truncated_record": ("记录截断越界", REASON_TRUNCATED),
    "ip_length_oob": ("IP 长度越界", REASON_IP_RANGE),
    "bad_ip_version": ("坏 IP 版本头", REASON_BAD_IP_HEADER),
    "bad_ip_checksum": ("坏 IPv4 校验和", REASON_BAD_IP_CHECKSUM),
    "non_udp": ("非 UDP 协议", REASON_NON_UDP),
    "bad_udp_checksum": ("坏 UDP 校验和", REASON_BAD_UDP_CHECKSUM),
    "zero_udp_checksum": ("零 UDP 校验和", REASON_ZERO_UDP_CHECKSUM),
    "bad_udp_length": ("坏 UDP 长度", REASON_BAD_UDP_HEADER),
    "df_fragment": ("DF 分片", REASON_DF_FRAGMENT),
    "empty_fragment": ("空片", REASON_EMPTY_FRAGMENT),
    "frag_not_8_aligned": ("非末片非 8 倍数", REASON_FRAG_ALIGN),
    "too_large": ("重组超 65535", REASON_TOO_LARGE),
    "overlap_conflict": ("重叠冲突", REASON_OVERLAP_CONFLICT),
    "incomplete": ("分片未齐", REASON_INCOMPLETE),
}

INTERLEAVED_SAMPLE = "interleaved"


def sample_catalog() -> List[Dict]:
    return [
        {
            "name": INTERLEAVED_SAMPLE,
            "title": "交错分片慢流样包（4 块 · 乱序 + 重传 + 填充）",
            "kind": "valid",
            "reason": "",
            "url": f"/api/pcap/samples/{INTERLEAVED_SAMPLE}.pcap",
        }
    ] + [
        {
            "name": name,
            "title": title,
            "kind": "malformed",
            "reason": expected,
            "reason_text": reason_text(expected),
            "url": f"/api/pcap/samples/{name}.pcap",
        }
        for name, (title, expected) in MALFORMED_SAMPLES.items()
    ]


def build_sample(name: str) -> bytes:
    if name == INTERLEAVED_SAMPLE:
        return build_interleaved_sample()
    return build_malformed_sample(name)
