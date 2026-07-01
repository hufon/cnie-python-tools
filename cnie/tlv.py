from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Iterator, Optional


@dataclass(frozen=True)
class TLV:
    tag: int
    value: bytes
    start: int
    end: int
    header_end: int

    @property
    def encoded(self) -> bytes:
        return encode_tag(self.tag) + encode_len(len(self.value)) + self.value

    @property
    def children(self) -> list["TLV"]:
        try:
            return parse_tlvs(self.value)
        except ValueError:
            return []


def encode_len(n: int) -> bytes:
    if n < 0:
        raise ValueError("Negative TLV length")
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if len(raw) > 3:
        raise ValueError(f"Length too large for this project: {n}")
    return bytes([0x80 | len(raw)]) + raw


def encode_tag(tag: int) -> bytes:
    if tag < 0:
        raise ValueError("Negative tag")
    if tag <= 0xFF:
        return bytes([tag])
    return tag.to_bytes((tag.bit_length() + 7) // 8, "big")


def tlv(tag: int, value: bytes) -> bytes:
    return encode_tag(tag) + encode_len(len(value)) + value


def read_tag(data: bytes, i: int) -> tuple[int, int]:
    if i >= len(data):
        raise ValueError("Missing tag")
    first = data[i]
    i += 1
    tag_bytes = bytes([first])
    if (first & 0x1F) == 0x1F:
        while True:
            if i >= len(data):
                raise ValueError("Truncated multi-byte tag")
            b = data[i]
            i += 1
            tag_bytes += bytes([b])
            if (b & 0x80) == 0:
                break
    return int.from_bytes(tag_bytes, "big"), i


def read_len(data: bytes, i: int) -> tuple[int, int]:
    if i >= len(data):
        raise ValueError("Missing length")
    b = data[i]
    i += 1
    if b < 0x80:
        return b, i
    n = b & 0x7F
    if n == 0:
        raise ValueError("Indefinite BER length is not supported")
    if i + n > len(data):
        raise ValueError("Truncated length")
    return int.from_bytes(data[i:i + n], "big"), i + n


def read_tlv(data: bytes, i: int = 0) -> tuple[TLV, int]:
    start = i
    tag, i = read_tag(data, i)
    length, i = read_len(data, i)
    header_end = i
    end = i + length
    if end > len(data):
        raise ValueError(
            f"TLV 0x{tag:X} declares {length} bytes at offset {start}, "
            f"only {len(data) - i} available"
        )
    return TLV(tag=tag, value=data[i:end], start=start, end=end, header_end=header_end), end




def tlv_total_length_from_prefix(data: bytes, i: int = 0) -> int | None:
    """Return total encoded BER-TLV length from a prefix, or None if header is incomplete.

    Unlike read_tlv(), this does not require the value bytes to be present.
    It is useful for streaming READ BINARY of LDS files: read the first
    protected block, decode the root TLV length, then stop exactly there.
    """
    try:
        start = i
        _tag, i = read_tag(data, i)
        length, i = read_len(data, i)
    except ValueError:
        return None
    return (i - start) + length


def _is_padding(data: bytes) -> bool:
    # Some LDS files/readers may leave trailing padding bytes after a valid BER-TLV.
    # For the CNI use case, tolerate only unambiguous filler bytes.
    return bool(data) and all(b in (0x00, 0xFF) for b in data)


def parse_tlvs(data: bytes, *, allow_padding: bool = False) -> list[TLV]:
    nodes: list[TLV] = []
    i = 0
    while i < len(data):
        if allow_padding and _is_padding(data[i:]):
            break
        try:
            node, i = read_tlv(data, i)
        except ValueError:
            if allow_padding and _is_padding(data[i:]):
                break
            raise
        nodes.append(node)
    return nodes


def iter_tlvs(data: bytes) -> Iterator[TLV]:
    i = 0
    while i < len(data):
        node, i = read_tlv(data, i)
        yield node


def find_first(data_or_nodes: bytes | Iterable[TLV], tag: int, recursive: bool = True) -> Optional[TLV]:
    nodes = parse_tlvs(data_or_nodes) if isinstance(data_or_nodes, bytes) else list(data_or_nodes)
    for node in nodes:
        if node.tag == tag:
            return node
        if recursive:
            found = find_first(node.children, tag, recursive=True)
            if found is not None:
                return found
    return None


def find_all(data_or_nodes: bytes | Iterable[TLV], tag: int, recursive: bool = True) -> list[TLV]:
    nodes = parse_tlvs(data_or_nodes) if isinstance(data_or_nodes, bytes) else list(data_or_nodes)
    out: list[TLV] = []
    for node in nodes:
        if node.tag == tag:
            out.append(node)
        if recursive:
            out.extend(find_all(node.children, tag, recursive=True))
    return out


def dump_tlv(data: bytes, indent: int = 0, max_value_len: int = 32, *, allow_padding: bool = True) -> str:
    lines: list[str] = []
    for node in parse_tlvs(data, allow_padding=allow_padding):
        value_preview = node.value[:max_value_len].hex(" ")
        suffix = " ..." if len(node.value) > max_value_len else ""
        lines.append("  " * indent + f"tag=0x{node.tag:X} len={len(node.value)} value={value_preview}{suffix}")
        try:
            children = parse_tlvs(node.value, allow_padding=allow_padding)
        except ValueError:
            children = []
        if children:
            lines.append(dump_tlv(node.value, indent + 1, max_value_len, allow_padding=allow_padding))
    return "\n".join(lines)
