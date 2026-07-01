from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from .tlv import TLV, dump_tlv, find_all, find_first, parse_tlvs, read_tag

DG_TAG_TO_NUMBER = {
    0x61: 1,
    0x75: 2,
    0x63: 3,
    0x76: 4,
    0x65: 5,
    0x66: 6,
    0x67: 7,
    0x68: 8,
    0x69: 9,
    0x6A: 10,
    0x6B: 11,
    0x6C: 12,
    0x6D: 13,
    0x6E: 14,
    0x6F: 15,
    0x70: 16,
}

DG_NUMBER_TO_TAG = {v: k for k, v in DG_TAG_TO_NUMBER.items()}
DG_NUMBER_TO_FID = {n: 0x0100 + n for n in range(1, 17)}
DG_NUMBER_TO_FID[0] = 0x011E  # EF.COM, convenience only

TEXT_TAGS = {
    0x5F0E: "full_name",
    0x5F0F: "other_names",
    0x5F10: "personal_number",
    0x5F11: "place_of_birth",
    0x5F12: "telephone",
    0x5F13: "profession",
    0x5F14: "title",
    0x5F15: "personal_summary",
    0x5F16: "proof_of_citizenship",
    0x5F17: "other_valid_td_numbers",
    0x5F18: "custody_information",
    0x5F19: "issuing_authority",
    0x5F1A: "other_people_on_document",
    0x5F1B: "endorsements_observations",
    0x5F1C: "tax_exit_requirements",
    0x5F1D: "image_front",
    0x5F1E: "image_rear",
    0x5F26: "date_of_issue",
    0x5F2B: "date_of_birth",
    0x5F42: "address",
}


DG13_TAGS = {
    0x9F01: "height_cm",
    0x9F03: "address",
    0x9F04: "address_extra_or_reserved",
    0x9F07: "birth_place",
}


def _decode_cni_text(value: bytes) -> str:
    """Decode CNI text fields that use '<' as separator/filler."""
    return value.decode("ascii", errors="replace").strip("\x00")


def _decode_cni_parts(value: bytes) -> list[str]:
    text = _decode_cni_text(value)
    return [part.strip() for part in text.split("<") if part.strip()]


def _parse_tag_list(value: bytes) -> list[int]:
    """Parse LDS tag-list values, e.g. 5C = 9F01 9F03 9F04 9F07."""
    tags: list[int] = []
    i = 0
    while i < len(value):
        tag, i = read_tag(value, i)
        tags.append(tag)
    return tags


def _format_tag(tag: int) -> str:
    return f"{tag:X}"


def _decode_dg13_address(value: bytes) -> dict[str, Any]:
    parts = _decode_cni_parts(value)
    out: dict[str, Any] = {"parts": parts}
    # Format observed on French CNI 2026:
    # <street<<postal_code<city<country_code<country
    if len(parts) >= 1:
        out["street"] = parts[0]
    if len(parts) >= 2:
        out["postal_code"] = parts[1]
    if len(parts) >= 3:
        out["city"] = parts[2]
    if len(parts) >= 4:
        out["country_code"] = parts[3]
    if len(parts) >= 5:
        out["country"] = parts[4]
    return out


def _decode_dg13_birth_place(value: bytes) -> dict[str, Any]:
    parts = _decode_cni_parts(value)
    out: dict[str, Any] = {"parts": parts}
    if len(parts) >= 1:
        out["city"] = parts[0]
    if len(parts) >= 2:
        out["department"] = parts[1]
    return out


@dataclass(frozen=True)
class ComInfo:
    lds_version: str | None
    unicode_version: str | None
    dg_tags: list[int]
    dg_numbers: list[int]


def _decode_asciiish(value: bytes) -> str:
    for encoding in ("utf-8", "latin-1"):
        try:
            return value.decode(encoding).strip("\x00")
        except UnicodeDecodeError:
            pass
    return value.hex(" ")


def _decode_version(value: bytes) -> str:
    if len(value) == 2:
        return f"{value[0]:02X}.{value[1]:02X}"
    if len(value) == 4:
        return ".".join(f"{b:02X}" for b in value)
    return value.hex(" ")


def parse_com(data: bytes) -> ComInfo:
    root = parse_tlvs(data, allow_padding=True)
    content = root[0].value if root and root[0].tag == 0x60 else data
    lds = find_first(content, 0x5F01, recursive=False)
    unicode_node = find_first(content, 0x5F36, recursive=False)
    dg_list = find_first(content, 0x5C, recursive=False)
    tags = list(dg_list.value) if dg_list is not None else []
    return ComInfo(
        lds_version=_decode_version(lds.value) if lds else None,
        unicode_version=_decode_version(unicode_node.value) if unicode_node else None,
        dg_tags=tags,
        dg_numbers=[DG_TAG_TO_NUMBER[t] for t in tags if t in DG_TAG_TO_NUMBER],
    )


def parse_mrz_date(raw: str, kind: str) -> str | None:
    if len(raw) != 6 or not raw.isdigit():
        return None
    yy = int(raw[:2])
    mm = int(raw[2:4])
    dd = int(raw[4:6])
    current_yy = date.today().year % 100
    if kind == "birth":
        century = 1900 if yy > current_yy else 2000
    else:
        century = 2000 if yy < 80 else 1900
    try:
        return date(century + yy, mm, dd).isoformat()
    except ValueError:
        return None


def _mrz_clean(s: str) -> str:
    return s.replace("<", " ").strip()


def _split_names(line3: str) -> tuple[str, list[str]]:
    parts = line3.split("<<", 1)
    surname = _mrz_clean(parts[0])
    given = []
    if len(parts) > 1:
        given = [p for p in (_mrz_clean(x) for x in parts[1].split("<")) if p]
    return surname, given


def parse_dg1(data: bytes) -> dict[str, Any]:
    root = parse_tlvs(data, allow_padding=True)
    content = root[0].value if root and root[0].tag == 0x61 else data
    mrz_node = find_first(content, 0x5F1F, recursive=True)
    if mrz_node is None:
        return {"raw_tlv": dump_tlv(data)}

    mrz = mrz_node.value.decode("ascii", errors="replace")
    lines = [mrz[i:i + 30] for i in range(0, len(mrz), 30)]
    result: dict[str, Any] = {"mrz": mrz, "lines": lines}

    if len(lines) >= 3 and all(len(line) >= 30 for line in lines[:3]):
        l1, l2, l3 = lines[:3]
        surname, given_names = _split_names(l3)
        result.update({
            "format": "TD1",
            "document_code": l1[0:2].replace("<", ""),
            "issuing_state": l1[2:5],
            "document_number": l1[5:14].replace("<", ""),
            "document_number_check_digit": l1[14],
            "optional_data_1": l1[15:30].replace("<", ""),
            "birth_date_raw": l2[0:6],
            "birth_date": parse_mrz_date(l2[0:6], "birth"),
            "birth_date_check_digit": l2[6],
            "sex": l2[7],
            "expiry_date_raw": l2[8:14],
            "expiry_date": parse_mrz_date(l2[8:14], "expiry"),
            "expiry_date_check_digit": l2[14],
            "nationality": l2[15:18],
            "optional_data_2": l2[18:29].replace("<", ""),
            "composite_check_digit": l2[29],
            "surname": surname,
            "given_names": given_names,
        })
    return result


def find_dg2_image(data: bytes) -> tuple[bytes, str] | None:
    signatures = [
        (b"\xFF\xD8\xFF", b"\xFF\xD9", ".jpg"),
        (bytes.fromhex("00 00 00 0C 6A 50 20 20 0D 0A 87 0A"), None, ".jp2"),
        (bytes.fromhex("FF 4F FF 51"), None, ".j2k"),
    ]
    for start_sig, end_sig, ext in signatures:
        start = data.find(start_sig)
        if start < 0:
            continue
        if end_sig is None:
            return data[start:], ext
        end = data.find(end_sig, start)
        if end >= 0:
            return data[start:end + len(end_sig)], ext
        return data[start:], ext
    return None


def parse_dg2(data: bytes, output_dir: Path | None = None) -> dict[str, Any]:
    image = find_dg2_image(data)
    result: dict[str, Any] = {"tlv_summary": dump_tlv(data, max_value_len=16)}
    if image is None:
        result["image_found"] = False
        return result
    image_bytes, ext = image
    result.update({"image_found": True, "image_size": len(image_bytes), "image_extension": ext})
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        path = output_dir / f"dg2_photo{ext}"
        path.write_bytes(image_bytes)
        result["image_path"] = str(path)
    return result


def parse_generic_text_dg(data: bytes, root_tag: int | None = None) -> dict[str, Any]:
    root = parse_tlvs(data, allow_padding=True)
    content = root[0].value if root_tag is not None and root and root[0].tag == root_tag else data
    out: dict[str, Any] = {}
    for node in parse_tlvs(content, allow_padding=True):
        name = TEXT_TAGS.get(node.tag, f"tag_0x{node.tag:X}")
        if node.tag in TEXT_TAGS:
            out[name] = _decode_asciiish(node.value)
        else:
            out[name] = node.value.hex(" ")
    out["tlv_summary"] = dump_tlv(data, max_value_len=16)
    return out



def parse_dg13(data: bytes) -> dict[str, Any]:
    """Best-effort parser for French CNI DG13.

    DG13 is issuer-specific in ICAO LDS. On the observed French CNI profile,
    it contains a 5C tag-list followed by proprietary tags 9F01/9F03/9F04/9F07.
    The semantic labels below are therefore documented as observed/probable, not
    as universal ICAO meanings.
    """
    root = parse_tlvs(data, allow_padding=True)
    content = root[0].value if root and root[0].tag == 0x6D else data
    nodes = parse_tlvs(content, allow_padding=True)

    raw_fields: dict[str, str] = {}
    decoded: dict[str, Any] = {}
    present_tags: list[str] = []

    for node in nodes:
        tag_name = _format_tag(node.tag)
        raw_fields[tag_name] = node.value.hex(" ")

        if node.tag == 0x5C:
            tags = _parse_tag_list(node.value)
            present_tags = [_format_tag(t) for t in tags]
            decoded["present_field_tags"] = present_tags
            continue

        label = DG13_TAGS.get(node.tag, f"tag_0x{node.tag:X}")

        if node.tag == 0x9F01:
            raw = _decode_cni_text(node.value)
            decoded[label] = int(raw) if raw.isdigit() else raw
        elif node.tag == 0x9F03:
            decoded[label] = _decode_dg13_address(node.value)
        elif node.tag == 0x9F04:
            parts = _decode_cni_parts(node.value)
            decoded[label] = parts if parts else None
        elif node.tag == 0x9F07:
            decoded[label] = _decode_dg13_birth_place(node.value)
        else:
            parts = _decode_cni_parts(node.value)
            decoded[label] = parts if parts else node.value.hex(" ")

    return {
        "kind": "issuer_specific_optional_details",
        "standardized_by_icao": False,
        "profile_note": "French CNI observed/best-effort mapping; proprietary tags are not universal LDS fields.",
        "present_field_tags": present_tags,
        "fields": decoded,
        "raw_fields_hex": raw_fields,
        "tlv_summary": dump_tlv(data, max_value_len=16),
    }



DG14_OID_NAMES = {
    "0.4.0.127.0.7.2.2.4.2.2": "id-PACE-ECDH-GM-AES-CBC-CMAC-128",
    "0.4.0.127.0.7.2.2.4.2.3": "id-PACE-ECDH-GM-AES-CBC-CMAC-192",
    "0.4.0.127.0.7.2.2.4.2.4": "id-PACE-ECDH-GM-AES-CBC-CMAC-256",
    "0.4.0.127.0.7.2.2.3.2.2": "id-CA-ECDH-AES-CBC-CMAC-128",
    "0.4.0.127.0.7.2.2.3.2.3": "id-CA-ECDH-AES-CBC-CMAC-192",
    "0.4.0.127.0.7.2.2.3.2.4": "id-CA-ECDH-AES-CBC-CMAC-256",
}


def _decode_oid_value(value: bytes) -> str:
    if not value:
        return ""
    first = value[0]
    if first < 40:
        numbers = [0, first]
    elif first < 80:
        numbers = [1, first - 40]
    else:
        numbers = [2, first - 80]

    n = 0
    for b in value[1:]:
        n = (n << 7) | (b & 0x7F)
        if not (b & 0x80):
            numbers.append(n)
            n = 0
    return ".".join(str(x) for x in numbers)


def parse_dg14(data: bytes) -> dict[str, Any]:
    """Best-effort parser for DG14 SecurityInfos.

    DG14 is a technical/security data group. It usually contains an ASN.1 DER
    SecurityInfos SET with protocol OIDs for PACE/Chip Authentication/etc.
    This parser keeps the raw TLV summary and extracts visible OBJECT IDENTIFIERs.
    """
    root = parse_tlvs(data, allow_padding=True)
    content = root[0].value if root and root[0].tag == 0x6E else data

    oid_entries: list[dict[str, Any]] = []
    try:
        oid_nodes = find_all(content, 0x06, recursive=True)
    except ValueError:
        oid_nodes = []

    seen: set[str] = set()
    for node in oid_nodes:
        oid = _decode_oid_value(node.value)
        if oid in seen:
            continue
        seen.add(oid)
        oid_entries.append({
            "oid": oid,
            "name": DG14_OID_NAMES.get(oid),
            "raw": node.value.hex(" "),
        })

    return {
        "kind": "security_infos",
        "contains_personal_data": False,
        "oids": oid_entries,
        "tlv_summary": dump_tlv(data, max_value_len=24),
        "size": len(data),
    }


def parse_datagroup(number: int, data: bytes, output_dir: Path | None = None) -> dict[str, Any]:
    if number == 1:
        return parse_dg1(data)
    if number == 2:
        return parse_dg2(data, output_dir=output_dir)
    if number in (11, 12):
        return parse_generic_text_dg(data, root_tag=DG_NUMBER_TO_TAG.get(number))
    if number == 13:
        return parse_dg13(data)
    if number == 14:
        return parse_dg14(data)
    return {"tlv_summary": dump_tlv(data, max_value_len=16), "size": len(data)}
