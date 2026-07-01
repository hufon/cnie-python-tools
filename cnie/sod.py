from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha1, sha224, sha256, sha384, sha512
from typing import Callable

from asn1crypto import algos, cms, core


class DataGroupHash(core.Sequence):
    _fields = [
        ("data_group_number", core.Integer),
        ("data_group_hash_value", core.OctetString),
    ]


class DataGroupHashValues(core.SequenceOf):
    _child_spec = DataGroupHash


class LDSSecurityObject(core.Sequence):
    # Minimal parser. Some documents may include ldsVersionInfo as the 4th optional field.
    _fields = [
        ("version", core.Integer),
        ("hash_algorithm", algos.DigestAlgorithm),
        ("data_group_hash_values", DataGroupHashValues),
    ]


_HASH_BY_NAME: dict[str, Callable[[bytes], object]] = {
    "sha1": sha1,
    "sha224": sha224,
    "sha256": sha256,
    "sha384": sha384,
    "sha512": sha512,
}


@dataclass(frozen=True)
class SodHashes:
    digest_algorithm: str
    dg_hashes: dict[int, bytes]


def _content_bytes(value: core.Asn1Value) -> bytes:
    native = value.native
    if isinstance(native, bytes):
        return native
    # Fallback: explicit content sometimes needs to be unwrapped through contents.
    return value.contents


def extract_lds_security_object(sod: bytes) -> bytes:
    info = cms.ContentInfo.load(sod)
    if info["content_type"].native != "signed_data":
        raise ValueError(f"CMS inattendu: {info['content_type'].native}")
    signed_data = info["content"]
    eci = signed_data["encap_content_info"]
    content = eci["content"]
    if content.native is None:
        raise ValueError("SOD sans eContent encapsulé")
    return _content_bytes(content)


def parse_sod_hashes(sod: bytes) -> SodHashes:
    lds_so = LDSSecurityObject.load(extract_lds_security_object(sod))
    alg = lds_so["hash_algorithm"]["algorithm"].native
    hashes: dict[int, bytes] = {}
    for item in lds_so["data_group_hash_values"]:
        hashes[int(item["data_group_number"].native)] = bytes(item["data_group_hash_value"].native)
    return SodHashes(digest_algorithm=alg, dg_hashes=hashes)


def verify_datagroup_hashes(sod: bytes, datagroups: dict[int, bytes]) -> dict[int, bool]:
    parsed = parse_sod_hashes(sod)
    h_factory = _HASH_BY_NAME.get(parsed.digest_algorithm)
    if h_factory is None:
        raise ValueError(f"Hash algorithm non supporté: {parsed.digest_algorithm}")
    result: dict[int, bool] = {}
    for number, expected in parsed.dg_hashes.items():
        raw = datagroups.get(number)
        if raw is None:
            continue
        result[number] = h_factory(raw).digest() == expected
    return result
