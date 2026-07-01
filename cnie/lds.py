from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .datagroups import DG_NUMBER_TO_FID, ComInfo, parse_com, parse_datagroup
from .pace import AID_ID_CARD
from .secure_messaging import SecureMessaging
from .sod import parse_sod_hashes, verify_datagroup_hashes

FID_COM = 0x011E
FID_SOD = 0x011D


@dataclass
class LdsDump:
    com: bytes
    sod: bytes | None
    datagroups: dict[int, bytes]
    parsed: dict[str, Any]


class LdsReader:
    def __init__(self, sm: SecureMessaging, dump_dir: Path | None = None):
        self.sm = sm
        self.dump_dir = dump_dir

    def select_application(self, aid: bytes = AID_ID_CARD) -> None:
        self.sm.select_aid(aid)

    def _write_dump(self, name: str, data: bytes) -> str | None:
        if self.dump_dir is None:
            return None
        self.dump_dir.mkdir(parents=True, exist_ok=True)
        path = self.dump_dir / name
        path.write_bytes(data)
        return str(path)

    def read_ef(self, fid: int, chunk_size: int = 0xE0, max_size: int = 512 * 1024) -> bytes:
        self.sm.select_file(fid)
        data = self.sm.read_current_file(chunk_size=chunk_size, max_size=max_size)
        self._write_dump(f"ef_{fid:04x}.bin", data)
        return data

    def read_com(self) -> tuple[bytes, ComInfo]:
        data = self.read_ef(FID_COM, max_size=4096)
        return data, parse_com(data)

    def read_sod(self) -> bytes:
        return self.read_ef(FID_SOD, chunk_size=0xE0, max_size=256 * 1024)

    def read_dg(self, number: int) -> bytes:
        if number not in DG_NUMBER_TO_FID:
            raise ValueError(f"DG inconnu: {number}")
        return self.read_ef(DG_NUMBER_TO_FID[number])

    def _parse_sod_summary(self, sod: bytes, datagroups: dict[int, bytes]) -> dict[str, Any]:
        out: dict[str, Any] = {"size": len(sod)}
        try:
            hashes = parse_sod_hashes(sod)
            out["digest_algorithm"] = hashes.digest_algorithm
            out["dg_hashes"] = {f"DG{n}": h.hex(" ") for n, h in hashes.dg_hashes.items()}
            verified = verify_datagroup_hashes(sod, datagroups)
            out["hash_verification"] = {f"DG{n}": ok for n, ok in verified.items()}
            missing = sorted(set(hashes.dg_hashes) - set(datagroups))
            if missing:
                out["not_verified_missing_dg"] = [f"DG{n}" for n in missing]
        except Exception as exc:
            out["parse_error"] = str(exc)
        return out

    def read_all_interesting(self, include_sod: bool = True) -> LdsDump:
        self.select_application()
        com_raw, com_info = self.read_com()
        datagroups: dict[int, bytes] = {}
        parsed: dict[str, Any] = {"COM": com_info}

        self._write_dump("ef_com.bin", com_raw)

        for number in com_info.dg_numbers:
            key = f"DG{number}"
            try:
                raw = self.read_dg(number)
            except Exception as exc:
                parsed[key] = {
                    "present": True,
                    "readable": False,
                    "error": str(exc),
                }
                continue

            datagroups[number] = raw
            raw_path = self._write_dump(f"dg{number}.bin", raw)
            try:
                parsed_value = parse_datagroup(number, raw, output_dir=self.dump_dir)
                if isinstance(parsed_value, dict):
                    parsed_value.setdefault("present", True)
                    parsed_value.setdefault("readable", True)
                    parsed_value.setdefault("size", len(raw))
                    if raw_path is not None:
                        parsed_value.setdefault("raw_path", raw_path)
                parsed[key] = parsed_value
            except Exception as exc:
                parsed[key] = {
                    "present": True,
                    "readable": True,
                    "parse_error": str(exc),
                    "size": len(raw),
                    "raw_path": raw_path,
                }

        sod = None
        if include_sod:
            try:
                sod = self.read_sod()
                sod_path = self._write_dump("ef_sod.bin", sod)
                parsed["SOD"] = self._parse_sod_summary(sod, datagroups)
                if sod_path is not None:
                    parsed["SOD"]["raw_path"] = sod_path
            except Exception as exc:
                parsed["SOD"] = {"error": str(exc)}

        return LdsDump(com=com_raw, sod=sod, datagroups=datagroups, parsed=parsed)
