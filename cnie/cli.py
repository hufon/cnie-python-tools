#!/usr/bin/env python3
from __future__ import annotations

import argparse
from dataclasses import asdict, is_dataclass
from getpass import getpass
import json
from pathlib import Path
from typing import Any

from cnie.lds import LdsReader
from cnie.pace import Pace
from cnie.pcsc import connect_reader
from cnie.secure_messaging import SecureMessaging


def to_jsonable(value: Any) -> Any:
    if is_dataclass(value):
        return to_jsonable(asdict(value))
    if isinstance(value, dict):
        return {str(k): to_jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [to_jsonable(v) for v in value]
    if isinstance(value, bytes):
        return value.hex(" ")
    if isinstance(value, Path):
        return str(value)
    return value


def main() -> None:
    parser = argparse.ArgumentParser(description="Lecture expérimentale CNI française via PACE-CAN + SM")
    parser.add_argument("--can", help="CAN de la carte. Omettre pour saisie masquée.")
    parser.add_argument("--reader", type=int, default=0, metavar="N", help="Indice du lecteur PC/SC à utiliser (défaut: 0)")
    parser.add_argument("--out", default="cnie_dump", help="Dossier de sortie pour les EF/DG bruts et la photo")
    parser.add_argument("--trace", action="store_true", help="Trace APDU/SM")
    parser.add_argument("--no-sod", action="store_true", help="Ne pas lire EF.SOD")
    args = parser.parse_args()

    can = args.can or getpass("CAN de la carte, non affiché: ").strip()
    out = Path(args.out)

    card = connect_reader(args.reader, trace=args.trace)
    keys = Pace(card, trace=args.trace).authenticate_can(can)
    sm = SecureMessaging(card, keys.k_enc, keys.k_mac, trace=args.trace)

    dump = LdsReader(sm, dump_dir=out).read_all_interesting(include_sod=not args.no_sod)
    summary = to_jsonable(dump.parsed)

    (out / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    print(f"\nFichiers écrits dans: {out}")


if __name__ == "__main__":
    main()
