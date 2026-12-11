from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from .apdu import Response


class CardTransport(Protocol):
    def transmit(self, apdu: bytes) -> Response: ...


@dataclass
class PcscCard:
    connection: object
    trace: bool = False

    def transmit(self, apdu: bytes) -> Response:
        if self.trace:
            print(">>", apdu.hex(" "))
        data, sw1, sw2 = self.connection.transmit(list(apdu))
        response = Response(bytes(data), sw1, sw2)
        if self.trace:
            print(f"<< SW={sw1:02X}{sw2:02X} DATA={response.data.hex(' ')}")
        return response


def connect_reader(index: int = 0, trace: bool = False) -> PcscCard:
    from smartcard.System import readers
    from smartcard.util import toHexString

    if index < 0:
        raise ValueError("L'indice du lecteur doit être >= 0")

    available = readers()
    if not available:
        raise RuntimeError("Aucun lecteur PC/SC trouvé")
    if index >= len(available):
        listing = "\n".join(f"  [{i}] {r}" for i, r in enumerate(available))
        raise RuntimeError(
            f"Lecteur d'indice {index} introuvable ({len(available)} lecteur(s) détecté(s)):\n{listing}"
        )

    if trace or len(available) > 1:
        for i, r in enumerate(available):
            marker = "*" if i == index else " "
            print(f"{marker} [{i}] {r}")

    reader = available[index]
    conn = reader.createConnection()
    conn.connect()
    print(f"Lecteur: [{index}] {reader}")
    print(f"ATR: {toHexString(conn.getATR())}")
    return PcscCard(conn, trace=trace)
