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


def connect_first_reader(trace: bool = False) -> PcscCard:
    from smartcard.System import readers
    from smartcard.util import toHexString

    available = readers()
    if not available:
        raise RuntimeError("Aucun lecteur PC/SC trouvé")
    reader = available[0]
    conn = reader.createConnection()
    conn.connect()
    print(f"Lecteur: {reader}")
    print(f"ATR: {toHexString(conn.getATR())}")
    return PcscCard(conn, trace=trace)
