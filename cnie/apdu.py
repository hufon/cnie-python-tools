from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Response:
    data: bytes
    sw1: int
    sw2: int

    @property
    def sw(self) -> tuple[int, int]:
        return self.sw1, self.sw2

    @property
    def ok(self) -> bool:
        return self.sw == (0x90, 0x00)

    def require_ok(self, context: str = "APDU") -> "Response":
        if not self.ok:
            raise CardError(f"{context} failed: SW={self.sw1:02X}{self.sw2:02X} DATA={self.data.hex(' ')}")
        return self


class CardError(RuntimeError):
    pass


class SecureMessagingError(CardError):
    pass


def command(cla: int, ins: int, p1: int, p2: int, data: bytes = b"", le: int | None = None) -> bytes:
    head = bytes([cla, ins, p1, p2])
    if data:
        if len(data) > 0xFF:
            raise ValueError("Short APDU only in this implementation")
        apdu = head + bytes([len(data)]) + data
        if le is not None:
            if le == 256:
                apdu += b"\x00"
            else:
                apdu += bytes([le])
        return apdu
    if le is not None:
        return head + (b"\x00" if le == 256 else bytes([le]))
    return head
