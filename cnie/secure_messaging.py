from __future__ import annotations

from dataclasses import dataclass

from .apdu import Response, SecureMessagingError
from .crypto import aes_cbc_decrypt, aes_cbc_encrypt, aes_cmac, aes_ecb_encrypt, iso_pad, iso_unpad
from .pcsc import CardTransport
from .tlv import parse_tlvs, tlv, tlv_total_length_from_prefix


def increment_ssc(ssc: bytes) -> bytes:
    return (int.from_bytes(ssc, "big") + 1).to_bytes(len(ssc), "big")


@dataclass(frozen=True)
class PlainResponse:
    data: bytes
    sw1: int
    sw2: int

    @property
    def sw(self) -> tuple[int, int]:
        return self.sw1, self.sw2

    @property
    def ok(self) -> bool:
        return self.sw == (0x90, 0x00)

    @property
    def warning_eof(self) -> bool:
        return self.sw == (0x62, 0x82)

    def require_ok_or_eof(self, context: str = "SM APDU") -> "PlainResponse":
        if not (self.ok or self.warning_eof):
            raise SecureMessagingError(f"{context} failed: protected SW={self.sw1:02X}{self.sw2:02X}")
        return self


class SecureMessaging:
    def __init__(self, card: CardTransport, k_enc: bytes, k_mac: bytes, trace: bool = False):
        self.card = card
        self.k_enc = k_enc
        self.k_mac = k_mac
        self.ssc = b"\x00" * 16
        self.trace = trace

    def _next_ssc(self) -> bytes:
        self.ssc = increment_ssc(self.ssc)
        return self.ssc

    def _mac(self, ssc: bytes, data: bytes) -> bytes:
        return aes_cmac(self.k_mac, iso_pad(ssc + data))[:8]

    def _encrypt(self, ssc: bytes, plain: bytes) -> bytes:
        iv = aes_ecb_encrypt(self.k_enc, ssc)
        return aes_cbc_encrypt(self.k_enc, iv, iso_pad(plain))

    def _decrypt(self, ssc: bytes, encrypted: bytes) -> bytes:
        iv = aes_ecb_encrypt(self.k_enc, ssc)
        return iso_unpad(aes_cbc_decrypt(self.k_enc, iv, encrypted))

    def wrap(self, cla: int, ins: int, p1: int, p2: int, data: bytes = b"", le: int | None = None) -> bytes:
        ssc = self._next_ssc()
        protected_cla = cla | 0x0C
        header = bytes([protected_cla, ins, p1, p2])
        mac_input = iso_pad(header)

        body = b""
        if data:
            do87 = tlv(0x87, b"\x01" + self._encrypt(ssc, data))
            body += do87
            mac_input += do87
        if le is not None:
            encoded_le = b"\x00" if le == 256 else bytes([le])
            do97 = tlv(0x97, encoded_le)
            body += do97
            mac_input += do97

        do8e = tlv(0x8E, self._mac(ssc, mac_input))
        body += do8e
        if len(body) > 0xFF:
            raise ValueError("Short APDU only in this implementation")
        return header + bytes([len(body)]) + body + b"\x00"

    def unwrap(self, response: Response) -> PlainResponse:
        # In SM the meaningful status word is DO99, but some readers/cards also
        # expose the same warning status as the outer transport SW.  In
        # particular READ BINARY at EOF may return outer SW=6282 while still
        # carrying a perfectly valid protected response: DO87 + DO99 + DO8E.
        # Therefore, unwrap and verify the protected payload whenever DATA is
        # present. Only fail early for an unprotected transport error.
        if response.sw != (0x90, 0x00) and not response.data:
            raise SecureMessagingError(f"Transport SW={response.sw1:02X}{response.sw2:02X}, DATA={response.data.hex(' ')}")

        ssc = self._next_ssc()
        do87 = None
        do99 = None
        do8e = None

        for node in parse_tlvs(response.data):
            if node.tag == 0x87:
                do87 = node.value
            elif node.tag == 0x99:
                do99 = node.value
            elif node.tag == 0x8E:
                do8e = node.value

        if do99 is None or do8e is None:
            raise SecureMessagingError(f"Réponse SM incomplète: {response.data.hex(' ')}")

        mac_data = b""
        if do87 is not None:
            mac_data += tlv(0x87, do87)
        mac_data += tlv(0x99, do99)
        expected = self._mac(ssc, mac_data)
        if expected != do8e:
            raise SecureMessagingError(f"MAC réponse invalide: got={do8e.hex(' ')} expected={expected.hex(' ')}")

        plain = b""
        if do87 is not None:
            if not do87 or do87[0] != 0x01:
                raise SecureMessagingError(f"DO87 invalide: {do87.hex(' ')}")
            plain = self._decrypt(ssc, do87[1:])

        if len(do99) != 2:
            raise SecureMessagingError(f"DO99 invalide: {do99.hex(' ')}")
        return PlainResponse(plain, do99[0], do99[1])

    def transmit(self, cla: int, ins: int, p1: int, p2: int, data: bytes = b"", le: int | None = None) -> PlainResponse:
        apdu = self.wrap(cla, ins, p1, p2, data=data, le=le)
        if self.trace:
            print(">> SM", apdu.hex(" "))
        response = self.card.transmit(apdu)
        plain = self.unwrap(response)
        if self.trace:
            print(f"<< SM SW={plain.sw1:02X}{plain.sw2:02X} DATA={plain.data.hex(' ')}")
        return plain

    def get_challenge(self, length: int = 8) -> bytes:
        return self.transmit(0x00, 0x84, 0x00, 0x00, le=length).require_ok_or_eof("GET CHALLENGE").data

    def select_aid(self, aid: bytes) -> PlainResponse:
        return self.transmit(0x00, 0xA4, 0x04, 0x0C, data=aid, le=256).require_ok_or_eof("SELECT AID")

    def select_file(self, fid: bytes | int) -> PlainResponse:
        fid_bytes = fid.to_bytes(2, "big") if isinstance(fid, int) else fid
        return self.transmit(0x00, 0xA4, 0x02, 0x0C, data=fid_bytes, le=256).require_ok_or_eof("SELECT EF")

    def read_binary(self, offset: int = 0, le: int = 0xE0) -> PlainResponse:
        if not 0 <= offset <= 0x7FFF:
            raise ValueError("Short EF offset expected")
        p1 = (offset >> 8) & 0x7F
        p2 = offset & 0xFF
        return self.transmit(0x00, 0xB0, p1, p2, le=le).require_ok_or_eof("READ BINARY")

    def read_current_file(
        self,
        chunk_size: int = 0xE0,
        max_size: int = 512 * 1024,
        *,
        stop_at_root_tlv: bool = True,
    ) -> bytes:
        offset = 0
        out = bytearray()
        expected_len: int | None = None

        while offset < max_size:
            resp = self.read_binary(offset=offset, le=chunk_size)
            out.extend(resp.data)

            if stop_at_root_tlv and expected_len is None:
                expected_len = tlv_total_length_from_prefix(bytes(out), 0)
                if expected_len is not None and expected_len > max_size:
                    raise SecureMessagingError(
                        f"Root TLV length {expected_len} exceeds max_size={max_size}"
                    )

            if self.trace:
                extra = f" expected={expected_len}" if expected_len is not None else ""
                print(
                    f"READ offset=0x{offset:04X} "
                    f"len={len(resp.data)} "
                    f"SW={resp.sw1:02X}{resp.sw2:02X}"
                    f"{extra}"
                )

            offset += len(resp.data)

            # LDS files are BER-TLV encoded. Once the root TLV announced length
            # has been reached, stop exactly there. This avoids reading padded
            # zero-filled space after large files such as DG2, which can later
            # make the card return an unprotected transport error and desync SM.
            if expected_len is not None and len(out) >= expected_len:
                return bytes(out[:expected_len])

            # Do not stop merely because len(data) < requested Le. With SM +
            # ISO 9797-1 padding, a READ BINARY request for Le=0xE0 commonly
            # unwraps to 0xDF bytes of file content. Continue until the card
            # returns the protected EOF warning 62 82, or no bytes at all.
            if resp.warning_eof or len(resp.data) == 0:
                break

        return bytes(out[:expected_len] if expected_len is not None else out)
