from __future__ import annotations

from dataclasses import dataclass
import secrets

import tinyec.ec
from tinyec import registry

from .apdu import CardError, command
from .crypto import aes_cbc_decrypt, aes_cmac, kdf_sha256
from .pcsc import CardTransport
from .tlv import find_first, tlv

PACE_OID_AES256_GM_ECDH_BRAINPOOLP256R1 = bytes.fromhex("04 00 7F 00 07 02 02 04 02 04")
AID_ID_CARD = bytes.fromhex("A0 00 00 02 47 10 01")


@dataclass(frozen=True)
class PaceProfile:
    oid: bytes = PACE_OID_AES256_GM_ECDH_BRAINPOOLP256R1
    pace_ref: int = 0x02  # CAN
    curve_name: str = "brainpoolP256r1"
    key_len: int = 32


def point_from_uncompressed(curve: tinyec.ec.Curve, data: bytes) -> tinyec.ec.Point:
    if not data or data[0] != 0x04:
        raise ValueError("Point non compressé attendu")
    size = (len(data) - 1) // 2
    x = int.from_bytes(data[1:1 + size], "big")
    y = int.from_bytes(data[1 + size:], "big")
    return tinyec.ec.Point(curve, x, y)


def point_to_uncompressed(point: tinyec.ec.Point) -> bytes:
    size = (point.curve.field.p.bit_length() + 7) // 8
    return b"\x04" + int(point.x).to_bytes(size, "big") + int(point.y).to_bytes(size, "big")


def random_scalar(curve: tinyec.ec.Curve) -> int:
    return secrets.randbelow(curve.field.n - 1) + 1


def pace_token_input(oid: bytes, public_key_bytes: bytes) -> bytes:
    # Authentication token input: 7F49 { 06 OID, 86 publicKey }
    return tlv(0x7F49, tlv(0x06, oid) + tlv(0x86, public_key_bytes))


@dataclass(frozen=True)
class PaceKeys:
    k_enc: bytes
    k_mac: bytes


class Pace:
    def __init__(self, card: CardTransport, profile: PaceProfile | None = None, trace: bool = False):
        self.card = card
        self.profile = profile or PaceProfile()
        self.trace = trace
        self.curve = registry.get_curve(self.profile.curve_name)

    def authenticate_can(self, can: str | bytes) -> PaceKeys:
        can_bytes = can.encode("ascii") if isinstance(can, str) else can
        self._mse_set_at()
        encrypted_nonce = self._get_encrypted_nonce()
        nonce = self._decrypt_nonce(can_bytes, encrypted_nonce)
        mapped_generator = self._generic_mapping(nonce)
        shared_secret, terminal_pub, card_pub = self._final_key_exchange(mapped_generator)
        k_enc = kdf_sha256(shared_secret, 1)
        k_mac = kdf_sha256(shared_secret, 2)
        self._mutual_authentication(k_mac, terminal_pub, card_pub)
        return PaceKeys(k_enc=k_enc, k_mac=k_mac)

    def _mse_set_at(self) -> None:
        data = tlv(0x80, self.profile.oid) + tlv(0x83, bytes([self.profile.pace_ref]))
        # MSE:Set AT, P1=C1, P2=A4
        self.card.transmit(command(0x00, 0x22, 0xC1, 0xA4, data)).require_ok("MSE:Set AT PACE")

    def _get_encrypted_nonce(self) -> bytes:
        # GENERAL AUTHENTICATE, dynamic authentication data = empty 7C
        response = self.card.transmit(command(0x10, 0x86, 0x00, 0x00, tlv(0x7C, b""), le=256)).require_ok(
            "PACE encrypted nonce"
        )
        outer = find_first(response.data, 0x7C, recursive=False)
        node = find_first(outer.value if outer else response.data, 0x80, recursive=False)
        if node is None:
            raise CardError(f"Nonce PACE absent: {response.data.hex(' ')}")
        return node.value

    def _decrypt_nonce(self, can: bytes, encrypted_nonce: bytes) -> bytes:
        # PACE-CAN AES-256: K_pi = SHA-256(CAN || 00 00 00 03), decrypt nonce with AES-CBC zero IV.
        k_pi = kdf_sha256(can, 3)
        return aes_cbc_decrypt(k_pi, b"\x00" * 16, encrypted_nonce)

    def _generic_mapping(self, nonce: bytes) -> tinyec.ec.Point:
        d_map = random_scalar(self.curve)
        terminal_pub = d_map * self.curve.g
        terminal_pub_bytes = point_to_uncompressed(terminal_pub)

        response = self.card.transmit(
            command(0x10, 0x86, 0x00, 0x00, tlv(0x7C, tlv(0x81, terminal_pub_bytes)), le=256)
        ).require_ok("PACE mapping key exchange")

        outer = find_first(response.data, 0x7C, recursive=False)
        card_pub_node = find_first(outer.value if outer else response.data, 0x82, recursive=False)
        if card_pub_node is None:
            raise CardError(f"Clé publique mapping carte absente: {response.data.hex(' ')}")

        card_pub = point_from_uncompressed(self.curve, card_pub_node.value)
        shared_point = d_map * card_pub
        nonce_int = int.from_bytes(nonce, "big") % self.curve.field.n

        # Generic Mapping: G' = H + sG, with H = ECDH(d_terminal, PK_card), s = decrypted nonce.
        return shared_point + nonce_int * self.curve.g

    def _final_key_exchange(self, mapped_generator: tinyec.ec.Point) -> tuple[bytes, bytes, bytes]:
        d_final = random_scalar(self.curve)
        terminal_pub = d_final * mapped_generator
        terminal_pub_bytes = point_to_uncompressed(terminal_pub)

        response = self.card.transmit(
            command(0x10, 0x86, 0x00, 0x00, tlv(0x7C, tlv(0x83, terminal_pub_bytes)), le=256)
        ).require_ok("PACE final key exchange")

        outer = find_first(response.data, 0x7C, recursive=False)
        card_pub_node = find_first(outer.value if outer else response.data, 0x84, recursive=False)
        if card_pub_node is None:
            raise CardError(f"Clé publique finale carte absente: {response.data.hex(' ')}")

        card_pub = point_from_uncompressed(self.curve, card_pub_node.value)
        shared_point = d_final * card_pub
        shared_secret = int(shared_point.x).to_bytes(self.profile.key_len, "big")
        return shared_secret, terminal_pub_bytes, card_pub_node.value

    def _mutual_authentication(self, k_mac: bytes, terminal_pub: bytes, card_pub: bytes) -> None:
        terminal_token = aes_cmac(k_mac, pace_token_input(self.profile.oid, card_pub))[:8]
        response = self.card.transmit(
            command(0x00, 0x86, 0x00, 0x00, tlv(0x7C, tlv(0x85, terminal_token)), le=256)
        ).require_ok("PACE mutual authentication")

        outer = find_first(response.data, 0x7C, recursive=False)
        card_token_node = find_first(outer.value if outer else response.data, 0x86, recursive=False)
        if card_token_node is None:
            raise CardError(f"Token carte absent: {response.data.hex(' ')}")

        expected = aes_cmac(k_mac, pace_token_input(self.profile.oid, terminal_pub))[:8]
        if card_token_node.value != expected:
            raise CardError(
                f"Token carte invalide: got={card_token_node.value.hex(' ')} expected={expected.hex(' ')}"
            )
