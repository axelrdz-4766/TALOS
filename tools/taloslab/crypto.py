"""Pure-Python SHA-256/SHA-512 compression and length-extension helpers."""
from __future__ import annotations

import struct
from collections.abc import Iterable

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1

IV256 = (
    0x6a09e667,
    0xbb67ae85,
    0x3c6ef372,
    0xa54ff53a,
    0x510e527f,
    0x9b05688c,
    0x1f83d9ab,
    0x5be0cd19,
)

K256 = (
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
)

IV512 = (
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
)

K512 = (
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
)


def _rotr(value: int, bits: int, width: int) -> int:
    mask = (1 << width) - 1
    bits %= width
    if bits == 0:
        return value & mask
    return ((value >> bits) | (value << (width - bits))) & mask


def sha256_compress(state: list[int], block: bytes) -> list[int]:
    if len(state) != 8 or len(block) != 64:
        raise ValueError("sha256_compress requiere estado de 8 words y bloque de 64 bytes")
    words = list(struct.unpack(">16I", block)) + [0] * 48
    for index in range(16, 64):
        s0 = (
            _rotr(words[index - 15], 7, 32)
            ^ _rotr(words[index - 15], 18, 32)
            ^ (words[index - 15] >> 3)
        )
        s1 = (
            _rotr(words[index - 2], 17, 32)
            ^ _rotr(words[index - 2], 19, 32)
            ^ (words[index - 2] >> 10)
        )
        words[index] = (words[index - 16] + s0 + words[index - 7] + s1) & MASK32
    a, b, c, d, e, f, g, h = state
    for index in range(64):
        s1 = _rotr(e, 6, 32) ^ _rotr(e, 11, 32) ^ _rotr(e, 25, 32)
        ch = (e & f) ^ ((~e & MASK32) & g)
        temp1 = (h + s1 + ch + K256[index] + words[index]) & MASK32
        s0 = _rotr(a, 2, 32) ^ _rotr(a, 13, 32) ^ _rotr(a, 22, 32)
        maj = (a & b) ^ (a & c) ^ (b & c)
        temp2 = (s0 + maj) & MASK32
        h, g, f, e, d, c, b, a = (
            g,
            f,
            e,
            (d + temp1) & MASK32,
            c,
            b,
            a,
            (temp1 + temp2) & MASK32,
        )
    return [
        (state[0] + a) & MASK32,
        (state[1] + b) & MASK32,
        (state[2] + c) & MASK32,
        (state[3] + d) & MASK32,
        (state[4] + e) & MASK32,
        (state[5] + f) & MASK32,
        (state[6] + g) & MASK32,
        (state[7] + h) & MASK32,
    ]


def sha512_compress(state: list[int], block: bytes) -> list[int]:
    if len(state) != 8 or len(block) != 128:
        raise ValueError("sha512_compress requiere estado de 8 words y bloque de 128 bytes")
    words = list(struct.unpack(">16Q", block)) + [0] * 64
    for index in range(16, 80):
        s0 = (
            _rotr(words[index - 15], 1, 64)
            ^ _rotr(words[index - 15], 8, 64)
            ^ (words[index - 15] >> 7)
        )
        s1 = (
            _rotr(words[index - 2], 19, 64)
            ^ _rotr(words[index - 2], 61, 64)
            ^ (words[index - 2] >> 6)
        )
        words[index] = (words[index - 16] + s0 + words[index - 7] + s1) & MASK64
    a, b, c, d, e, f, g, h = state
    for index in range(80):
        s1 = _rotr(e, 14, 64) ^ _rotr(e, 18, 64) ^ _rotr(e, 41, 64)
        ch = (e & f) ^ ((~e & MASK64) & g)
        temp1 = (h + s1 + ch + K512[index] + words[index]) & MASK64
        s0 = _rotr(a, 28, 64) ^ _rotr(a, 34, 64) ^ _rotr(a, 39, 64)
        maj = (a & b) ^ (a & c) ^ (b & c)
        temp2 = (s0 + maj) & MASK64
        h, g, f, e, d, c, b, a = (
            g,
            f,
            e,
            (d + temp1) & MASK64,
            c,
            b,
            a,
            (temp1 + temp2) & MASK64,
        )
    return [
        (state[0] + a) & MASK64,
        (state[1] + b) & MASK64,
        (state[2] + c) & MASK64,
        (state[3] + d) & MASK64,
        (state[4] + e) & MASK64,
        (state[5] + f) & MASK64,
        (state[6] + g) & MASK64,
        (state[7] + h) & MASK64,
    ]


def hash_blocks(state: list[int], data: bytes, bits: int) -> list[int]:
    block_size = 64 if bits == 256 else 128 if bits == 512 else 0
    if block_size == 0:
        raise ValueError("bits debe ser 256 o 512")
    if len(data) % block_size != 0:
        raise ValueError("data debe ser múltiplo del tamaño de bloque")
    compress = sha256_compress if bits == 256 else sha512_compress
    current = list(state)
    for offset in range(0, len(data), block_size):
        current = compress(current, data[offset : offset + block_size])
    return current


def digest_bytes(state: list[int], bits: int) -> bytes:
    if bits == 256:
        return b"".join(int(word & MASK32).to_bytes(4, "big") for word in state)
    if bits == 512:
        return b"".join(int(word & MASK64).to_bytes(8, "big") for word in state)
    raise ValueError("bits debe ser 256 o 512")


def _pad_message(data: bytes, bits: int) -> bytes:
    block_size = 64 if bits == 256 else 128
    length_field = 8 if bits == 256 else 16
    zeros = (block_size - ((len(data) + 1 + length_field) % block_size)) % block_size
    return (
        bytes(data)
        + b"\x80"
        + b"\x00" * zeros
        + (len(data) * 8).to_bytes(length_field, "big")
    )


def sha256_raw(data: bytes) -> str:
    padded = _pad_message(bytes(data), 256)
    state = hash_blocks(list(IV256), padded, 256)
    return digest_bytes(state, 256).hex()


def sha512_raw(data: bytes) -> str:
    padded = _pad_message(bytes(data), 512)
    state = hash_blocks(list(IV512), padded, 512)
    return digest_bytes(state, 512).hex()


def length_extend(
    hash_name: str,
    original_digest_hex: str,
    original_data: bytes,
    append_data: bytes,
    key_len: int,
) -> tuple[str, bytes]:
    name = str(hash_name).strip().lower()
    if name not in {"sha256", "sha512"}:
        raise ValueError("hash_name debe ser sha256 o sha512")
    bits = 256 if name == "sha256" else 512
    block_size = 64 if bits == 256 else 128
    length_field = 8 if bits == 256 else 16
    digest = str(original_digest_hex).strip().lower()
    expected_chars = 64 if bits == 256 else 128
    if len(digest) != expected_chars:
        raise ValueError("longitud de digest inválida")
    try:
        digest_bytes_in = bytes.fromhex(digest)
    except ValueError as exc:
        raise ValueError("digest hex inválido") from exc
    if key_len < 0:
        raise ValueError("key_len negativo")
    total_before = int(key_len) + len(original_data)
    glue_zeros = (
        block_size - ((total_before + 1 + length_field) % block_size)
    ) % block_size
    glue = (
        b"\x80"
        + b"\x00" * glue_zeros
        + (total_before * 8).to_bytes(length_field, "big")
    )
    if (total_before + len(glue)) % block_size != 0:
        raise ValueError("padding interno inválido")
    if bits == 256:
        state = list(struct.unpack(">8I", digest_bytes_in))
    else:
        state = list(struct.unpack(">8Q", digest_bytes_in))
    final_before_pad = total_before + len(glue) + len(append_data)
    final_zeros = (
        block_size - ((final_before_pad + 1 + length_field) % block_size)
    ) % block_size
    final_pad = (
        b"\x80"
        + b"\x00" * final_zeros
        + (final_before_pad * 8).to_bytes(length_field, "big")
    )
    tail = bytes(append_data) + final_pad
    block = block_size
    if len(tail) % block != 0:
        raise ValueError("tail no completa bloques")
    state = hash_blocks(state, tail, bits)
    new_digest = digest_bytes(state, bits).hex()
    return new_digest, glue + bytes(append_data)


def length_extend_key_search(
    hash_name: str,
    original_digest_hex: str,
    original_data: bytes,
    append_data: bytes,
    key_lengths: Iterable[int],
) -> list[dict]:
    out: list[dict] = []
    for key_len in key_lengths:
        digest, extension = length_extend(
            hash_name, original_digest_hex, original_data, append_data, int(key_len)
        )
        out.append(
            {
                "key_len": int(key_len),
                "digest": digest,
                "append_hex": extension.hex(),
            }
        )
    return out
