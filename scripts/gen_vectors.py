"""Generate cross-check vectors for CryptoStaticLib tests.

Vectors that cannot be sourced from a published standard are produced here by
independent reference implementations (Python `cryptography`, `PyNaCl`, or a
straight transcription of the governing standard in this file) and emitted as
`inline constexpr` arrays consumed by the C++ test suite.
"""

from __future__ import annotations

import argparse
import os
import sys

import cryptography
from cryptography.hazmat.primitives import hashes, hmac as crypto_hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

assert cryptography.__version__ == "50.0.1", cryptography.__version__

OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests", "vectors")


def h(data: bytes) -> str:
    return data.hex()


class _NoRandom:
    pass


# ---------------------------------------------------------------- AES helpers


def aes_ecb_encrypt_block(key: bytes, block: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(block) + enc.finalize()


def aes_ecb_decrypt_block(key: bytes, block: bytes) -> bytes:
    dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return dec.update(block) + dec.finalize()


def aes_ctr_stream(key: bytes, iv: bytes, data: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    return enc.update(data) + enc.finalize()


# ------------------------------------------------------------------ AES-CFB8


def aes_cfb8_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """CFB-8: feedback register shifted left by one byte per output byte."""
    reg = bytearray(iv)
    out = bytearray()
    for byte in data:
        ks = aes_ecb_encrypt_block(key, bytes(reg))[0]
        cipher = byte ^ ks
        out.append(cipher)
        reg = reg[1:] + bytes([cipher])
    return bytes(out)


def aes_cfb8_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    reg = bytearray(iv)
    out = bytearray()
    for byte in data:
        ks = aes_ecb_encrypt_block(key, bytes(reg))[0]
        out.append(byte ^ ks)
        reg = reg[1:] + bytes([byte])
    return bytes(out)


# ------------------------------------------------------------------ AES-XTS


def _xts_mul_alpha(tweak: bytes) -> bytes:
    """GF(2^128) multiply by alpha with the XTS polynomial (little endian)."""
    carry = 0
    out = bytearray(16)
    for index in range(16):
        byte = tweak[index]
        out[index] = ((byte << 1) & 0xFF) | carry
        carry = (byte >> 7) & 1
    if carry:
        out[0] ^= 0x87
    return bytes(out)


def _xor_block(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def aes_xts_encrypt(data_key: bytes, tweak_key: bytes, tweak: bytes, data: bytes) -> bytes:
    """IEEE P1619 XTS-AES, ciphertext stealing variant CS3."""
    if len(data) < 16:
        raise ValueError("XTS requires at least one block")
    full, tail = divmod(len(data), 16)
    out = bytearray()
    t = aes_ecb_encrypt_block(tweak_key, tweak)
    if tail == 0:
        for index in range(full):
            out += _xor_block(aes_ecb_encrypt_block(data_key, _xor_block(data[index * 16:(index + 1) * 16], t)), t)
            t = _xts_mul_alpha(t)
        return bytes(out)
    for index in range(full - 1):
        out += _xor_block(aes_ecb_encrypt_block(data_key, _xor_block(data[index * 16:(index + 1) * 16], t)), t)
        t = _xts_mul_alpha(t)
    penultimate = data[(full - 1) * 16:full * 16]
    final = data[full * 16:]
    cc = _xor_block(aes_ecb_encrypt_block(data_key, _xor_block(penultimate, t)), t)
    next_t = _xts_mul_alpha(t)
    pp = final + cc[tail:]
    out += _xor_block(aes_ecb_encrypt_block(data_key, _xor_block(pp, next_t)), next_t)
    out += cc[:tail]
    return bytes(out)


def aes_xts_decrypt(data_key: bytes, tweak_key: bytes, tweak: bytes, data: bytes) -> bytes:
    if len(data) < 16:
        raise ValueError("XTS requires at least one block")
    full, tail = divmod(len(data), 16)
    out = bytearray()
    t = aes_ecb_encrypt_block(tweak_key, tweak)
    if tail == 0:
        for index in range(full):
            out += _xor_block(aes_ecb_decrypt_block(data_key, _xor_block(data[index * 16:(index + 1) * 16], t)), t)
            t = _xts_mul_alpha(t)
        return bytes(out)
    for index in range(full - 1):
        out += _xor_block(aes_ecb_decrypt_block(data_key, _xor_block(data[index * 16:(index + 1) * 16], t)), t)
        t = _xts_mul_alpha(t)
    last_full = data[(full - 1) * 16:full * 16]
    stolen = data[full * 16:]
    next_t = _xts_mul_alpha(t)
    pp = _xor_block(aes_ecb_decrypt_block(data_key, _xor_block(last_full, next_t)), next_t)
    partial = pp[:tail]
    cc = stolen + pp[tail:]
    out += _xor_block(aes_ecb_decrypt_block(data_key, _xor_block(cc, t)), t)
    out += partial
    return bytes(out)


# ------------------------------------------------------------------ AES-CCM


def _ccm_mac(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes, tag_len: int) -> bytes:
    """CBC-MAC over B0 || AAD || plaintext per SP 800-38C with L=3."""
    q = 15 - len(nonce)
    flags = bytes([((tag_len - 2) // 2) << 3 | ((len(aad) > 0) << 6) | (q - 1)])
    b0 = flags + nonce + len(plaintext).to_bytes(q, "big")
    blocks = [b0]
    if aad:
        if len(aad) < 0xFF00:
            blocks.append(len(aad).to_bytes(2, "big") + aad)
        elif len(aad) <= 0xFFFFFFFF:
            blocks.append(b"\xff\xfe" + len(aad).to_bytes(4, "big") + aad)
        else:
            blocks.append(b"\xff\xff" + len(aad).to_bytes(8, "big") + aad)
        blocks[-1] += b"\x00" * (-len(blocks[-1]) % 16)
    blocks.append(plaintext + b"\x00" * (-len(plaintext) % 16))
    x = bytes(16)
    for block in blocks:
        for offset in range(0, len(block), 16):
            x = aes_ecb_encrypt_block(key, _xor_block(x, block[offset:offset + 16]))
    s0 = aes_ecb_encrypt_block(key, bytes([q - 1]) + nonce + bytes(q))
    return _xor_block(x, s0)


def _ccm_ctr_crypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    """AES-CTR starting at A0 + 1, counter confined to the trailing L=3 bytes."""
    q = 15 - len(nonce)
    a0 = bytes([q - 1]) + nonce + bytes(q)
    out = bytearray()
    for offset in range(0, len(data), 16):
        index = offset // 16 + 1
        block = bytearray(a0)
        current = int.from_bytes(block[16 - q:], "big") + index
        block[16 - q:] = current.to_bytes(q, "big")
        stream = aes_ecb_encrypt_block(key, bytes(block))
        chunk = data[offset:offset + 16]
        out += bytes(x ^ y for x, y in zip(chunk, stream))
    return bytes(out)


def aes_ccm_seal(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes, tag_len: int) -> bytes:
    mac = _ccm_mac(key, nonce, aad, plaintext, tag_len)[:tag_len]
    return _ccm_ctr_crypt(key, nonce, plaintext) + mac


def aes_ccm_open(key: bytes, nonce: bytes, aad: bytes, data: bytes, tag_len: int) -> bytes:
    body, tag = data[:-tag_len], data[-tag_len:]
    plaintext = _ccm_ctr_crypt(key, nonce, body)
    if _ccm_mac(key, nonce, aad, plaintext, tag_len)[:tag_len] != tag:
        raise ValueError("CCM tag mismatch")
    return plaintext


# ------------------------------------------------------------------ suites

AES_KEY_1 = bytes(range(0x30, 0x50))
AES_KEY_2 = bytes((0x5A + i) & 0xFF for i in range(32))
TWEAK_KEY = bytes((0xC0 + i) & 0xFF for i in range(32))


def suite_aes_cfb8():
    rows = []
    cases = [
        (bytes(range(16)), b""),
        (bytes(range(16)), bytes([0x6B] * 16)),
        (bytes(range(16)), bytes(range(0x6B, 0x6B + 17))),
        (bytes(range(16)), bytes((i * 7 + 3) & 0xFF for i in range(40))),
    ]
    for iv, data in cases:
        rows.append(
            dict(
                key=h(AES_KEY_1),
                iv=h(iv),
                plaintext=h(data),
                ciphertext=h(aes_cfb8_encrypt(AES_KEY_1, iv, data)),
            )
        )
        assert aes_cfb8_decrypt(AES_KEY_1, iv, aes_cfb8_encrypt(AES_KEY_1, iv, data)) == data
    return rows


def suite_aes_xts():
    rows = []
    tweaks = [bytes(16), bytes(range(16))]
    for tweak in tweaks:
        for size in (16, 32, 48, 17, 33, 40, 63):
            data = bytes((i * 11 + 5) & 0xFF for i in range(size))
            ct = aes_xts_encrypt(AES_KEY_1, TWEAK_KEY, tweak, data)
            assert aes_xts_decrypt(AES_KEY_1, TWEAK_KEY, tweak, ct) == data, (size, len(ct))
            rows.append(
                dict(
                    data_key=h(AES_KEY_1),
                    tweak_key=h(TWEAK_KEY),
                    tweak=h(tweak),
                    plaintext=h(data),
                    ciphertext=h(ct),
                )
            )
    # Cross-check the transcription against the library implementation.
    for size in (16, 32, 48, 64, 17, 40, 63):
        data = bytes((i * 3 + 1) & 0xFF for i in range(size))
        enc = Cipher(algorithms.AES(AES_KEY_1 + TWEAK_KEY), modes.XTS(bytes(16))).encryptor()
        try:
            reference = enc.update(data) + enc.finalize()
        except Exception:  # pragma: no cover - library refuses the size
            continue
        assert reference == aes_xts_encrypt(AES_KEY_1, TWEAK_KEY, bytes(16), data), size
    return rows


def suite_aes_ccm():
    rows = []
    for tag_len in (4, 6, 8, 10, 12, 14, 16):
        for aad, plaintext in (
            (b"", b""),
            (b"", bytes(range(1, 24))),
            (bytes(range(0x20, 0x20 + 20)), bytes(range(0x60, 0x60 + 30))),
            (bytes(range(0x20, 0x20 + 32)), b""),
        ):
            nonce = bytes((0x10 + tag_len + i) & 0xFF for i in range(12))
            sealed = aes_ccm_seal(AES_KEY_2, nonce, aad, plaintext, tag_len)
            assert aes_ccm_open(AES_KEY_2, nonce, aad, sealed, tag_len) == plaintext
            rows.append(
                dict(
                    key=h(AES_KEY_2),
                    nonce=h(nonce),
                    aad=h(aad),
                    plaintext=h(plaintext),
                    tag_len=str(tag_len),
                    ciphertext=h(sealed[:-tag_len]),
                    tag=h(sealed[-tag_len:]),
                )
            )
    return rows


def suite_gcm_short_tag():
    rows = []
    for tag_len in (12, 13, 14, 15):
        for aad, plaintext in ((b"", b""), (b"aad", bytes(range(40))), (bytes(range(9)), b"")):
            nonce = bytes((0x40 + tag_len + i) & 0xFF for i in range(12))
            sealed = AESGCM(AES_KEY_1).encrypt(nonce, plaintext, aad)
            body, tag = sealed[:-16], sealed[-16:]
            rows.append(
                dict(
                    key=h(AES_KEY_1),
                    nonce=h(nonce),
                    aad=h(aad),
                    plaintext=h(plaintext),
                    tag_len=str(tag_len),
                    ciphertext=h(body),
                    tag=h(tag[:tag_len]),
                )
            )
    return rows


def suite_xchacha():
    import nacl.bindings as nb

    rows = []
    for aad, plaintext in (
        (b"", b""),
        (b"", bytes(range(0x40))),
        (bytes(range(0x70, 0x80)), bytes(range(0x20))),
        (b"associated", bytes((i * 5 + 9) & 0xFF for i in range(77))),
    ):
        key = bytes((0x80 + i) & 0xFF for i in range(32))
        nonce = bytes((0x00 + i) & 0xFF for i in range(24))
        sealed = nb.crypto_aead_xchacha20poly1305_ietf_encrypt(
            plaintext, aad, nonce, key
        )
        assert nb.crypto_aead_xchacha20poly1305_ietf_decrypt(sealed, aad, nonce, key) == plaintext
        rows.append(
            dict(
                key=h(key),
                nonce=h(nonce),
                aad=h(aad),
                plaintext=h(plaintext),
                ciphertext=h(sealed[:-16]),
                tag=h(sealed[-16:]),
            )
        )
    return rows


def suite_hkdf():
    rows = []
    ikm = bytes(range(0x0B, 0x0B + 22))
    for name, algorithm, size in (
        ("sha384", hashes.SHA384(), 48),
        ("sha512", hashes.SHA512(), 64),
    ):
        for salt, info, length in (
            (b"", b"", 42),
            (bytes(range(1, 14)), bytes(range(0xF0, 0xF0 + 10)), 2 * size),
            (bytes(range(0x20, 0x28)), b"", size - 1),
        ):
            okm = HKDF(algorithm=algorithm, length=length, salt=salt or None, info=info).derive(ikm)
            rows.append(
                dict(hash=name, ikm=h(ikm), salt=h(salt), info=h(info), length=str(length), okm=h(okm))
            )
    return rows


def suite_pbkdf2():
    rows = []
    password = b"correct horse battery staple"
    salt = bytes(range(0x00, 0x10))
    for name, algorithm, size in (
        ("sha256", hashes.SHA256(), 32),
        ("sha384", hashes.SHA384(), 48),
        ("sha512", hashes.SHA512(), 64),
    ):
        for iterations, length in ((1, size), (2, size + 5), (1000, 3 * size)):
            dk = PBKDF2HMAC(algorithm=algorithm, length=length, salt=salt, iterations=iterations).derive(password)
            rows.append(
                dict(
                    hash=name,
                    password=h(password),
                    salt=h(salt),
                    iterations=str(iterations),
                    length=str(length),
                    okm=h(dk),
                )
            )
    return rows


DERIVE_LABEL = b"CryptoStaticLib/DeriveKey/v1\x00"


def suite_derivekey():
    rows = []
    ikm = bytes(range(0x40, 0x40 + 32))
    for context, length in ((b"", 32), (b"aes-256-gcm", 32), ("通道".encode(), 64), (b"x" * 255, 1), (b"long", 8160)):
        okm = HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=DERIVE_LABEL + context).derive(ikm)
        rows.append(dict(context=h(context), ikm=h(ikm), length=str(length), okm=h(okm)))
    return rows


def suite_argon2id_alt():
    rows = []
    for password, salt, m_cost, t_cost, lanes, length in (
        (b"password", bytes(16), 32, 3, 4, 32),
        (bytes(range(0x20)), bytes(range(0x10, 0x10 + 8)), 8, 1, 1, 32),
        (b"", bytes(range(0x30, 0x30 + 16)), 64, 2, 2, 64),
    ):
        tag = Argon2id(salt=salt, length=length, iterations=t_cost, lanes=lanes, memory_cost=m_cost).derive(password)
        rows.append(
            dict(
                password=h(password),
                salt=h(salt),
                m_cost=str(m_cost),
                t_cost=str(t_cost),
                lanes=str(lanes),
                length=str(length),
                tag=h(tag),
            )
        )
    return rows


SUITES = {
    "aes-cfb8": suite_aes_cfb8,
    "aes-xts": suite_aes_xts,
    "aes-ccm": suite_aes_ccm,
    "gcm-short-tag": suite_gcm_short_tag,
    "xchacha": suite_xchacha,
    "hkdf": suite_hkdf,
    "pbkdf2": suite_pbkdf2,
    "derivekey": suite_derivekey,
    "argon2id-alt": suite_argon2id_alt,
}


def emit(name: str, rows: list[dict]) -> str:
    fields = list(rows[0].keys())
    symbol = name.replace("-", "_")
    lines = [
        "// Generated by scripts/gen_vectors.py -- do not edit.",
        f"// suite: {name}",
        "#pragma once",
        "",
        "namespace test_vectors {",
        "",
        f"struct {symbol}_case {{",
    ]
    for field in fields:
        lines.append(f"    const char* {field};")
    lines.append("};")
    lines.append("")
    lines.append(f"inline constexpr {symbol}_case {symbol}_cases[] = {{")
    for row in rows:
        lines.append("    {")
        for field in fields:
            lines.append(f'        "{row[field]}",')
        lines.append("    },")
    lines.append("};")
    lines.append("")
    lines.append(f"inline constexpr std::size_t {symbol}_count = {len(rows)};")
    lines.append("")
    lines.append("}  // namespace test_vectors")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="print suite names")
    parser.add_argument("--out", default=OUT_DIR, help="output directory")
    args = parser.parse_args(argv)

    if args.list:
        for name in SUITES:
            print(name)
        return 0

    os.makedirs(args.out, exist_ok=True)
    for name, builder in SUITES.items():
        rows = builder()
        path = os.path.join(args.out, name + ".inc")
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(emit(name, rows))
        print(f"{name}: {len(rows)} cases -> {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))





