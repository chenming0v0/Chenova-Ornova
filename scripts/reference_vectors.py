# SPDX-License-Identifier: AGPL-3.0-only
"""使用独立 cryptography 实现生成公开测试向量；固定密钥仅用于测试。"""
import argparse
import hashlib
import hmac
import json
from pathlib import Path
import struct
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def raw_public(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def header(kind, length, number=0, encrypted=False):
    return struct.pack("!4sBBBBHHI16sQ", b"ORNV", 0, 1, kind, int(encrypted), 40, length, 0, bytes([7]) * 16, number)


def generate():
    alice = ed25519.Ed25519PrivateKey.from_private_bytes(bytes([1]) * 32)
    bob = ed25519.Ed25519PrivateKey.from_private_bytes(bytes([2]) * 32)
    xalice = x25519.X25519PrivateKey.from_private_bytes(bytes([3]) * 32)
    xbob = x25519.X25519PrivateKey.from_private_bytes(bytes([4]) * 32)
    secret = bytes([5]) * 32
    context = bytes([6]) * 16
    u1 = context + raw_public(alice) + raw_public(bob) + bytes([8]) * 32 + raw_public(xalice) + bytes([1, 0, 1, 1, 0, 1]) + struct.pack("!II", 1, 1)
    h1 = header(0x10, len(u1) + 96) + u1
    h1 += alice.sign(b"ornova/h1/v0\0" + h1)
    h1 += hmac.digest(secret, b"ornova/h1-admit/v0\0" + h1, "sha256")
    u2 = hashlib.sha256(h1).digest() + bytes([9]) * 32 + raw_public(xbob) + struct.pack("!BBHI", 0, 1, 1, 1)
    h2 = header(0x11, len(u2) + 96) + u2
    h2 += bob.sign(b"ornova/h2/v0\0" + h1 + h2)
    h2 += hmac.digest(secret, b"ornova/h2-admit/v0\0" + h2, "sha256")
    transcript = hashlib.sha256(b"ornova/transcript/v0\0" + h1 + h2).digest()
    shared = xalice.exchange(xbob.public_key())
    assert shared == xbob.exchange(xalice.public_key())
    keys = {}
    for name, domain, length in [("k_i2r", b"key/i2r", 32), ("k_r2i", b"key/r2i", 32), ("n_i2r", b"nonce/i2r", 4), ("n_r2i", b"nonce/r2i", 4)]:
        keys[name] = HKDF(hashes.SHA256(), length, transcript, b"ornova/" + domain + b"/v0\0" + transcript).derive(shared)
    packets = {}
    for name, kind, key, prefix, number, payload in [
        ("h3", 0x12, "k_i2r", "n_i2r", 0, transcript),
        ("h4", 0x13, "k_r2i", "n_r2i", 0, transcript),
        ("data_i2r", 0x20, "k_i2r", "n_i2r", 1, b"golden diagnostic"),
    ]:
        aad = header(kind, len(payload) + 16, number, True)
        packets[name] = aad + ChaCha20Poly1305(keys[key]).encrypt(keys[prefix] + struct.pack("!Q", number), payload, aad)
    result = {"note": "公开测试密钥，禁止用于真实身份或会话", "generator": "Python cryptography; independent of Rust implementation"}
    fields = {"alice_public": raw_public(alice), "bob_public": raw_public(bob), "xalice_public": raw_public(xalice), "xbob_public": raw_public(xbob), "context": context, "secret": secret, "session": bytes([7]) * 16, "h1": h1, "h2": h2, "transcript": transcript, "shared": shared, **keys, **packets}
    result.update({name: value.hex() for name, value in fields.items()})
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    path = Path(__file__).resolve().parents[1] / "spec/vectors/v0.json"
    expected = generate()
    if args.check:
        assert json.loads(path.read_text(encoding="utf-8")) == expected
        print("Independent protocol vectors match")
    else:
        path.write_text(json.dumps(expected, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
        print("Wrote public protocol test vectors")


if __name__ == "__main__":
    main()
