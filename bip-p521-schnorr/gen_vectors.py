#!/usr/bin/env python3
"""Generate test-vectors.csv for P-521 packed66 Schnorr signatures."""
import csv
import hashlib
import sys

from reference import N, P, SIZE, bytes_from_int, challenge, decode_point, int_from_bytes, pubkey_gen, sign, verify


def det(label: str, n: int) -> bytes:
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(f"{label}/{i}".encode()).digest()
        i += 1
    return out[:n]


def not_on_curve_x() -> bytes:
    x = 1
    while True:
        b = bytes_from_int(x)
        if decode_point(b) is None:
            return b
        x += 1


rows = []


def add(sk, pk, aux, msg, sig, result, comment):
    assert verify(msg, pk, sig) == result, comment
    rows.append([len(rows), sk.hex().upper(), pk.hex().upper(), aux.hex().upper(),
                 msg.hex().upper(), sig.hex().upper(), str(result).upper(), comment])


good = []
cases = [
    (bytes_from_int(3), bytes(32), bytes(32), "secret key 3, zero aux, 32-byte zero message"),
    (det("P521/sk1", SIZE), det("aux1", 32), det("msg1", 32), "random key, 32-byte message"),
    (bytes_from_int(N - 1), b"\xff" * 32, b"", "secret key n-1, empty message"),
    (det("P521/sk2", SIZE), det("aux2", 32), b"\x00", "1-byte message"),
    (det("P521/sk3", SIZE), det("aux3", 32), det("msg3", 100), "100-byte message"),
]
for sk, aux, msg, comment in cases:
    if not 1 <= int_from_bytes(sk) < N:
        sk = bytes_from_int(int_from_bytes(sk) % (N - 1) + 1)
    pk = pubkey_gen(sk)
    sig = sign(msg, sk, aux)
    add(sk, pk, aux, msg, sig, True, comment)
    good.append((pk, msg, sig))
# Both public key parities and both R parities appear among the valid vectors.
assert {pk[0] >> 7 for pk, _, _ in good} == {0, 1}
assert {sig[0] >> 7 for _, _, sig in good} == {0, 1}

pk, msg, sig = good[1]
e = b""
top = 1 << 7
add(e, bytes([pk[0] ^ top]) + pk[1:], e, msg, sig, False, "public key parity bit flipped")
add(e, bytes([pk[0] | 0x02]) + pk[1:], e, msg, sig, False, "public key reserved bit set")
add(e, bytes_from_int(P), e, msg, sig, False, "public key x = p (not a field element)")
add(e, not_on_curve_x(), e, msg, sig, False, "public key x not on curve")
add(e, pk, e, msg[:-1] + bytes([msg[-1] ^ 1]), sig, False, "message altered")
add(e, pk, e, msg, bytes([sig[0] ^ top]) + sig[1:], False, "R parity bit flipped")
add(e, pk, e, msg, bytes([sig[0] | 0x40]) + sig[1:], False, "R reserved bit set")
add(e, pk, e, msg, not_on_curve_x() + sig[SIZE:], False, "R x not on curve")
add(e, pk, e, msg, bytes_from_int(P) + sig[SIZE:], False, "R x = p")
s = int_from_bytes(sig[SIZE:])
add(e, pk, e, msg, sig[:SIZE] + bytes_from_int(s + N), False, "s + n (same s mod n)")
add(e, pk, e, msg, sig[:SIZE] + bytes_from_int(N), False, "s = n")
add(e, pk, e, msg, sig[:-1], False, "signature one byte short")
# x = 0 is a point on P-521: a key with x = 0 parses, and only the signature fails.
assert decode_point(bytes(SIZE)) is not None
add(e, bytes(SIZE), e, msg, sig, False, "public key x = 0 (a curve point), signature by another key")
# r with x = 0 is a point too, so R' = R + eP - sG is checked rather than rejected at parse.
pk0, msg0, _ = good[0]
s0 = challenge(bytes(SIZE), pk0, msg0) * 3 % N
add(e, pk0, e, msg0, bytes(SIZE) + bytes_from_int(s0), False, "R with x = 0, s = e*d")
# Wrong lengths, the other encoding of x = p, and s = 0.
xy = decode_point(pk)
add(e, bytes([2 + (xy[1] & 1)]) + bytes_from_int(xy[0]), e, msg, sig, False, "public key in 67-byte compressed SEC1 encoding")
add(e, pk, e, msg, sig + b"\x00", False, "signature one byte too long")
add(e, bytes([0x81]) + b"\xff" * (SIZE - 1), e, msg, sig, False, "public key x = p with the parity bit set")
add(e, pk, e, msg, sig[:SIZE] + bytes(SIZE), False, "s = 0")
# libp521's packed66 example (testdata/packed66/shake256.txt at e364d0e): its "public" and
# "signature" lines.
sk3 = bytes_from_int(3)
lp_sig = sign(b"libp521", sk3, (4).to_bytes(32, "big"))
add(sk3, pubkey_gen(sk3), (4).to_bytes(32, "big"), b"libp521", lp_sig, True, "libp521 packed66 example: secret key 3, aux 4")
# s below 2**521 but not below n, R with x = p and the parity bit set, and the other point with x = 0.
add(e, pk, e, msg, sig[:SIZE] + bytes_from_int(2**521 - 1), False, "s = 2^521 - 1")
add(e, pk, e, msg, bytes([0x81]) + b"\xff" * (SIZE - 1) + sig[SIZE:], False, "R x = p with the parity bit set")
assert decode_point(bytes([0x80]) + bytes(SIZE - 1)) is not None
add(e, bytes([0x80]) + bytes(SIZE - 1), e, msg, sig, False,
    "public key x = 0 with the parity bit set (a curve point), signature by another key")

w = csv.writer(sys.stdout, lineterminator="\n")
w.writerow(["index", "secret key", "public key", "aux_rand", "message", "signature", "verification result", "comment"])
w.writerows(rows)
