#!/usr/bin/env python3
"""Differential check of a C verifier against reference.py.

Signs random messages under random keys with reference.py, mutates each
signature, key and message in ways that target the encodings (bit flips,
reserved and parity bits, x of 0, p and random values, s of n and above,
s + k*n), and checks that the verifier accepts exactly the cases that
reference.verify accepts.

Build the verifier against libsecp521r1 (https://github.com/rbitcoin-org/libsecp521r1):

    make -C <libsecp521r1>/p521 build/libsecp521r1.a
    cc -O2 -I<libsecp521r1>/p521/include libsecp521r1_verify.c \\
        <libsecp521r1>/p521/build/libsecp521r1.a -o verify

then run, from this directory:

    ./differential.py ./verify [seed] [keys]

Each key gives one valid signature and 25 mutations of it.
"""
import random
import subprocess
import sys

from reference import N, P, bytes_from_int, int_from_bytes, pubkey_gen, sign, verify


def mutate(rng, pk, msg, sig):
    p, m, s = bytearray(pk), bytearray(msg), bytearray(sig)
    k = rng.randrange(9)
    if k == 0:
        s[rng.randrange(132)] ^= 1 << rng.randrange(8)
    elif k == 1:
        p[rng.randrange(66)] ^= 1 << rng.randrange(8)
    elif k == 2:
        s[0] ^= 1 << rng.randrange(8)
    elif k == 3:
        p[0] ^= 1 << rng.randrange(8)
    elif k == 4:
        # s + k*n, the same s mod n, while it fits in 66 bytes.
        v = int_from_bytes(bytes(s[66:])) + N * rng.randrange(1, 128)
        if v < 2**528:
            s[66:] = bytes_from_int(v)
    elif k == 5:
        s[:66] = bytes_from_int(rng.choice([0, 1, 2, P - 1, P, rng.randrange(2**521)]))
        s[0] |= rng.choice([0, 0x80])
    elif k == 6:
        s[66:] = bytes_from_int(rng.choice([0, 1, N - 1, N, N + 1, 2**521 - 1, rng.randrange(2**528)]))
    elif k == 7:
        p[:] = bytes_from_int(rng.choice([0, 1, 2, P - 1, P, rng.randrange(2**521)]))
        p[0] |= rng.choice([0, 0x80])
    elif m:
        m[rng.randrange(len(m))] ^= 1
    else:
        m = bytearray(b"\x00")
    return bytes(p), bytes(m), bytes(s)


def main():
    verifier = sys.argv[1]
    rng = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 1)
    keys = int(sys.argv[3]) if len(sys.argv) > 3 else 20
    cases = []
    for _ in range(keys):
        sk = bytes_from_int(rng.randrange(1, N))
        pk = pubkey_gen(sk)
        msg = rng.randbytes(rng.choice([0, 1, 32, 32, 77]))
        sig = sign(msg, sk, rng.randbytes(32))
        cases.append((pk, msg, sig))
        cases += [mutate(rng, pk, msg, sig) for _ in range(25)]
    inp = "".join(f"{p.hex()} {m.hex() or '-'} {s.hex()}\n" for p, m, s in cases)
    out = subprocess.run([verifier], input=inp.encode(), capture_output=True, check=True).stdout.split()
    assert len(out) == len(cases)
    bad = valid = 0
    for (p, m, s), got in zip(cases, out):
        want = verify(m, p, s)
        valid += want
        if want != (got == b"1"):
            bad += 1
            print("MISMATCH", p.hex(), m.hex() or "-", s.hex(), "reference:", want)
    print(f"{len(cases)} cases, {valid} valid, {bad} mismatches")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
