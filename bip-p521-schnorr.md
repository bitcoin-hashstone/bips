```
  BIP: ?
  Title: Schnorr Signatures over P-521
  Authors: Brandon Black <freedom@reardencode.com>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: BSD-2-Clause
```

## Abstract

This document specifies Schnorr signatures over the NIST P-521 curve (secp521r1). The scheme is the `libp521/v4` profile of [libp521](https://github.com/Roasbeef/libp521) with its `packed66` encoding ([specification](https://github.com/Roasbeef/libp521/blob/848ce8e45789d1e3e310203b5d0944752354abce/docs/wiki/specs/packed.md) at commit `848ce8e457`; the draft-1 `schnorr.md` beside it is the older *x*-only scheme), as [libsecp521r1](https://github.com/rbitcoin-org/libsecp521r1) implements it. It follows BIP340's shape, with these differences:

- **Full points with parity.** Public keys and nonce points are 66-byte encodings of full points. The *y* parity sits in a spare bit of the top byte, so there is no implicit-even-*y* convention.
- **SHAKE256, length-framed.** The nonce, the challenge and the auxiliary mask are 66-byte SHAKE256 outputs over a framed transcript, and the nonce and challenge are reduced mod *n*.
- **Arbitrary-length messages.**

| | P-521 |
|---|---|
| Secret key | 66 bytes |
| Public key | 66 bytes |
| Signature | 132 bytes |

How these signatures are used in transactions (opcodes, key lengths, sighash, validation cost) is specified separately.

## Motivation

secp256k1's discrete logarithm costs about 2<sup>128</sup> group operations. P-521 costs about 2<sup>260</sup>. A curve with that margin protects against improvements to Pollard's rho, and against practical forms of non-uniform precomputation attacks, that would weaken secp256k1 while leaving larger curves secure.

P-521 has been standardized for two decades: SEC 2 (secp521r1), FIPS 186-5 and SP 800-186. Its parameters are fixed, widely implemented and studied. Its field prime is the Mersenne prime 2<sup>521</sup> − 1, and its group has prime order, so there is no cofactor.

The scheme keeps the properties of BIP340 that Bitcoin protocols rely on:
- domain-separated hashing;
- auxiliary randomness mixed into nonce derivation;
- batch verifiability;
- strong unforgeability;
- key-prefixed challenges.

MuSig2-style and FROST-style protocols and adaptor signatures therefore carry over. libp521 specifies MuSig2, adaptor signatures and HD derivation for this profile.

## Specification

### Curve

P-521 is the curve *y*<sup>2</sup> = *x*<sup>3</sup> − 3*x* + *b* over the field of *p* = 2<sup>521</sup> − 1 elements, with the constant *b*, the generator *G* and its prime order *n* of SEC 2, section 2.6.1 (secp521r1), equal to those of FIPS 186-5 and SP 800-186. The group has cofactor 1. [reference.py](bip-p521-schnorr/reference.py) lists the constants.

### Notation

- Lowercase variables are integers or byte strings. Uppercase variables are points.
- *int(x)* is the integer that the byte string *x* encodes in big-endian order. *bytes(x)* is the 66-byte big-endian encoding of the integer 0 ≤ *x* < 2<sup>528</sup>.
- `||` is byte-string concatenation, and ⊕ is bytewise XOR.
- *u64(x)* is the 8-byte big-endian encoding of an integer 0 ≤ *x* < 2<sup>64</sup>, and *frame(x)* = *u64(len(x))* || *x* for a byte string *x*.
- *encode_point(P)*, for a point *P* = (*x*, *y*) other than infinity, is *bytes(x* + 2<sup>527</sup>·(*y* mod 2)*)*. The first byte is 0x00, 0x01, 0x80 or 0x81: bit 7 is the parity of *y*, bits 6 to 1 are zero, and bit 0 is the top bit of *x*. The point at infinity has no encoding.
- *decode_point(enc)*, for a 66-byte string *enc*, fails if *enc*[0] & 0x7e ≠ 0. Otherwise let *x* = *int(enc)* mod 2<sup>527</sup>; fail if *x* ≥ *p*. Let *c* = *x*<sup>3</sup> − 3*x* + *b* mod *p* and *y* = *c*<sup>2<sup>519</sup></sup> mod *p*; fail if *y*<sup>2</sup> ≠ *c* mod *p*. Return (*x*, *y*) if *y* mod 2 equals bit 7 of *enc*[0], and (*x*, *p* − *y*) otherwise. The all-zero string decodes: *x* = 0 is a point on P-521.
- *expand(tag, parts…)* is the first 66 bytes of SHAKE256 (FIPS 202) of *frame*("libp521/v4") || *frame*("SHAKE256") || *frame(tag)* || *u64*(66) || *frame(part<sub>1</sub>)* || … || *frame(part<sub>k</sub>)*. Tags and the two fixed strings are ASCII without a terminating NUL. An empty part contributes eight zero bytes.
- *hash_to_scalar(tag, parts…)* = *int(expand(tag, parts…))* mod *n*.
- The tags are `schnorr/aux`, `schnorr/nonce` and `schnorr/challenge`.

### Public key generation

Input: a secret key *sk*, a 66-byte string.

1. Fail if *len(sk)* ≠ 66. Let *d* = *int(sk)*. Fail if *d* = 0 or *d* ≥ *n*.
2. Return *encode_point(d·G)*.

No negation is applied. The public key encodes the point *d·G* itself, including its *y* parity.

A secret key is a uniform integer in [1, *n* − 1]. Drawing 66 random bytes, clearing the top seven bits, and rejecting *d* = 0 or *d* ≥ *n* is acceptable: the rejection probability is about 2<sup>−262</sup>.

### Default signing

Inputs:
- the secret key *sk*: 66 bytes;
- the message *m*: a byte string of any length;
- auxiliary random data *a*: 32 bytes.

1. Fail if *len(sk)* ≠ 66 or *len(a)* ≠ 32. Let *d* = *int(sk)*. Fail if *d* = 0 or *d* ≥ *n*.
2. Let *P* = *d·G* and *pk* = *encode_point(P)*.
3. Let *t* = *bytes(d)* ⊕ *expand*(`schnorr/aux`, *a*).
4. Let *k* = *hash_to_scalar*(`schnorr/nonce`, *t*, *pk*, *m*). Fail if *k* = 0.
5. Let *R* = *k·G* and *r* = *encode_point(R)*.
6. Let *e* = *hash_to_scalar*(`schnorr/challenge`, *r*, *pk*, *m*).
7. Let *sig* = *r* || *bytes((k + e·d) mod n)*.
8. If *Verify(pk, m, sig)* fails, abort.
9. Return *sig*.

As in BIP340:
- the auxiliary data should be fresh randomness where available, and all-zero is acceptable otherwise;
- other nonce derivations are permitted when they produce *k* uniformly at random from the signer's perspective and never reuse *k* across different messages;
- signers MUST derive *k* from at least bitlen(*n*) = 521 bits of hash output. A nonce with known or zero bits lets lattice attacks recover *d*. This is the failure behind CVE-2024-31497 in PuTTY's P-521 ECDSA, where nonces with 9 leading zero bits let the key be recovered from about 60 signatures.

### Verification

Inputs:
- the public key *pk*: 66 bytes;
- the message *m*: any length;
- the signature *sig*: 132 bytes.

1. Fail if *len(pk)* ≠ 66 or *len(sig)* ≠ 132.
2. Let *P* = *decode_point(pk)*. Fail if decoding fails.
3. Let *r* = *sig*[0:66] and *R* = *decode_point(r)*. Fail if decoding fails.
4. Let *s* = *int(sig*[66:132]). Fail if *s* ≥ *n*.
5. Let *e* = *hash_to_scalar*(`schnorr/challenge`, *r*, *pk*, *m*).
6. Fail if *s·G* ≠ *R* + *e·P*.
7. Succeed.

Steps 3 and 6 together are equivalent to computing *R'* = *s·G* − *e·P* and requiring that *R'* is not infinity and *encode_point(R')* = *r*: every finite point has exactly one encoding, and *R* is never infinity. An implementation may use either form.

### Batch verification

Given *u* triples (*pk<sub>i</sub>*, *m<sub>i</sub>*, *sig<sub>i</sub>*):

1. Run steps 1–5 of Verification for each triple.
2. Choose *a*<sub>1</sub> = 1, and draw *a*<sub>2</sub>…*a<sub>u</sub>* uniformly from [1, *n* − 1], after every *e<sub>i</sub>* is fixed. They may be derived from a CSPRNG seeded with all the inputs, as in BIP340.
3. Succeed if and only if (Σ *a<sub>i</sub>·s<sub>i</sub>*)·*G* = Σ *a<sub>i</sub>·R<sub>i</sub>* + Σ (*a<sub>i</sub>·e<sub>i</sub>*)·*P<sub>i</sub>*.

Because *R<sub>i</sub>* is a full point, decoding it needs no parity convention. Batch verification and individual verification accept exactly the same signatures, except with negligible probability.

## Rationale

**Why an existing profile.** libp521 specifies this scheme together with MuSig2, adaptor signatures and HD derivation over the same encodings and hashing, with machine-checked proofs of its framing and scalar reduction. Adopting its `libp521/v4` profile unchanged means signatures, keys and multi-party protocols interoperate with that work. reference.py reproduces libp521's packed66 Schnorr example (`testdata/packed66/shake256.txt`: secret key 3, auxiliary integer 4, message `libp521`) byte for byte, and libsecp521r1's test suite runs all of libp521's packed66 vectors.

**Encoding parity rather than using *x*-only points.** A P-521 *x* takes 521 of the 528 bits in 66 bytes, so the parity costs no bytes. Encoding it removes:

- the implicit-even-*y* rule;
- the signer-side negation of *d* and *k*;
- the parity tracking that BIP341 tweaks and BIP327 key aggregation needed.

The remaining six spare bits must be zero, so each point has exactly one encoding.

**Why SHAKE256 rather than SHA-256.**
- A 66-byte output needs a hash with at least that much output. SHAKE256 gives any length in one call, so the nonce, the challenge and the mask are each one invocation, not a concatenation of SHA-256 outputs. Concatenated SHA-256 outputs also have no more than about 2<sup>128</sup> collision resistance (Joux, 2004).
- SHAKE256 is in FIPS 202, and P-521's standard suites already pair the curve with a 512-bit-class hash. Its security level matches the curve's.
- The cost is a second hash primitive in consensus, beside SHA-256. Transaction signatures still sign a SHA-256 sighash, so a transaction's collision resistance stays at Bitcoin's existing 2<sup>128</sup>. The wider hash raises the cost of attacks on the signature itself, such as recovering keys or nonces.

**Why frame every input.** Each part is prefixed by its length, the output length is in the transcript, and the profile name and tag come first. No two distinct (tag, parts) inputs share a transcript, so the nonce, the challenge and the mask are independent functions, and a different profile, tag or output length gives unrelated output.

**Why 66 bytes reduced mod *n* is enough.** The gap 2<sup>521</sup> − *n* is about 2<sup>259</sup>. Reducing a uniform 528-bit value mod *n* is within statistical distance about 2<sup>−262.5</sup> of uniform, far below the 2<sup>−128</sup>-scale bias BIP340 accepts on secp256k1 and below anything a lattice attack can use. All 528 bits contribute. Rejection sampling would be exactly uniform but adds a retry branch that no test vector could ever reach.

**Why the full mask.** The auxiliary mask is 66 bytes, the width of *bytes(d)*, so every bit of the secret key is masked. A mask or nonce seed narrower than *n* would cap multi-target key recovery below the curve's security.

**Why arbitrary-length messages.** This follows the BIP340 amendment for variable-length messages. Transaction signatures sign a 32-byte sighash, and other uses need no pre-hashing.

**Another P-521 Schnorr scheme.** Portland.HODL independently carried BIP340 over to P-521 for SHRINCSnet ([shrincsnet/bitcoin-dev `78deb35545`](https://github.com/shrincsnet/bitcoin-dev/commit/78deb35545264ddb443dbd24c1e2a0d50abc30c9)): 66-byte *x*-only keys with BIP340's implicit even *y*, and a challenge from SHA-512 tagged hashes. Keys and signatures have the same sizes as here, but the two schemes do not verify each other's signatures. This document keeps the parity bit and libp521's hashing so that libp521's multi-party protocols and HD derivation apply unchanged.

**Why not ECDSA.** Schnorr signatures are linear, which MuSig2, FROST and adaptor signatures need, and they batch-verify. libsecp521r1 measures P-521 ECDSA verification at about 1.3 times the cost of this scheme's.

## Backward compatibility

This document defines a new signature scheme and changes no existing rule, so it introduces no incompatibility. Its signatures and keys are not interchangeable with those of BIP340, of P-521 ECDSA, or of the other P-521 Schnorr scheme named above, and verifying them needs an implementation of this document. [bip-tapscript-c2](bip-tapscript-c2.md) covers the compatibility of their use in transactions.

## Test vectors and reference implementation

- [reference.py](bip-p521-schnorr/reference.py): reference implementation; pure Python, variable-time, not for production.
- [gen_vectors.py](bip-p521-schnorr/gen_vectors.py) generates [test-vectors.csv](bip-p521-schnorr/test-vectors.csv): 27 vectors.
  - Valid signatures cover secret keys 3 and *n* − 1, both public-key parities, both *R* parities, and empty, 1-byte, 32-byte and 100-byte messages, and include libp521's packed66 example (secret key 3, auxiliary integer 4, message `libp521`).
  - No vector exercises a nonce of zero. One occurs with probability about 2<sup>−521</sup>, so none can be constructed.
  - Invalid cases:
    - a flipped public-key parity bit;
    - a public key with a reserved bit set;
    - public-key *x* = *p*;
    - public-key *x* not on the curve;
    - the public key with *x* = 0, a valid point, with another key's signature, with and without the parity bit set;
    - an altered message;
    - a flipped *R* parity bit;
    - *R* with a reserved bit set;
    - *R* not on the curve;
    - *R* *x* = *p*, with and without the parity bit set;
    - *R* with *x* = 0, a valid point, and *s* = *e*·*d*;
    - *s* + *n*;
    - *s* = *n*;
    - *s* = 2<sup>521</sup> − 1;
    - *s* = 0;
    - a truncated signature, and one a byte too long;
    - public-key *x* = *p* with the parity bit set;
    - a public key in the 67-byte compressed SEC1 encoding.

libsecp521r1 at commit [`0b8f672835`](https://github.com/rbitcoin-org/libsecp521r1/commit/0b8f672835bba6899b8737aa1b6bd9d625a1a6f0) verifies every vector as the file says ([bip-tapscript-c2](bip-tapscript-c2.md)'s reference implementation runs the file against it), and signs as reference.py does. [differential.py](bip-p521-schnorr/differential.py) checks a verifier built from it ([libsecp521r1_verify.c](bip-p521-schnorr/libsecp521r1_verify.c)) against reference.py on random signatures and on mutations of their keys, signatures and messages. At that commit, seeds 1 to 4 with 30 keys each (`./differential.py ./verify <seed> 30`, 780 cases a seed) report no mismatches.

## Acknowledgements

The scheme is Olaoluwa Osuntokun's (Roasbeef): this document specifies the `libp521/v4` profile of [libp521](https://github.com/Roasbeef/libp521), including its packed point encoding, its framed SHAKE256 transcripts and 66-byte scalar draws, and the rationale and machine-checked proofs behind them. Its published packed66 example is the check that reference.py implements the same scheme. This document follows the structure and much of the rationale of BIP340 by Pieter Wuille, Jonas Nick and Tim Ruffing.

## Copyright

This document and its auxiliary files are licensed under the 2-clause BSD license.
