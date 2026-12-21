```
  BIP: ?
  Layer: Consensus (soft fork)
  Title: P-521 Public Keys in Tapscript
  Authors: Brandon Black <freedom@reardencode.com>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: BSD-2-Clause
  Requires: 341, 342, p521-schnorr
```

## Abstract

This document gives meaning to one public key length that BIP342 tapscript (leaf version 0xc0) currently treats as an unknown key type: 66-byte keys become P-521 Schnorr keys ([bip-p521-schnorr](bip-p521-schnorr.md)).

`OP_CHECKSIG`, `OP_CHECKSIGVERIFY`, and `OP_CHECKSIGADD` verify signatures for these keys, and each check is charged a key-type-specific validation weight.

No new opcodes, leaf versions, or output types are introduced. The rules apply wherever tapscript runs: P2TR (BIP341) script paths and P2MR (BIP360) leaves.

## Motivation

P-521 gives a much larger security margin against discrete logarithm attacks than secp256k1: about 2<sup>260</sup> group operations against about 2<sup>128</sup>. It is a long-standing standard curve (SEC 2, FIPS 186-5), independent of secp256k1.

BIP342 anticipated exactly this upgrade. A public key that is neither empty nor 32 bytes is "of an *unknown public key type*", and "Unknown public key types allow adding new signature validation rules through softforks." Using that hook means:
- every existing tapscript tool, descriptor, and wallet code path keeps working;
- the new keys compose with secp256k1 and other signatures in ordinary scripts. For example, `<k1> OP_CHECKSIGVERIFY <p521> OP_CHECKSIGVERIFY <shrincs> OP_CHECKSHRINCS` requires all three;
- the new keys are usable in Taproot and in P2MR without a second deployment.

## Specification

The rules below replace BIP342's *Rules for signature opcodes* for public keys of 66 bytes in leaf version 0xc0. All other BIP342 rules, including those for 0-byte, 32-byte, and other-length keys, are unchanged.

### Key type

| Public key size | Key type | key_version | Signature sizes (without / with hash_type) | Validation weight per check |
|---|---|---|---|---|
| 66 bytes | P-521 | 0x04 | 132 / 133 | 201 |

### Signature opcodes

When `OP_CHECKSIG`, `OP_CHECKSIGVERIFY`, or `OP_CHECKSIGADD` executes with a public key *pk* of 66 bytes and a signature *sig*, this section replaces only BIP342's handling of the key: its validation, the signature message, and the weight charged. Each opcode's stack handling is BIP342's, unchanged. A check that BIP342 would treat as failed, as for an empty signature, makes `OP_CHECKSIG` push an empty vector, makes `OP_CHECKSIGADD` push *n* unchanged, and makes `OP_CHECKSIGVERIFY` fail. A check that succeeds makes `OP_CHECKSIG` push 1, makes `OP_CHECKSIGADD` push *n* + 1, and makes `OP_CHECKSIGVERIFY` push nothing.

1. If *sig* is the empty vector, the check fails as BIP342's does for an empty signature. No validation weight is charged.
2. Otherwise:
   1. Decrement the validation weight budget by 201. If the budget falls below zero, the script MUST fail.
   2. If *len(sig)* = 132, let *hash_type* = 0x00 and *sig'* = *sig*. If *len(sig)* = 133, let *hash_type* = *sig*[132] and *sig'* = *sig*[0:132]; if *hash_type* = 0x00, the script MUST fail. Any other length MUST fail.
   3. Compute the signature message *msg* as in BIP342: *hash<sub>TapSighash</sub>*(0x00 || *SigMsg(hash_type, 1)* || *ext*). In *ext*, set *key_version* to 0x04. If *hash_type* is invalid under BIP341, the script MUST fail.
   4. Verify *sig'* over *msg* under *pk* with the bip-p521-schnorr verification algorithm. If verification fails, including because *pk* does not decode to a point, the script MUST fail.
   5. The check succeeds.

**Invalid encodings with an empty signature.** A 66-byte public key that does not decode to a point does not fail the script when the signature is empty. This matches BIP342's 32-byte keys, which are only parsed when a signature is checked.

**Only the packed encoding.** A 66-byte key is a bip-p521-schnorr `packed66` key. A key with a reserved bit set, an *x* of *p* or more, or an *x* with no point on the curve is not a point. The 67-byte SEC1 compressed and 133-byte uncompressed encodings of P-521 points remain unknown key types.

### Validation weight

The weight meets one goal and falls short of another:
1. An *n*-of-*n* script of P-521 keys must never exhaust its input's budget.
2. The worst-case block validation time should not rise beyond today's. A check's weight would then have to be at least 50 times its verification time relative to a BIP340 check.

For (1), each additional P-521 check with a SIGHASH_DEFAULT signature adds exactly 201 bytes to the witness: the 132-byte signature, its 1-byte length, and the 67-byte key push and the opcode in the script. The weight is set at that ceiling, the most that (1) allows.

For (2), single-core key parsing plus verification in [libsecp521r1](https://github.com/rbitcoin-org/libsecp521r1) (portable C, a 9×58-bit field on 64-bit targets with a native 128-bit integer type, no assembly) was benchmarked against BIP340 verification in libsecp256k1 (x86-64 assembly on x86-64, portable C on ARM64), built by the same compiler and harness. The ratios below come from libsecp521r1's `BENCHMARKING.md` and from GitHub Actions runs of its benchmark at commit `ed680eca5c` and at the tip of its pull request #1 (`78bae14411`), all at `-O3`:

| CPU (compiler) | Ratio to BIP340 | Time over weight 201 |
|---|---|---|
| x86-64, `BENCHMARKING.md` | 4.87× | +21% |
| x86-64 GitHub runner (gcc 13) | 4.95–5.50× | +23–37% |
| x86-64 GitHub runner (clang 18) | 5.94–5.95× | +48% |
| Arm64 GitHub runner (gcc 13) | 5.06–5.08× | +26% |
| Apple M1, virtual (Apple clang 17) | 4.65–5.35× | +16–33% |
| Weight 201 / 50 | 4.02× | |

**A block full of P-521 checks can take about 20% longer to validate than today's worst case on x86-64, and up to about 50% longer on the measured runners.** Matching the measured cost would need a weight of 233 to 298. This draft accepts the excess in exchange for goal (1): with a weight of 243 (4.87×), a 3-of-3 of P-521 keys in a P2TR script path, or a 2-of-2 in a P2MR leaf, would already exhaust its budget unless padded with extra witness data. Builds without a native 128-bit type take libsecp521r1's fallbacks (libsecp256k1's 128-bit struct emulation on 64-bit MSVC, and 21×25-bit limbs on 32-bit targets) and are slower; they have not been measured against this weight.

Goal (1) covers scripts with a distinct key per check. A script that reuses one key for many checks (for example, through `OP_2DUP`) adds only the signature and a couple of opcodes per check, and can exhaust the budget. BIP342 instead sized 50 below a lone 64-byte signature, so that even key reuse never exhausts the budget. A weight of 201 cannot do that without undercharging verification further.

## Rationale

**Why reuse `OP_CHECKSIG` rather than new opcodes.**
- Key-length dispatch is the upgrade path BIP342 defined, and existing interpreters already route unknown lengths to a single branch.
- New opcodes would force every script template, miniscript fragment, and descriptor to fork by curve. Reusing the opcodes lets a 2-of-3 mix secp256k1 and P-521 keys with `OP_CHECKSIGADD` unchanged.
- The confusion that new opcodes avoid elsewhere (ECDSA versus Schnorr under one opcode) does not arise. The signature scheme is Schnorr in every case, and the key length fixes the curve.

**Why *key_version* 0x04.** BIP342 commits to *key_version* "for future extensions that define unknown public key types, making sure signatures can't be moved from one key type to another." A distinct value guarantees that the message a P-521 key signs differs from the message any other key type signs on the same transaction. 0x01 and 0x02 are bip-bk-tapscript's and 0x03 is bip-checkshrincs's, so 0x04 stays distinct from every draft key type, whichever of them activate.

**Why a weight above 50.**
- P-521 verification measures 4.65–5.95× the cost of BIP340 verification (see Validation weight).
- Charging BIP342's flat 50 would let a block filled with these checks take about five to six times longer to validate than the worst case today.
- Today a check with a 66-byte key is charged BIP342's 50, as an unknown key type. Raising that charge only tightens, so any weight of 50 or more is soft-fork compatible.

**Why not weight 243.** It would match the 4.87× of libsecp521r1's `BENCHMARKING.md`, though not the slower runners. But a P-521 check adds only 201 witness bytes, and the budget is 50 plus the witness size. Each check at 243 would cost 42 more than the bytes it adds, and the rest of a minimal witness (the control block and length prefixes) adds under 50 more to the budget. A 3-of-3 in a P2TR script path (budget 691, cost 729) and a 2-of-2 in a P2MR leaf (budget 458, cost 486) would fail, and such scripts would need dummy witness bytes. 201 makes *n*-of-*n* always fit, at the cost of a block of P-521 checks validating about 20–50% slower than today's worst case, depending on CPU and compiler.

**Why the packed 66-byte key and not SEC1.** bip-p521-schnorr's keys keep the *y* parity in a spare bit, so they are one byte shorter than SEC1 compressed keys and have exactly one encoding per point. A single key length also keeps dispatch by length unambiguous.

**Another placement.** Portland.HODL's SHRINCSnet implementation ([shrincsnet/bitcoin-dev `95c23db085`](https://github.com/shrincsnet/bitcoin-dev/commit/95c23db08510b6eccc8e16029a2e93fb53ecbf91)) puts P-521 keys in a new P2MR leaf version, 0xc4, instead of in leaf version 0xc0. As its commit says, a later soft fork could then disable every elliptic-curve-only spending path by disabling that leaf version, without interpreting scripts. This document instead uses BIP342's unknown key type hook in 0xc0, so the keys work in P2TR as well as P2MR, and mix with secp256k1 and SHRINCS keys in one script. The SHRINCSnet keys are *x*-only and use another signature scheme (see bip-p521-schnorr), so the two designs' keys and signatures are not interchangeable even though both use 66-byte keys and 132-byte signatures. Neither was used to build the other.

**No overlap with other key lengths.** 66 bytes is not the length of any other draft key type: bk383 and bk511 keys (bip-bk-tapscript) are 48 and 64 bytes, and SHRINCS keys (bip-checkshrincs) are 48 bytes. This document and those can activate in any combination.

**Taproot.** In a P2TR output these keys add security only if the key path is also secure. Today the key path is secp256k1, and the output key cannot be larger than 32 bytes. Script-path keys still matter in P2TR:
- they can be pre-positioned before a hypothetical future soft fork disables key-path spending;
- policies can require both curves.

P2MR has no key path, so the leaves carry the whole security.

## Backward compatibility

- **Soft fork.** Tapscripts that check signatures against 66-byte keys are currently valid for any non-empty signature. After activation they require valid P-521 signatures.
- **Policy.** Spending such outputs is already discouraged by `SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE` in Bitcoin Core relay policy.
- **Relay limits.** Bitcoin Core's relay policy limits tapscript witness stack items to 80 bytes (`MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE`), and P-521 signatures are 132 or 133 bytes. The reference implementation lets a leaf with a P-521 key (a 66-byte push directly followed by `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` or `OP_CHECKSIGADD`) take stack items of up to 133 bytes, so that P-521 signatures relay; other leaves keep the 80-byte limit. Nodes without that change will not relay P-521 signatures. That is a relay concern, not a consensus one.

## Deployment

TBD. This document activates on its own, after or without bip-checkshrincs and BIP360. In the reference implementation, the deployment `p521` is an activation height until it has a deployment: genesis on regtest and unset elsewhere. `-testactivationheight=p521@<height>` sets it.

## Test vectors

[`src/test/data/pq_script_assets.json`](https://github.com/rbitcoin-org/bitcoin/blob/fc7e394785c2c70f05c30cbb8a4d0d2d11cdb748/src/test/data/pq_script_assets.json) in the reference implementation holds script-level vectors in the form of Bitcoin Core's `script_assets_test` (see bip-checkshrincs). Entries whose comment starts with `p521/` cover: every hash type BIP341 defines, hash type 0x00 and the undefined 0x04, 0x80 and 0xff, a SIGHASH_SINGLE signature without an output at its index, signatures over `key_version` 0 and 0x01, an altered *s*, lengths 131 and 134, empty signatures with `OP_CHECKSIG` and `OP_CHECKSIGADD`, an empty signature with a budget of exactly 0 left (it costs nothing), `OP_CHECKSIGVERIFY` with a valid signature (it pushes nothing) and with an empty one (it fails), keys that are not points (a reserved bit set, *x* = *p*, and an *x* with no point), the key with *x* = 0 (a point), a key with its *y* parity flipped, a signature after `OP_CODESEPARATOR`, an annex the signature commits to and one it does not, an annex whose serialized bytes bring a leaf's budget to exactly 0 and one a byte shorter that leaves −1, 3-of-3 at the weight ceiling, key reuse that exhausts the budget, budgets of exactly 0 and −1, and the deployment inactive. Entries starting with `p2mr/` include P-521 keys in P2MR leaves, among them a 2-of-2 of P-521 keys, which fits the budget even with P2MR's 1-byte control block.

## Reference implementation

The `p521-tapscript` branch of [rbitcoin-org/bitcoin](https://github.com/rbitcoin-org/bitcoin/tree/p521-tapscript), at commit [`fc7e394785`](https://github.com/rbitcoin-org/bitcoin/commit/fc7e394785c2c70f05c30cbb8a4d0d2d11cdb748), on top of bip-checkshrincs's reference implementation. It vendors [libsecp521r1](https://github.com/rbitcoin-org/libsecp521r1) at commit [`0b8f672835`](https://github.com/rbitcoin-org/libsecp521r1/commit/0b8f672835bba6899b8737aa1b6bd9d625a1a6f0) of its master branch.

A second implementation, on the [`consensus/pq-2b-p521-tapscript`](https://github.com/rbitcoin-org/rbitcoin/tree/consensus/pq-2b-p521-tapscript) branch of rbitcoin, uses libsecp521r1 at the same commit and passes the same vectors. To sign, a wallet computes the BIP341 signature message with `key_version` 0x04 and signs it with any implementation of bip-p521-schnorr: libsecp521r1, libp521's Go `schnorr.Sign` (its SHAKE256 profile), or bip-p521-schnorr's reference.py. The two implementations share that library, so a flaw in it would affect both alike. bip-p521-schnorr's `differential.py` checks the library against the Python reference on random valid and mutated signatures, keys and messages.

## Acknowledgements

The signature scheme is Olaoluwa Osuntokun's (Roasbeef) `libp521/v4` profile of [libp521](https://github.com/Roasbeef/libp521) (see bip-p521-schnorr). libsecp521r1 adapts [libsecp256k1](https://github.com/bitcoin-core/secp256k1) to P-521 and reuses its unmodified utility code, so it rests on the work of that library's contributors; several of its verification optimizations are adapted from Jeff Gardner's [p521-schnorr](https://github.com/erskingardner/p521-schnorr), and its Karatsuba field multiplication, scalar blinding and timing checks from Erik Aronesty's [libsecp521r1](https://github.com/earonesty/libsecp521r1). The structure of this document, and of its reference implementation, follows bip-bk-tapscript and BIP342.

## Copyright

This document is licensed under the 2-clause BSD license.
