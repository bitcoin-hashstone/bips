```
  BIP: ?
  Layer: Consensus (soft fork)
  Title: Tapscript Leaf Version 0xc2: SHRINCS & P-521 Keys
  Authors: Brandon Black <freedom@reardencode.com>
           Eric Voskuil <eric@voskuil.org>
           James O'Beirne <w.bips@au92.org>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: BSD-2-Clause
  Requires: 340, 341, 342, 360, 363, p521-schnorr
```

## Abstract

This document specifies the script rules for leaf version 0xc2 under
[BIP341](bip-0341.mediawiki) and [BIP360](bip-0360.mediawiki). The rules are those of
[BIP342](bip-0342.mediawiki) tapscript with three changes:

- **Signature opcodes verify three key types.** `OP_CHECKSIG`, `OP_CHECKSIGVERIFY`, and
  `OP_CHECKSIGADD` select the signature scheme by public key length: 32 bytes for
  secp256k1 ([BIP340](bip-0340.mediawiki)), 48 bytes for SHRINCS hash-based signatures
  ([BIP363](https://github.com/bitcoin/bips/pull/2407)), and 66 bytes for P-521 Schnorr
  signatures ([bip-p521-schnorr](bip-p521-schnorr.md)).
- **Stack elements may be up to 6,000 bytes** in 0xc2 leaf versions, since SHRINCS
  signatures are 548 to 5,777 bytes.
- **Signature checks are charged to the sigops budget by key type.** Other opcodes are
  not charged, on the assumption that implementations share copied stack elements and
  compute each hash of a large element once.

No opcode is added. Leaf version 0xc0 is not changed.

## Motivation

Bitcoin's signatures all rest on one elliptic curve, secp256k1. This document adds two
independent alternatives:

- **P-521** is a long-standardized curve unrelated to secp256k1, so it hedges against
  curve-specific cryptanalysis and against attacks that may affect 256-bit curves before
  521-bit ones. It is not post-quantum: Shor's algorithm breaks it in polynomial time.
- **SHRINCS** is built solely on SHA-256. It pairs compact stateful signatures with a
  stateless fallback, and adds no cryptographic assumption beyond the hash function
  Bitcoin already depends on.

BIP342 anticipated new signature schemes as new key lengths under the existing
signature opcodes. That works for P-521 in leaf version 0xc0, but not for SHRINCS: its
signatures do not fit in a 520-byte stack element, and in leaf version 0xc0 that limit
can only be lifted for scripts that contain a new opcode.

The result would be two families of signature opcodes and a stack item limit dependent
on which opcodes a script contains.

A new leaf version avoids this. One CHECKSIG* suite, element size limit, and cost model
can be applied uniformly.

BIP360 removes the elliptic-curve key path from the output, but itself adds no signature
scheme. This document is intended to be deployed with it, so that a P2MR leaf can hold
keys that do not depend on secp256k1.[^hashstone]

[^hashstone]: Hashstone is the working name of the joint proposal: BIP360 and this document.

## Design

Leaf version 0xc2 is defined as BIP342 plus a difference in CHECKSIG* semantics and
with refinements to costing and stack item limitation.

Signature schemes are selected by public key length, as BIP342 intends for unknown
public key types. A script for a single key is `<pk> OP_CHECKSIG` whatever the key's
type.

As an example, a 2-of-3 across three schemes would be written:

```
<secp256k1> OP_CHECKSIG <p521> OP_CHECKSIGADD <shrincs> OP_CHECKSIGADD OP_2 OP_NUMEQUAL
```

A failed check of a non-empty signature terminates the script, as in BIP342, so batch
validation remains possible for the elliptic-curve schemes. Resource use is bounded
through BIP342's sigops budget, not through a new limit.

### Future signature types

If in the future we find that it's desirable to add new signature schemes with which
the pubkey lengths conflict with those defined here, it is expected that we could
prefix the new pubkey types with a disambiguating "type" byte.

With this approach, we avoid incurring a wasted metadata byte until it's necessary.

## Specification

The rules below only apply when validating a transaction input for which all of the
conditions below are true:

- The transaction input is a **taproot spend** that is a **script path spend** as
  defined in BIP341, or a P2MR spend as defined in BIP360.
- The leaf version is 0xc2. That is, the first byte *c[0]* of the control block
  satisfies *c[0] & 0xfe = 0xc2*.

The *script* and the *initial stack* are those that BIP341, or BIP360 for a P2MR spend,
define for a script path spend: the script is the witness element before the control
block, and the initial stack is the witness without the script, the control block, and
the annex if present.

Validation of such inputs must be equivalent to performing the following steps in the specified order.

1. If the input is invalid due to BIP141, BIP341, or BIP360, fail.
2. The script is decoded into opcodes, one by one:
   1. If any opcode that BIP342 names `OP_SUCCESSx` (80, 98, 126-129, 131-134, 137-138,
      141-142, 149-153, 187-254) is encountered, validation succeeds, and none of the
      rules below apply. This is true even if later bytes would fail to decode.
   2. If any push opcode fails to decode because it would extend past the end of the
      script, fail.
3. If the initial stack has more than 1,000 elements, or any of its elements is larger
   than 6,000 bytes, fail.
4. The script is executed according to the rules in the following sections, with the
   initial stack as input.
   1. If execution fails for any reason, fail.
   2. If execution ends with anything but exactly one element on the stack, or if that
      element is false, fail.
5. If this step is reached without encountering a failure, validation succeeds.

### Script execution

Execution follows BIP342's rules for tapscript, with two modifications:

| Opcodes | In BIP342 | In leaf version 0xc2 |
| --- | --- | --- |
| Push opcodes (0x01 to 0x4e) | Fail if more than 520 bytes are pushed (including in unexecuted branches). | Fail if more than 6,000 bytes are pushed (including in unexecuted branches). |
| `OP_CHECKSIG` (0xac), `OP_CHECKSIGVERIFY` (0xad), `OP_CHECKSIGADD` (0xba) | Verify BIP340 signatures for 32-byte keys. | Verify signatures for 32-, 48-, and 66-byte keys, as specified below. |

Every other opcode has BIP342's definition. The larger limit changes what some of them
can be given, but not their function:

- Opcodes that copy, move, or drop elements, and `OP_TOALTSTACK` and `OP_FROMALTSTACK`,
  accept elements of up to 6,000 bytes.
- `OP_RIPEMD160`, `OP_SHA1`, `OP_SHA256`, `OP_HASH160`, and `OP_HASH256` hash inputs of
  up to 6,000 bytes.
- `OP_EQUAL` and `OP_EQUALVERIFY` compare elements of up to 6,000 bytes, and `OP_SIZE`
  pushes values of up to 6,000.
- `OP_VERIFY`, `OP_IFDUP`, and the final stack check treat an element of any size as
  false if and only if every byte is zero, except that the last byte may be 0x80.
- Opcodes that read a number still fail on an operand longer than 4 bytes (5 bytes for
  `OP_CHECKLOCKTIMEVERIFY` and `OP_CHECKSEQUENCEVERIFY`), and `OP_IF` and `OP_NOTIF`
  still fail on an operand that is neither empty nor exactly 0x01.

Apart from push opcodes and opcodes that copy an existing element, no opcode puts an
element larger than 32 bytes on the stack.

### Public key types

The signature opcodes determine the type of a public key by its length.

| Key size | Key type | *key_version* | Signature size without *hash_type* | Sigops cost per check |
| --- | --- | --- | --- | --- |
| 32 bytes | secp256k1 (BIP340) | 0x00 | 64 | 50[^unit] |
| 48 bytes | SHRINCS | 0x03 | 548 to 4,615 (stateful), 5,777 (stateless) | 250 (stateful), 1,000 (stateless) |
| 66 bytes | P-521 | 0x04 | 132 | 201 |
| any other size but 0 | unknown | none | any | 50[^unknown] |

[^unit]: BIP342's charge, and the unit for the others: a charge of *c* is meant to buy no more validation time than *c*/50 BIP340 verifications.

[^unknown]: BIP342's rule, kept so that a later soft fork defining the type can only raise the charge.

- A SHRINCS public key is the 48-byte key `pk_seed || sl_root || sf_root` defined by
  BIP363, as of commit
  [`19e39029f7`](https://github.com/SHRINCS/bips/commit/19e39029f73ff8a1b096ec67798d8d9675955406)
  of its pull request until that is merged.
- A P-521 public key is the 66-byte `packed66` encoding defined by bip-p521-schnorr. The
  67-byte and 133-byte SEC1 encodings are of unknown type.

### Signature opcodes

Each signature opcode pops its operands, performs the *signature check* defined in the
next section on the public key *pk* and the signature *sig*, and pushes a result. The
check either terminates the script with failure or returns *satisfied* or
*unsatisfied*. In the table, the top of the stack is on the right.

| Opcode | Stack before | Fails before the check if | Pushes if satisfied | Pushes if unsatisfied |
| --- | --- | --- | --- | --- |
| `OP_CHECKSIG` | *sig pk* | fewer than 2 elements | 0x01 | the empty vector |
| `OP_CHECKSIGVERIFY` | *sig pk* | fewer than 2 elements | nothing | nothing; the script fails |
| `OP_CHECKSIGADD` | *sig n pk* | fewer than 3 elements, or *n* longer than 4 bytes | *n* + 1 | *n* |

*n* is read, and *n* or *n* + 1 is pushed, as a `CScriptNum`. Where the table or the
check says that the script fails, it MUST fail and terminate immediately.

### Signature check

The check takes *pk* and *sig* and must be equivalent to performing the following steps in order.

1. If *pk* is the empty vector, the script fails.
2. If *sig* is the empty vector, return *unsatisfied*. Nothing is charged, and *pk* is
   not examined further.
3. Decrement the sigops budget, and fail the script if it falls below zero. The
   decrement is:
   - secp256k1: 50 if *pk* is 32 bytes;
   - SHRINCS: 1,000 if *pk* is 48 bytes and *sig*[0] = 255 (stateless), and 250 if *pk* is
     48 bytes otherwise (stateful);
   - P-521: 201 if *pk* is 66 bytes;
   - 50 if *pk* is any other size.
4. If *pk* is of unknown type, return *satisfied*.
5. Determine the signature length *S*:
   - secp256k1: *S* = 64.
   - P-521: *S* = 132.
   - SHRINCS: let *b* = *sig*[0], the indicator byte. If *b* = 255, the signature is
     stateless and *S* = 5,777. Otherwise it is stateful at depth *D* = 255 − *b*, and
     *S* = 1 + 16 + ⌈min(*D*, 32)/8⌉ + 2 + 512 + 16·*D*.
6. Split the signature:
   - If *len(sig)* = *S*, let *hash_type* = 0x00 and *sig'* = *sig*.
   - If *len(sig)* = *S* + 1, let *hash_type* = *sig*[*S*] and *sig'* = *sig*[0:*S*]. If
     *hash_type* = 0x00, the script fails.
   - Otherwise, the script fails.
7. Compute the signature message *msg* for *hash_type* and the key type, as defined in
   the next section. If it is not defined, the script fails.
8. Verify *sig'* over *msg*. If verification fails, the script fails.
   - secp256k1: *Verify(pk, msg, sig')* as defined in BIP340.
   - P-521: the verification algorithm of bip-p521-schnorr, with public key *pk*,
     message *msg*, and signature *sig'*. A *pk* that does not decode to a point fails
     verification.
   - SHRINCS: `shrincs_verify(msg, sig', ctx, pk)` as defined in BIP363, with *ctx* the
     17 ASCII bytes `bitcoin/tapscript`.
9. Return *satisfied*.

### Signature message

*msg* is the signature message of BIP342, with two values specific to this document:
*key_version* is the value for the key type from the table above, and the leaf version
in *tapleaf_hash* is 0xc2. *msg* is not defined where BIP341 fails the computation, as
for an unknown *hash_type*.

For reference,

*msg* = *hash<sub>TapSighash</sub>*(0x00 || *SigMsg(hash_type, 1)* || *ext*), where *SigMsg* is BIP341's common signature message and *ext* is BIP342's tapscript extension:

- *tapleaf_hash* (32): *hash<sub>TapLeaf</sub>*(0xc2 || *compact_size*(size of script)
  || script).
- *key_version* (1): the value for the key type from the table above.
- *codesep_pos* (4): the opcode position of the last executed `OP_CODESEPARATOR` before
  the signature opcode, or 0xffffffff if none, in little-endian, as in BIP342.

### Resource limits

Stack element limits must be raised to accommodate SHRINCS signatures, which can range
up to 5,777 bytes.

| Limit | BIP342 | Leaf version 0xc2 |
| --- | --- | --- |
| Stack element size, in the initial stack and in pushes | 520 bytes | 6,000 bytes |
| Elements on the stack and altstack together, after every opcode | 1,000 | 1,000 |
| Sigops budget | 50 + serialized size of the input's witness, including CompactSize prefixes | the same |
| Charged to the budget | 50 per signature check with a non-empty signature | the charge for the key type, per signature check with a non-empty signature |
| Script size, non-push opcode count | not limited | not limited |

Nothing but a signature check is charged to the budget.

### Implementation assumption

The limits above bound validation time only if the cost of operating on a stack element
does not multiply with the number of times a script copies it and operates on it. They
assume that, for elements larger than 520 bytes, an implementation:

1. **shares copied elements**, so that an opcode which duplicates an element does not
   copy its bytes;
2. **computes each result once per element**: the RIPEMD160, SHA1, and SHA256 hashes,
   and the truth value tested by `OP_VERIFY`, `OP_IFDUP`, and the final stack check, are
   computed at most once for an element and reused for the element and all of its
   copies. `OP_HASH160` and `OP_HASH256` then only hash the 32-byte SHA256 again; and
3. **compares quickly**: copies of one element are equal without reading them, and
   separate elements are compared with a vectorized comparison rather than byte by byte.

Implementations SHOULD do this, or bound the cost in another way. This is not a
consensus rule and cannot be observed in validation results. An implementation that does
none of it is still correct, but a single block can take it many times longer to
validate than any block can today (see [Rationale](#rationale)).

A patch that ensures this implementation assumption is part of the [reference
implementation](#reference-implementation) for Bitcoin Core.

## Rationale

**Why a new leaf version, when BIP342 has lighter upgrade mechanisms?** BIP342's
mechanisms cover each need separately but not together. An unknown key type can add
P-521 in leaf version 0xc0. It cannot add SHRINCS, because the initial stack is checked
against the 520-byte limit before any key is seen, and only the presence of an
`OP_SUCCESSx`-derived opcode can lift that. SHRINCS in 0xc0 therefore needs its own
opcodes, a limit that depends on an opcode appearing anywhere in the script, even in an
unexecuted branch, and a second set of threshold opcodes. A key given to the wrong
opcode family would be an unknown type there, which any signature satisfies. A leaf
version removes all of these, and it is the only mechanism that can change what
existing opcodes cost in every script that uses it.

**What does a second leaf version cost?** It is a second tapscript dialect that
implementations must maintain. Each later script proposal has to say whether it applies
to 0xc0, 0xc2, or both. To keep that cheap, 0xc2 is specified as a list of differences
from BIP342 and keeps the same `OP_SUCCESSx` set, so an opcode defined for one can be
defined for the other with the same value and meaning. Wallets, descriptors, and
signers that assume leaf version 0xc0 need to be taught the new one. A leaf version
cannot be undone once outputs commit to it.

**Does a separate leaf version harm privacy?** Not materially. A script path spend
reveals its leaf version and script in any case, a P2MR output has no key path to hide
behind, and a spend with a 5,777-byte signature is recognizable whatever its leaf
version. Scripts that hold only secp256k1 keys can stay in leaf version 0xc0.

**Why is P-521 not also defined for leaf version 0xc0?** One place for each key type
keeps wallets from having to choose, and keeps 0xc0 unchanged. A 66-byte key in a 0xc0
leaf remains an unknown key type.

**Why select the scheme by key length, and not by a prefix byte?** It is the mechanism
BIP342 defined, existing interpreters already branch on key length, and it adds no
bytes. To do a prefix byte would cost a byte per key, and
gives 32-byte keys a second encoding. 

The limit of selecting by length is that two schemes cannot share a length. The three
lengths here are distinct, but some schemes not included here use the same ones
(SLH-DSA public keys are 32, 48, or 64 bytes). A later scheme whose natural key length
is taken MUST be given a different length, for instance by a one-byte prefix, which the
unknown key type rule permits.

**Why keep unknown public key types?** They let a later soft fork add a scheme without
another leaf version, as in BIP342. The risk that BIP342 already carries remains: a key
of an undefined length is satisfied by any non-empty signature until it is defined.
Relay policy discourages such scripts.

**Why is *hash_type* optional?** As in BIP342, a signature without a *hash_type* byte
means `SIGHASH_DEFAULT`. This is unambiguous for every scheme, because the key length,
and for SHRINCS the indicator byte, fix the signature's length.

**Why 6,000 bytes?** The largest SHRINCS signature is 5,777 bytes, or 5,778 with a
*hash_type*. 6,000 leaves modest room for a parameter set of similar size.

**Why one limit for the whole leaf, and not a larger limit only for signatures?** A
limit raised only for the elements that signature opcodes consume would be difficult to
implement, as it would require tracing each item through the witness stack.

**Why charge 201 for P-521?** Verification in
[libsecp521r1](https://github.com/rbitcoin-org/libsecp521r1) measures 4.65 to 5.95 times
the cost of BIP340 verification,[^p521cost] which would suggest a charge of 233 to 298.
But each additional P-521 check adds exactly 201 bytes to the witness: a 132-byte
signature, its length byte, a 67-byte key push, and an opcode. A charge above 201 would
make an *n*-of-*n* script of distinct P-521 keys exhaust its own budget and need
padding: at 243, a 3-of-3 in a P2TR script path or a 2-of-2 in a P2MR leaf already
would. The charge is set at that ceiling. **The consequence is that a block full of
P-521 checks can take 20% to 50% longer to validate than a block full of BIP340 checks,
depending on CPU and compiler.**

[^p521cost]: From libsecp521r1's published benchmark, which times public key parsing plus verification on one core and divides by libsecp256k1's BIP340 verification under the same harness and compiler at `-O3`, on x86-64 (GCC 13, Clang 18), ARM64 (GCC 13), and Apple M1.

**Why charge 250 and 1,000 for SHRINCS?** A charge of 50 buys one BIP340 verification,
so a charge is sufficient when it is at least 50 times the scheme's verification time
relative to BIP340. SHRINCS verification is almost entirely SHA-256 compressions, so
that ratio depends on whether the CPU has SHA extensions. Measured in one binary on one
CPU (AMD Ryzen 9 9950X3D2, Bitcoin Core's implementations, BIP340 verification 18.7
microseconds), with the SHA-256 implementation forced:[^shrincscost]

| Signature | SHA extensions | SSE4 | Portable C | Charge / 50 |
| --- | --- | --- | --- | --- |
| Stateful, depth 1 (548 bytes) | 0.56× | 1.58× | 1.37× | 5× |
| Stateful, depth 70 (1,655 bytes) | 0.71× | 1.99× | 1.72× | 5× |
| Stateful, depth 255 (4,615 bytes) | 1.11× | 3.12× | 2.69× | 5× |
| Stateless, mean | 3.45× | 9.79× | 8.47× | 20× |
| Stateless, slowest of 2,000 | 3.87× | 10.93× | 9.44× | 20× |

These figures time verification alone, and a node spends more than that on each check.
Bitcoin Core forms a signature cache entry by hashing the key and the whole signature,
which adds 74 compressions for the deepest stateful signature. While it validates a
block it does not add entries to the cache, so a script that replays one signature with
`OP_2DUP OP_CHECKSIGVERIFY` pays for the entry and the verification every time. Timed
that way through script validation, on two Intel CPUs without SHA extensions, the
deepest stateful signature cost 3.0 to 3.3 times a BIP340 check with SSE4 and 4.2 to 4.4
times with portable code, depending on the compiler. One stateless signature cost 13.3
times with portable code.[^shrincsreplay] The charges are set from these timings.

Stateful verification hashes one node per level of the signing leaf's depth, so its cost
roughly doubles between depth 1 and depth 255, the greatest that the indicator byte can
name. Reaching that depth is cheap for a signer: an unbalanced tree with a leaf there
has 256 one-time keys. The charge of 250 is 13% above the slowest timing of the deepest
signature. A charge that grows with depth would fit more closely, but a flat one is
simpler and never binds in ordinary use: a stateful check with its own key and signature
adds at least 601 bytes to the budget.

Stateless verification time varies with the signature, because the WOTS chain lengths
depend on hash outputs, and a signer can search for a slow one. The slowest of 2,000
random signatures in the table is 12% above the mean, and a search of 2<sup>30</sup>
is estimated to reach about 25% above it.[^shrincsreplay] If the signature timed at
13.3 times BIP340 is typical, such a search reaches about 16.6 times, and the charge of
1,000 is 20% above that. Counting compressions, a signature in which every chain had the
maximum length would cost about 1.75 times the mean, which is more than the charge buys
on that CPU, but producing one requires five chosen 128-bit hash outputs. A stateless
check with its own signature adds at least 5,780 bytes to the budget.

The indicator byte identifies which charge applies before any hashing is done, so it is
taken up front.

[^shrincscost]: Method: in one binary on one pinned core, each signature is verified repeatedly for at least a second, and the mean time is divided by that of BIP340 verification measured the same way. The run is repeated with SHA-256 forced to Bitcoin Core's SSE4 and portable implementations, to stand in for CPUs without SHA extensions. The "slowest of 2,000" row is the maximum over 2,000 random stateless signatures, each timed as the best of five runs. These runs used BIP363's first submission, whose signatures deeper than 32 levels were up to 4 bytes longer, and an invalid signature at depth 255 that is hashed in full before it fails. The current reference implementation, on a second x86-64 machine with a valid signature at depth 255, gave 0.93×, 3.00×, and 3.09× for that row. ARM and older x86 hardware were not measured.

[^shrincsreplay]: Timings by reviewers of this document, in [its review](https://github.com/bitcoin-hashstone/bips/pull/4#discussion_r5034411917): `VerifyScript` with a signature cache that does not store, one valid signature replayed up to 64 times in an input, divided by BIP340 checks timed the same way, on an i7-8750H and on an i7-8665U in a virtual machine, with GCC 13.3 and 16.2. In units of the charge, the deepest stateful signature cost 152 to 164 with SSE4 and 211 to 222 with portable code, and the stateless signature, timed on the i7-8665U only, cost 465 and 663. The estimate for a search comes from a model of the sum of chain lengths in the same discussion and has not been measured. ARM hardware has not been measured.

**Why are hash opcodes not charged?** BIP342 does not charge them because their cost per
witness byte, taking the 520-byte stack element limit into account, is close to that of
signature checks. A 6,000-byte limit removes that premise for an implementation that
copies elements by value: a script can copy one witness element and hash it again every
few bytes of script. With the behaviours listed under [Implementation
assumption](#implementation-assumption), it holds again, and more strongly than in
BIP342. The [Reference implementation](#reference-implementation) section has
measurements: without them a block can take 22 seconds, and with them every block of
large elements measured takes less than today's slowest scripts. No charge is then
needed, and ordinary scripts keep BIP342's cost model unchanged.

**Why does this bound the work?** No opcode creates an element larger than a hash
output, so every large element is a witness item or a push. Its bytes are paid for in
block weight, and each of its kept results is computed once.

**What is not kept?** `OP_EQUAL` on two equal elements that are not copies of one
another compares every byte, up to about 14 GB in a block. That takes a fraction of a
second with a vectorized comparison, but several seconds with one that goes byte by
byte, as in some C libraries.

**Why an assumption and not a consensus charge?** A charge on hash opcodes applied to
large elements would bound the cost without relying on implementations, at the price of
a rule that ordinary scripts never meet and that every implementation must agree on
exactly. The optimization is small and local, and libbitcoin and rbitcoin both already
work this way. The risk accepted is that an implementation without it can be slowed by
a block that other nodes validate quickly.

**What must later proposals preserve?** The bound depends on scripts being unable to
create large elements cheaply. An opcode added to leaf version 0xc2 that produces
elements, such as concatenation, MUST limit its output to 520 bytes or be charged to the
budget. An opcode whose work grows with the size of an element it reads MUST either have
its result kept in the same way or be charged.

**Why *key_version* 0x03 and 0x04?** BIP342 commits to *key_version* to make sure that
signatures cannot be moved from one key type to another. Distinct values guarantee that
the messages signed by secp256k1, SHRINCS, and P-521 keys differ for the same
transaction. 0x01 and 0x02 are left unused because other draft proposals for tapscript
key types used them.

**Why a fixed SHRINCS context string?** It prevents a signature made for another
protocol from being valid in a transaction if a key is used in both, and it can be
hard-coded in signing devices.

**Why does the leaf version apply to P2TR as well as P2MR?** BIP341 recommends that leaf
versions be shared among different witness versions, because the witness version is not
known without the output being spent. Defining 0xc2 only for P2MR would leave it meaning
something else, or nothing, under P2TR.

## Backward compatibility

This is a soft fork. BIP341 makes a spend of a leaf with an undefined leaf version valid
unconditionally, as does BIP360, and before BIP360 is active every spend of a P2MR
output is valid. After activation, leaf version 0xc2 follows these rules. Leaf version
0xc0 and all other spends are unaffected.

- **Nodes** that do not upgrade accept every block that is valid under these rules, but
  do not enforce them. Relay policy in Bitcoin Core treats undefined leaf versions as
  non-standard, so no standard transaction changes validity.
- **Wallets** must not fund an output that relies on a leaf of version 0xc2 before
  activation: until then, anyone who learns the leaf script and its Merkle path can
  spend it without a signature. Funds in P2MR outputs have no protection at all before
  BIP360 is active.
- **Miners** should enforce the rules from activation, because a block that breaks them
  is invalid to upgraded nodes.

[SHRINCSnet](https://shrincsnet.com/), a test network, assigns leaf version 0xc2 of P2MR
outputs to other rules, and follows an earlier draft of this proposal in leaf version
0xc0, with an earlier SHRINCS signature encoding. Implementations of this document do
not follow that network's current chain rules.

### Policy

This document specifies no relay policy, but existing rules would prevent these spends
from relaying:

- Spends of 0xc2 leaves need to be made standard after activation.
- Bitcoin Core limits tapscript witness stack items to 80 bytes. For 0xc2 leaves this
  should be 5,778 bytes, the size of a stateless SHRINCS signature with a *hash_type*.
- Unknown key types and undefined `OP_SUCCESSx` opcodes should be discouraged in 0xc2
  leaves as they are in 0xc0 leaves.

The reference implementation does all three, and keeps the 80-byte limit in leaf version
0xc0.

## Security

- **SHRINCS stateful signing depends on state.** Reusing a stateful signing position
  weakens the key. Signers that cannot guarantee their state is never rolled back should
  use the stateless form.
- **Validation time.** The resource limits assume the behavior described under
  [Implementation assumption](#implementation-assumption). A node whose implementation
  lacks it can be made to spend more than ten seconds validating one block.
- **Memory.** An implementation that shares elements holds no more large-element data
  than the input's witness, which block weight keeps below 4 MB. One that copies them
  can hold 6 MB of stack elements during validation, per script-validation thread,
  against 520 kB in BIP342.
- **Leaf version in signing.** A signer must compute the *tapleaf_hash* with leaf
  version 0xc2. A signer that assumes 0xc0 produces signatures that fail.

## Deployment

TBD. BIP360 and this document are intended to activate together. In the reference
implementation, one deployment, `hashstone`, activates both, at a height: 1 on regtest,
and unset elsewhere. `-testactivationheight=hashstone@<height>` sets it.

## Test vectors

[test-vectors.json](bip-tapscript-c2/test-vectors.json) holds 200 spends, 82 of them
invalid. Each entry has:

- `tx`: the spending transaction, serialized without witnesses, in hex; `prevouts`: the
  outputs it spends, serialized in hex; `index`: the number of the input to check.
- `success`, for a valid spend, or `failure`, for an invalid one: the `scriptSig` and
  `witness` of that input, in hex.
- `flags`: the rules in force, by their names in Bitcoin Core. `TAPSCRIPT_C2` is this
  document and `P2MR` is BIP360. Some entries leave these out, to check spends before
  activation.
- `requires`: the rules of these two documents that the entry exercises. `error`: the
  reason an invalid spend fails in Bitcoin Core.
- `comment`: a description that starts with the group of the entry.

The groups are:

- `c2/` (134): SHRINCS keys in P2TR leaves, with each hash type and stateful signatures
  at depths up to 255, including each side of the leaf index width changes; output keys
  of both parities; element and push limits, including a push in an unexecuted branch;
  each opcode that copies or moves an element; each hash opcode, `OP_EQUAL`, and the
  truth value on 6,000-byte elements; a 2-of-3 across the three schemes; exact budgets;
  the inherited BIP342 rules; and leaf version 0xc0, which stays as it is.
- `p521/` (50): P-521 keys in P2TR leaves, with each hash type, keys that are not
  points, SEC1 encodings (unknown key types), `OP_CODESEPARATOR`, annexes, and exact
  budgets.
- `p2mr/` (16): leaves of version 0xc2 in P2MR outputs.

BIP363 and bip-p521-schnorr have vectors for the signature schemes themselves.

## Reference implementation

Bitcoin Core, in the
[`hashstone-c2-p521`](https://github.com/bitcoin-hashstone/bitcoin/tree/hashstone-c2-p521)
branch of [bitcoin-hashstone/bitcoin](https://github.com/bitcoin-hashstone/bitcoin):

- Commit
  [`3a64817fb8`](https://github.com/bitcoin-hashstone/bitcoin/commit/3a64817fb8672f33058de11bda89bc7e650d67ac):
  BIP360, leaf version 0xc2, SHRINCS keys, and shared stack elements.
- Commit
  [`643704dc72`](https://github.com/bitcoin-hashstone/bitcoin/commit/643704dc72bd4e998b6d4c6db902175c574f548d),
  on top of it, the head of the branch: P-521 keys. It vendors
  [libsecp521r1](https://github.com/rbitcoin-org/libsecp521r1) at commit
  [`0b8f672835`](https://github.com/rbitcoin-org/libsecp521r1/commit/0b8f672835bba6899b8737aa1b6bd9d625a1a6f0).

Seconds for a 4,000,000 weight unit block of one script in Bitcoin Core, on one core
with SHA-256 processor extensions, where a block of BIP340 checks takes about 2.0. The
first column copies, hashes, and tests elements as leaf version 0xc0 does; the second
follows the [Implementation assumption](#implementation-assumption):

| Script, with 6,000-byte elements | Naive | Shared |
| --- | --- | --- |
| `OP_RIPEMD160` | 14.9 | 0.07 |
| `OP_SHA1` | 8.0 | 0.07 |
| `OP_SHA256` | 2.7 | 0.06 |
| `OP_HASH160` | 2.9 | 0.23 |
| `OP_HASH256` | 2.7 | 0.12 |
| `OP_HASH256`, without the extensions | 22.0 | 0.31 |
| `OP_VERIFY` | 4.2 | 0.04 |
| `OP_IFDUP` on zeros | 5.3 | 0.04 |
| `OP_3DUP` up to 999 elements, and dropping them | 5.8 | 0.04 |

The slowest script found that has no signature checks moves small elements with
`OP_ROLL` in a deep stack. It takes 2.0 in leaf version 0xc0 today, and 0.9 in 0xc2.
Sharing makes the cheapest opcodes on small elements up to about a third slower, at most
0.23 for a block of them.

## Acknowledgements

The larger element limit and leaf version 0xc2 follow CHECKSIGMUX and libbitcoin's
PANIC. Bounding the cost of large elements by sharing them and attaching computed hashes
to them was proposed by Eric Voskuil. Punith B M brought the SHRINCS leaf index to
BIP363's width. The P-521 signature scheme is Olaoluwa Osuntokun's `libp521/v4` profile
(see bip-p521-schnorr). The structure follows BIP341 and BIP342.

## Copyright

This document is licensed under the 2-clause BSD license. The test vectors in
[test-vectors.json](bip-tapscript-c2/test-vectors.json) come from the reference
implementation, and are licensed under the MIT license (SPDX: MIT); see
[LICENSE](bip-tapscript-c2/LICENSE).
