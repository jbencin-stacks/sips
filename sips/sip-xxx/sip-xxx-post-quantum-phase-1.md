# Preamble

SIP Number: XXX

Title: Stacks Post-Quantum Update, Phase 1

Author(s):

- Jeff Bencin <jeff@stackslabs.com>

Status: Draft

Consideration: Technical

Type: Consensus

Layer: Consensus (hard fork)

Created: 2026-12-11

License: BSD-2-Clause

Sign-off:

Discussions-To:

# Abstract

Phase 1 of the Stacks post-quantum update proposes the minimum changes
needed to secure accounts without relying solely on ECDSA. It reserves
derivation paths for post-quantum keys and introduces address hash modes
for individual and multisig accounts. Both can receive assets before
publishing their authorization policies.

It also requires an ML-DSA signature beside each ECDSA signature that
makes a block valid: those of the Stacks signers and of the miner. It
defines where signers and miners register their ML-DSA keys, a new block
header version, a bound on how long a tenure can be extended and the
rules that let nodes discard old signatures.

# Copyright

This SIP is made available under the terms of the BSD-2-Clause license,
available at https://opensource.org/licenses/BSD-2-Clause. This SIP's copyright
is held by the Stacks Open Internet Foundation.

# Introduction

Stacks transactions currently use ECDSA over secp256k1. Anyone who sees
a signed transaction can recover the signer's public key. A sufficiently
powerful quantum computer could then [recover the private key][security].

The more immediate reason to begin migrating is the risk of a [classical
attack on 256-bit elliptic curves]. In their [December 5, 2026 joint
statement], Anthropic and OpenAI reported mathematical weaknesses in
widely used cryptography and urged faster migration to post-quantum
standards. They did not name the affected algorithms or confirm a
practical attack on secp256k1.

Each new individual account uses one ML-DSA key. To create a multisig
account, members exchange their individual addresses and agree on a
threshold. Only members who sign need to reveal their public keys.

Miners and Stacks signers [sign blocks] with ECDSA as well, and each
signature reveals its public key. An attacker who can recover private
keys could sign blocks as any signer set, past or present. Phase 1
therefore also adds ML-DSA signatures to blocks. There both signatures
are required, because a flaw in block signing affects every user at
once.

[classical attack on 256-bit elliptic curves]: https://words.filippo.io/nsa-advisory/
[December 5, 2026 joint statement]: https://www.anthropic.com/news/joint-statement-cryptography
[sign blocks]: https://github.com/stacks-network/stacks-core/blob/4.1.0/stackslib/src/chainstate/nakamoto/mod.rs#L709-L714

# Specification

## Post-Quantum Algorithms

We chose ML-DSA because it is standardized in [FIPS 204] and other
[blockchains](#related-work) have adopted it.

| Algorithm | Phase 1 | Classical strength (bits) | Signature size (bytes) | Reason |
| --------- | ------- | ------------------------: | ---------------------: | ------ |
| ML-DSA-44 | Included | 128 | 2,420 | Recommended default. Smallest ML-DSA keys and signatures. Matches the traditional strength estimate for secp256k1 ECDSA. |
| ML-DSA-65 | Included | 192 | 3,309 | Offers a larger security margin at the cost of larger transactions. |
| ML-DSA-87 | Deferred | 256 | 4,627 | The extra margin over ML-DSA-65 does not justify the storage and verification costs. |
| Falcon (FN-DSA) | Deferred | [128, 256][FN-DSA strength] | [666 or 1,280][Falcon sizes] | Adopting Falcon before [NIST finalizes FIPS 206][Falcon] could commit Stacks to obsolete key and signature encodings. |
| SLH-DSA | Deferred | 128, 192, 256 | [7,856–49,856][FIPS 205] | Large signatures. This hash-based alternative may be worth revisiting if concerns arise about lattice security. |
| Isogeny signatures ([SQIsign]) | Deferred | 128, 192, 256 | 200–406 | Compact keys and signatures. Still in [NIST's third round][Round 3]. |
| Multivariate signatures ([MAYO]) | Deferred | 128, 192, 256 | 239–964 | Compact signatures. Still in [NIST's third round][Round 3]. |

[Classical strength][security] refers to the signature scheme. For schemes
under review, strengths are design targets and sizes may change. Falcon
sizes include padding.

[FIPS 204]: https://doi.org/10.6028/NIST.FIPS.204
[security]: https://doi.org/10.6028/NIST.IR.8547
[FN-DSA strength]: https://csrc.nist.gov/csrc/media/Presentations/2024/panel-nccoe-interoperability-and-performance/images-media/panel-nccoe-interoperability-pqc2024.pdf#page=9
[SQIsign]: https://sqisign.org/
[Falcon sizes]: https://falcon-sign.info/falcon.pdf#page=51
[MAYO]: https://pqmayo.org/params-times/
[Falcon]: https://csrc.nist.gov/projects/post-quantum-cryptography
[FIPS 205]: https://doi.org/10.6028/NIST.FIPS.205
[Round 3]: https://csrc.nist.gov/projects/pqc-dig-sig/round-3-additional-signatures

## Derivation paths for post-quantum keys

This section describes a non-consensus convention for wallets.

The [Stacks Ledger app] accepts five-component paths beginning with
`m/5757'`. This SIP reserves the subtree `m/5757'/20561'` for post-quantum
keys. All five components MUST be hardened. Wallets choose how to derive
individual `AuthPolicy` keys.

```text
m/5757'/<tag>'/<scheme>'/<account>'/<key_index>'
```

| Component   | Purpose                                                        |
| ----------- | -------------------------------------------------------------- |
| `5757'`     | Stacks prefix.                                                 |
| `tag`       | `20561` for post-quantum keys (`0x5051`, ASCII for `PQ`).      |
| `scheme`    | Identifies the application or protocol.                        |
| `account`   | Identifies the user's account.                                 |
| `key_index` | Selects a key within the account and allows for key rotation.  |

### pqSTX

Scheme `0` is reserved for `pqSTX`, a Clarity token contract that uses
post-quantum signatures.

```text
m/5757'/20561'/0'/<account>'/<key_index>'
```

[Stacks Ledger app]: https://github.com/LedgerHQ/app-stacks/blob/6e32404e8ff71a4c80d226c8fb65713315aa4607/app/src/apdu_handler.c#L116-L131

## Account Authorization Policy

An `AuthPolicy` contains one public key and requires one signature.
A `MultisigAuthPolicy` lists *N* distinct individual addresses and a
threshold *M*. At least *M* members must sign. Each address counts once.

```rust
struct AuthPolicy {
    algorithm: SignatureAlgorithm,
    public_key: Vec<u8>,
}

// Variants MUST remain in ASCII order by serialized identifier.
// Check this at compile time or in a unit test to avoid sorting at runtime.
enum SignatureAlgorithm {
    MlDsa44,
    MlDsa65,
}

struct MultisigAuthPolicy {
    threshold: u16,
    members: Vec<StacksAddress>,
}
```

### Key and signature encodings

Each algorithm has a permanent ASCII identifier.

| `SignatureAlgorithm` | Identifier |
| -------------------- | ---------- |
| `MlDsa44` | `ml-dsa-44` |
| `MlDsa65` | `ml-dsa-65` |

Public keys and signatures MUST use `pkEncode` and `sigEncode` from
[FIPS 204] for the indicated parameter set. Signers and verifiers MUST
use pure `ML-DSA.Sign` and `ML-DSA.Verify` with an empty context. The
message is the 32 raw bytes of [`presign-sighash`](#signing-and-verification).

### Canonical serialization

Both policies serialize to ASCII with no whitespace, trailing comma or
terminating byte. Adding or deprecating an algorithm MUST leave the
serialized bytes of every existing policy unchanged. Verifiers MUST
reject noncanonical encodings and unknown algorithms.

#### Individual accounts

```text
stacks-auth-policy-v1,<identifier>:<public_key>
```

Encode the public key as lowercase hexadecimal, preserving leading zero
bytes and omitting the `0x` prefix. The key MUST be valid for the named
algorithm. New identifiers MUST match `[a-z0-9-]+` and MUST never reuse
an existing or retired identifier.

#### Multisig accounts

```text
stacks-multisig-policy-v1,<threshold>,<address_0>,...,<address_N-1>
```

1. Encode *M* in decimal without a sign or leading zeros. It MUST
   satisfy `1 <= M <= min(N, 65535)`.
2. Each member MUST be a complete, uppercase C32Check Stacks address,
   including the leading `S`, version and checksum. Verifiers MUST check
   the checksum, the 20-byte hash length and an exact match with the
   re-encoded address.
3. Each address MUST use the [individual account version](#address-hash-modes)
   for the transaction's network. This excludes legacy accounts, nested
   multisigs and addresses from other networks.
4. Members MUST appear in strictly increasing lexicographic order by the
   ASCII bytes of the full address. This excludes duplicates. Stacks
   Core's [default address ordering] compares the decoded bytes and can
   give a [different result](#addresses).

[default address ordering]: https://github.com/stacks-network/stacks-core/blob/4.1.0/stacks-common/src/types/mod.rs#L1175-L1182

### Policy hash

Both modes reuse [SHAKE256](https://doi.org/10.6028/NIST.FIPS.202)
from ML-DSA to produce the 20-byte signer field in one step. This avoids
the two hash functions in the legacy `RIPEMD160(SHA256(x))` construction.

```text
signer = SHAKE256(serialize(policy), 160)
```

The input is the [canonical serialization](#canonical-serialization)
without a length prefix. The output length is in bits.

For a fixed address, a generic [quantum preimage search] would take about
2<sup>80</sup> hash queries. A 160-bit hash also offers only [80 bits of
classical collision resistance]. This matters during multisig setup,
when a malicious member can influence the policy before anyone funds it.

[quantum preimage search]: https://arxiv.org/pdf/1603.09383#page=3
[80 bits of classical collision resistance]: https://bips.dev/341/

### Address hash modes

The hash mode and transaction network determine the address version.
Prepend `S` to the [C32Check] encoding of the [policy hash](#policy-hash)
using that version.

| Hash mode | Policy | Mainnet version | Testnet version |
| --------- | ------ | --------------- | --------------- |
| `0x08` | `AuthPolicy` | 23 (`SQ`) | 27 (`SV`) |
| `0x0d` | `MultisigAuthPolicy` | 24 (`SR`) | 28 (`SW`) |
| `0x1d` | Reserved for weighted multisig | — | — |

Both multisig modes preserve the [SIP-027] bits for multisig (`0x01`)
and non-sequential signing (`0x04`). Verifiers MUST reject mode `0x1d`
until a future SIP defines and activates it. For each new address version,
verifiers MUST accept only the assigned mode.

[C32Check]: https://github.com/stacks-network/stacks-core/blob/4.1.0/stacks-common/src/address/c32.rs#L302-L377

### Spending condition

Modes `0x08` and `0x0d` retain the [SIP-005] spending condition prefix
of hash mode (1 byte), signer (20 bytes), nonce (8 bytes) and fee
(8 bytes). Append the following fields in order. All binary integers
are unsigned and big-endian.

| Field | Encoding |
| ----- | -------- |
| Policy | Canonical policy bytes prefixed with their length as a 4-byte integer |
| Signature count | 4-byte count of signature entries |
| Signature entries | One entry per signer, encoded as described below |

- **Individual.** The single entry is the fixed-length signature for the
  key in the `AuthPolicy`.
- **Multisig.** Each entry contains a 4-byte member index, the member's
  `AuthPolicy` with a 4-byte length prefix, and the fixed-length signature
  for that key. Indices start at zero in canonical address order. Only
  members who sign supply their individual policies.

Decoders MUST check lengths and counts against the remaining transaction
bytes before allocating memory. Each policy MUST consume exactly its
declared length.

### Signing and verification

As in [SIP-027], multisig members can sign in any order. They sign the
same digest, which commits to the threshold and the full member list.
The following steps apply to standard authorizations (`0x04`).
[Sponsored transactions](#open-questions) remain unspecified for both
new modes.

1. In a copy of the transaction, zero the nonce, fee and signature count.
   Remove all signature entries, including any member policies. Preserve
   the spending condition's policy and all other fields.
2. Compute `sighash` as the SHA-512/256 hash of the serialized copy.
3. Using the original fee and nonce, each encoded in eight bytes, compute
   `presign-sighash = SHA-512/256(sighash || 0x04 || fee || nonce)`.

SHA-512/256 provides [128 bits of classical collision resistance][security]
even when the signer uses ML-DSA-65.

The verifier MUST recompute the digest, validate the policy for the
indicated mode and check that its hash matches the signer. It MUST reject
the transaction if any check fails.

- **Individual.** Require exactly one [signature](#key-and-signature-encodings)
  and verify it against the key in the policy.
- **Multisig.**
  1. Require at least *M* and at most *N* entries. Member indices MUST
     be in range and strictly increasing.
  2. For each entry, validate the member's `AuthPolicy` and derive its
     individual address on the transaction's network. It MUST match the
     address at the indicated index.
  3. Verify every signature against the key in its member's policy,
     including signatures beyond the threshold.

### Transaction ID and authorization root

A new-mode spending condition's *witness* is every field after the fee:
the policy, the signature count and the signature entries. Execution
reads none of them, and the signer already commits to the policy.

[SIP-005] defines the transaction ID as the SHA-512/256 hash of the
serialized transaction. For a transaction with a spending condition in
mode `0x08` or `0x0d`, compute that hash over a copy in which each such
condition's witness is replaced by a zero policy length and a zero
signature count (eight zero bytes). Legacy spending conditions in the
same transaction keep all their fields. A transaction without a new-mode
condition keeps its [SIP-005] ID.

The ID still covers the signer, nonce, fee and payload. It no longer
depends on which members sign or on the randomness of ML-DSA signing,
and a third party cannot change it.

The block header gains a 32-byte `tx_auth_root`, covered by the block
hash. It is the root of a Merkle tree built as for `tx_merkle_root`,
with one leaf per transaction in block order. Each leaf is the
SHA-512/256 hash of the transaction's witnesses, concatenated in the
order of its spending conditions. A transaction without a new-mode
condition contributes the hash of the empty string.

A block is valid only if `tx_merkle_root` matches the transaction IDs,
`tx_auth_root` matches the witnesses and every witness passes
[verification](#signing-and-verification). Miners, signers and nodes at
the chain tip apply this rule in full. The one exception is a block
downloaded [without its witnesses](#retained-witnesses).

Nodes MUST relay and mine transactions with their witnesses. Two copies
of a transaction can share an ID and differ in their witnesses. A node
MUST NOT reject a transaction because another copy with the same ID
failed verification.

Because the block hash commits to witnesses separately, a node can
discard the witnesses of old blocks and still check each block against
its hash. An ML-DSA-44 witness is 5,084 bytes, against 66 bytes for a
legacy single-signature condition. [Retained witnesses](#retained-witnesses)
gives the rules for discarding them and for accepting a block without
them. Whether nodes discard old witnesses by default is outside the
scope of this SIP.

## Block signatures

A Stacks block is final when signers holding 70% of the stacked weight
have signed it, and each block also carries its miner's signature. This
section adds an ML-DSA signature beside each of those ECDSA signatures
and requires both. Requiring both means that a flaw in an ML-DSA
implementation cannot make block security worse than it is today.

ML-DSA signatures cannot be aggregated, so a block carries one per
signer. On mainnet reward cycle 147, keeping them forever would grow the
chain about four times as fast. Signer signatures are already outside
the block hash. This section keeps the miner's new signature outside it
too, so that nodes can discard both for old blocks.

### Scheme tags

Signers and miners use ML-DSA-44, with the [key and signature
encodings](#key-and-signature-encodings) of account keys. In the binary
formats of this section, a one-byte scheme tag precedes each
post-quantum key or signature and fixes its length.

| Tag | Algorithm identifier | Public key (bytes) | Signature (bytes) |
| --- | -------------------- | -----------------: | ----------------: |
| `0x00` | None | 0 | 0 |
| `0x01` | `ml-dsa-44` | 1,312 | 2,420 |

All other tags are reserved. Verifiers MUST reject a reserved tag. A
future SIP can assign one without changing the formats below.

### Signed messages

Every ML-DSA signature in this section uses pure `ML-DSA.Sign` and
`ML-DSA.Verify` with an empty context, so that hardware modules and
key-management services that take no context can sign. The message is a
32-byte digest:

```text
digest = SHA-512/256(domain || chain_id || subject)
```

`domain` is the ASCII string from the table, without a terminating byte.
`chain_id` is the 4-byte big-endian chain ID. `subject` is 32 bytes.

| Domain | Subject | Signed by |
| ------ | ------- | --------- |
| `stacks-signer-block-v1` | The block's signer signature hash | A signer |
| `stacks-miner-block-v1` | The block's miner signature hash | The miner |
| `stacks-stackerdb-chunk-v1` | The chunk's existing authentication digest | The slot's owner |

Account signatures are over the 32 raw bytes of `presign-sighash`,
without a domain. Signers and miners SHOULD NOT use their keys for
account authorization.

### Activation points

Let `E` be the first Bitcoin block of the activation epoch. The *first
post-quantum cycle* `C` is the first reward cycle whose prepare phase
begins at least one reward cycle's length after `E`. The reward set of
cycle `C` is computed in that prepare phase, so every signer and miner
has at least one full reward cycle to register a key.

If `N` is the reward cycle that contains `E`, then `C` is `N + 2`. It is
`N + 3` when `E` falls after the first block of cycle `N`'s prepare
phase.

| Rule | Starts |
| ---- | ------ |
| Modes `0x08` and `0x0d` | `E` |
| Block header version 2, with `tx_auth_root` | `E` |
| Signer key registry accepts entries | `E` |
| Bound on extending a tenure | Burn views at or after `E` |
| ML-DSA signatures required from signers and miners | Cycle `C` |
| ML-DSA signatures required on StackerDB chunks | Cycle `C` |

### Signer key registry

A new boot contract holds a map from a signer's 33-byte secp256k1
signing key to a scheme tag and a post-quantum public key.

1. Anyone may submit an entry. It MUST carry a recoverable secp256k1
   signature by the signing key over the scheme tag and the post-quantum
   public key, as [SIP-018] structured data. The contract recovers the
   key as `pox-5` does for a signer-key grant.
2. The scheme tag MUST be assigned and not `0x00`, and the key MUST have
   the length that the tag fixes.
3. An entry is written once. The contract MUST reject a second entry for
   the same signing key.

Rule 3 is what protects a signer. If an entry could be replaced, whoever
recovered a signer's secp256k1 key could register a key of their own and
take that signer's weight. A signer that needs a new post-quantum key
registers a new signing key in `pox-5` and an entry under it.

The registry is a bootstrap, and an entry is only as sound as secp256k1
was when it was written: the first valid entry for a signing key stands.
The registry does not require the signing key to be known to `pox-5`. A
signer SHOULD therefore register its post-quantum key before its signing
key appears anywhere else. A signer whose signing key is already public
at `E` SHOULD register as soon as the registry opens. A signer that
finds an entry it did not make must change its signing key.

The contract does not check that the registrant holds the post-quantum
private key. Signatures are not aggregated, so a signer that registers a
key it cannot use only removes itself.

### Reward set

For reward cycle `C` and later, the node reads the registry when it
computes a cycle's reward set.

1. Each signer entry gains the scheme tag and public key registered for
   its signing key.
2. A signer with no entry is left out of the reward set. Signer indices,
   the total weight and the 70% threshold are computed over the signers
   that remain.

A signer left out this way does not sign. `pox-5` cannot be changed, so
its stakers' rewards are unaffected. When signers are left out, 70% of
the remaining weight is a smaller share of all stacked STX.

### Miner key commitment

A miner commits to its post-quantum key in its key registration on
Bitcoin. The operation is the 80-byte data output below. Nodes ignore
the consensus hash and the last five bytes today.

| Bytes | Today | From this SIP |
| ----- | ----- | -------- |
| 0–2 | Magic and opcode | Unchanged |
| 3–22 | Consensus hash (ignored) | Bytes 0–19 of `SHA-256(public key)` |
| 23–54 | VRF public key | Unchanged |
| 55–74 | Hash160 of the secp256k1 block-signing key | Unchanged |
| 75–78 | Memo (ignored) | Bytes 20–23 of `SHA-256(public key)` |
| 79 | Memo (ignored) | Scheme tag |

The hash is over the `pkEncode` bytes. A registration shorter than 80
bytes, or with tag `0x00` or a reserved tag, commits to no key. A forger
needs a second preimage of 192 bits of SHA-256: about 2<sup>192</sup>
work classically and about 2<sup>96</sup> hash queries with a [quantum
preimage search]. The VRF public key and the VRF proof in a tenure's
coinbase are unchanged.

Nodes that predate this SIP read the same operation as they do today, so
a miner can register in this form before `E`.

A tenure whose sortition is in cycle `C` or later is valid only if its
miner's key registration commits to a key.

### Tenure-change payload

For a tenure whose sortition is in cycle `C` or later, a tenure-change
payload with cause `BlockFound` carries two more fields after
`pubkey_hash`: the scheme tag and the miner's post-quantum public key.
The block is valid only if the tag equals the tag in the miner's key
registration and the first 24 bytes of the key's SHA-256 hash equal the
committed bytes. That key is the miner's key for every block of the
tenure.

### Block header

Every block of a tenure whose sortition is at or after `E` uses header
version 2. A block of an earlier tenure keeps its version, whatever its
burn view. Version 2 changes the header as follows.

| Field | Bytes | In the miner signature hash | In the block hash |
| ----- | ----: | :-: | :-: |
| `tx_auth_root` | 32 | Yes | Yes |
| `miner_pq_signature_hash` | 32 | No | Yes |
| `miner_pq_signature` | 1 + length by tag | No | No |
| `signer_signature` | See below | No | No |

- `tx_auth_root` is defined in [Transaction ID and authorization
  root](#transaction-id-and-authorization-root). It follows
  `tx_merkle_root`.
- `miner_pq_signature_hash` is the SHA-256 hash of the miner's ML-DSA
  signature bytes, without the scheme tag. It follows `miner_signature` in the block hash, which
  is also the signer signature hash. ML-DSA signing is randomized, so
  without this field a block's miner signature could be replaced after
  the signers signed.
- `miner_pq_signature` is a scheme tag followed by the signature. It
  follows `miner_pq_signature_hash` on the wire.
- `signer_signature` becomes a list of entries with a 4-byte count of at
  most 4,000. Each entry is a 2-byte signer index, a scheme tag, the
  65-byte recoverable ECDSA signature and the post-quantum signature.

The block ID and block hash therefore change in version 2. All other
fields keep their order and encoding.

#### Validation

For every version 2 block:

1. The miner's ECDSA signature is checked as today.
2. Signer indices MUST be in range and strictly increasing.
3. The weight of the signers in the entries MUST reach the threshold, as
   today.

For a block whose tenure's sortition is before cycle `C`:

1. `miner_pq_signature_hash` MUST be 32 zero bytes and
   `miner_pq_signature` MUST be the single tag `0x00`.
2. Every signer entry MUST have tag `0x00`. Its ECDSA signature MUST
   recover to the signing key of the signer at its index.

For a block whose tenure's sortition is in cycle `C` or later:

1. `miner_pq_signature` MUST carry the tag of the tenure's miner key.
   The SHA-256 hash of the signature that follows the tag MUST equal
   `miner_pq_signature_hash`, and that signature MUST verify under the
   tenure's miner key.
2. Each entry's tag MUST equal the tag registered for the signer at its
   index. Its ECDSA signature MUST recover to that signer's signing key,
   and its post-quantum signature MUST verify under that signer's
   registered key.

A block with a signer entry that fails its check is invalid, whatever
the weight of its other entries.

### Bound on extending a tenure

A tenure-change payload of any cause whose burn view is at or after `E`
is invalid if the reward cycle of its burn view is greater than the
reward cycle of its tenure's sortition plus one. The rule applies by
burn view and not by the tenure's sortition, because the tenures it has
to stop began before `E`.

This lets a miner extend the last tenure of a cycle into the next cycle
when the first sortitions there have no winner. It stops a tenure from
before cycle `C` from being extended past cycle `C` with signer keys
that have no post-quantum part. It also bounds the life of any later
signer set's keys to two reward cycles.

### Retained signatures and block download

The following are rules of the peer network and are not part of block
validity. A node that keeps every signature remains valid.

A node MAY discard `miner_pq_signature` and the `signer_signature`
entries of a block it has processed, except that it MUST keep them for:

1. every block whose burn view is within the last 6 Bitcoin blocks of
   its Bitcoin tip;
2. the first block of every tenure;
3. any block that is not yet an ancestor of a block kept under rule 2.

A node serves a block it has discarded these for with an empty
`signer_signature` list and the single tag `0x00` as
`miner_pq_signature`. The block hash is unchanged.

A node that downloads blocks MUST accept a block if it carries
signatures that pass [validation](#validation), or if it is an ancestor,
by `parent_block_id`, of a block that does. Signatures that are present
MUST be valid. Blocks relayed at the chain tip always carry their
signatures.

Every tenure's first block keeps its signatures and commits by hash to
every block before it. To give a syncing node a different block in place
of one whose signatures were discarded, an attacker needs a signed
tenure-first block that descends from it. That takes 70% of the signer
weight of that tenure, as signing a different block at that height does
today.

### Retained witnesses

These are also rules of the peer network. A node that keeps every
[witness](#transaction-id-and-authorization-root) remains valid.

A node MAY discard the witnesses of a block it has processed, except
that it MUST keep them for every block whose burn view is within the
last 6 Bitcoin blocks of its Bitcoin tip. It discards all of a block's
witnesses or none.

A node serves a block it has discarded witnesses for with each new-mode
spending condition's witness replaced by a zero policy length and a zero
signature count, as in the transaction ID. Each transaction then hashes
to its ID. The block hash is unchanged.

A node that downloads a block MUST treat it as follows.

1. If every new-mode condition in the block has an empty witness, the
   block is *without witnesses*. The node MUST accept it if it passes
   the [download rule](#retained-signatures-and-block-download) for
   signatures: it carries signatures that pass validation, or it is an
   ancestor of a block that does. The node checks `tx_merkle_root`,
   executes every transaction and checks the resulting state. It does
   not check `tx_auth_root` or any witness.
2. Otherwise the block carries witnesses. `tx_auth_root` MUST match them
   and every witness MUST pass verification.

Blocks proposed to signers and blocks relayed at the chain tip always
carry their witnesses. A node MUST NOT accept such a block without them,
and a signer MUST NOT sign one.

The trade differs from the one for signatures. The signers of a block
commit to its `tx_auth_root`, and they verified every witness before
signing. A node that accepts a block without witnesses takes each of its
authorizations on the word of 70% of that tenure's signer weight. Signer
keys that leak after their cycle could therefore show a syncing node a
history that contains transfers nobody authorized. Nodes that processed
those blocks with their witnesses are not affected. A node that wants to
verify every authorization itself syncs from a node that keeps every
witness.

### StackerDB chunks

Signers and miners exchange block proposals, pre-commits and block
responses through StackerDB. A chunk is accepted today when its
secp256k1 signature recovers to the slot's owner, and a node keeps the
chunk with the highest version, up to the largest 32-bit value. A forged
chunk with that version would shut an owner out of its slot.

For the signers' and miners' StackerDBs, from cycle `C`:

1. A chunk carries a scheme tag and a post-quantum signature over the
   chunk's authentication digest, under the domain in [Signed
   messages](#signed-messages). The secp256k1 signature is still
   required.
2. A signer's chunk is verified under the key in the reward set for that
   signer.
3. A miner's chunk is verified under the tenure's miner key. Until the
   tenure's first block is accepted, the chunk MUST also carry the
   miner's post-quantum public key, which the node checks against the
   miner's key registration.

Chunk signatures have scheme tags of their own, separate from the
[scheme tags](#scheme-tags) used in blocks, key registrations and the
registry. At cycle `C` the two sets of tags are the same. Chunk
signatures are not part of any block, so a node release can assign a
chunk tag to a smaller scheme without a hard fork.

# Related Work

Bitcoin's [BIP 141] made the same separation: its transaction ID leaves
out the witness, and each block commits to the witnesses under a second
Merkle root.

[SIP-027] recommends sorting hex-encoded public keys to simplify multisig
recovery. This SIP makes ordering mandatory and sorts member addresses.

[NEAR] supports ML-DSA-65 access keys on existing accounts. [Stellar]
lets contracts verify ML-DSA signatures. This proposal lets Stacks users
receive funds before registering a key or deploying a contract.

The miner's ML-DSA signature follows the same pattern: the block hash
covers its hash, and the signature travels beside the block.

Stateful hash-based signatures, such as LMS in [RFC 8554], are smaller
but fail unsafely when a key's state is reused. They are not used for
block signatures. They remain an option for StackerDB chunks, under a
short-lived key certified by a signer's ML-DSA key.

[BIP 141]: https://bips.dev/141/
[RFC 8554]: https://www.rfc-editor.org/rfc/rfc8554.html
[SIP-005]: ../sip-005/sip-005-blocks-and-transactions.md
[SIP-027]: ../sip-027/sip-027-non-sequential-multisig-transactions.md
[NEAR]: https://github.com/near/NEPs/blob/master/neps/nep-0645.md
[Stellar]: https://stellar.org/blog/developers/bell-protocol-30-upgrade-guide

# Backwards Compatibility

Existing accounts keep their addresses and spending rules. To migrate,
users must move assets while their ECDSA keys are secure. A first spend
exposes the public key before confirmation. If an attacker can recover
the private key in that interval, they can sign a competing transaction.

Rotating a key changes the individual address. Replacing a member or
changing the threshold changes the multisig address. Assets and contract
privileges stay with the old principal.

Two common contract patterns complicate migration.

- A contract that hard-codes a principal may have no way to transfer
  its privileges.
- The [SIP-018] pattern of calling `secp256k1-recover?` followed by
  `principal-of?` cannot derive either new address type.

Clarity principals can already encode the proposed version bytes. At
activation, the [SIP-015] network checks in `is-standard`,
`principal-construct?` and `principal-destruct?` MUST recognize the
[new versions](#address-hash-modes) on their respective networks, even
in deployed contracts. Nodes must also recognize those versions when
[admitting transactions to the mempool].

Software that derives a transaction ID by hashing a transaction's raw
bytes must apply the [new rule](#transaction-id-and-authorization-root)
to transactions that use either new mode. Reading the new block header
requires the header version that carries `tx_auth_root`.

[SIP-015]: ../sip-015/sip-015-network-upgrade.md
[SIP-018]: ../sip-018/sip-018-signed-structured-data.md
[admitting transactions to the mempool]: https://github.com/stacks-network/stacks-core/blob/4.1.0/stackslib/src/chainstate/stacks/db/blocks.rs#L6464-L6474

## Wallet support

Recovery from a seed phrase depends on the wallet's key derivation
method and paths. Wallets should document both so other implementations
can try each supported algorithm at each candidate path.

Wallets should dedicate account keys to Stacks transactions and compute
the signing digest from the transaction they display. Signing arbitrary
32-byte messages with the same key could authorize a transaction.

For multisig accounts, wallets should take three steps before funding.

1. Have each member verify the threshold, the full set of addresses and
   the resulting multisig address.
2. Back up the threshold and member addresses. A spending transaction
   reveals the full policy, but an unused account may have no on-chain
   record of its members.
3. Check that a transaction with the multisig policy, *M* individual
   policies and *M* signatures fits within the [transaction size limit].
   If the members' algorithms are unknown, use the largest supported
   keys and signatures for this check.

Wallets should omit redundant signatures. They add to the transaction's
size and fee without changing its ID.

[transaction size limit]: https://github.com/stacks-network/stacks-core/blob/4.1.0/stacks-codec/src/transaction.rs#L55-L56

## Blocks, signers and miners

Blocks before activation keep header versions 0 and 1 and their rules.
Software that reads block headers must handle version 2, in which the
block hash covers two more fields and the signer signatures are entries
with an index.

A public key cannot be recovered from an ML-DSA signature. Software that
identifies a block's signers by recovering keys from `signer_signature`
must use the index in each entry.

Blocks served by nodes that discard old signatures have none, and the
same holds for [witnesses](#retained-witnesses). Explorers, indexers and
anyone who wants every signature or witness must run, or sync from, a
node that keeps them.

Miners must register a key in the new form before the [first
post-quantum cycle](#activation-points). A registration costs one
Bitcoin transaction. Signers must add an entry to the registry before
the prepare phase of the cycle before it. A signer that does not is left
out until the first cycle whose reward set is computed after it
registers.

On mainnet reward cycle 147 (35 signers, 24.5 signatures per block on
average), block signatures would raise the block data a node at the
chain tip receives from 2.1 GB to about 8.9 GB per reward cycle. Stored
data stays about the same for a node that discards old signatures, and
is about 4.2 times today's for a node that keeps them.

Nodes that replicate the signers' and miners' StackerDBs, as signers'
and miners' nodes do, receive more. Assuming one pre-commit and one
block response from each of the 35 signers per block, chunk signatures
add about 18.6 GB per reward cycle, and the block signatures inside the
responses grow from 0.25 GB to about 9.5 GB. Miners' chunks add about
0.27 GB. None of this is stored.

# Activation

This SIP requires a hard fork. The new hash modes, block header version
2 and the rules for block signatures activate in one epoch, at the
[points](#activation-points) given above. Before activation, nodes MUST
reject transactions using either new mode and wallets should withhold
the new receiving addresses. Historical blocks retain the rules of their
epoch.

Before the epoch is scheduled, signers and miners should run a release
that produces and checks ML-DSA signatures without requiring them. The
epoch should be scheduled only when all of the following hold.

1. Signers holding at least 95% of the weight have produced signatures
   that verify for two full reward cycles.
2. Every miner that won a tenure in those two cycles has produced
   signatures that verify.
3. A release in which nodes discard old signatures by default has run on
   mainnet.

The remaining activation criteria and the schedule are still open.

# Reference Implementations

No reference implementation is included in this draft.

# Test vectors

The following seeds are public and MUST NOT be used to secure funds.

## Addresses

Generate each individual key with `ML-DSA.KeyGen_internal` from [FIPS 204].
Repeat the indicated seed byte 32 times.

| Member index | Algorithm | Seed byte | Signer |
| -----------: | --------- | --------- | ------ |
| 0 | ML-DSA-65 | `0x00` | `576feb4b0c924b79c70a9504e98a4ac8bd3884c4` |
| 1 | ML-DSA-44 | `0x00` | `f5e64206fc2988772be369340d6e1349dbf918e5` |
| 2 | ML-DSA-44 | `0x01` | `0ed985b117fcf4619b2d2a0c1fa8ef0d4447351e` |

On each network, use the three addresses in the order shown to create
a 2-of-3 multisig. Member 2 sorts last by ASCII address even though its
signer hash sorts first in binary.

| Account | Mainnet address | Testnet address |
| ------- | --------------- | --------------- |
| Member 0 | `SQ1BPZTTB1J94PYE71AAG9TCA9B4BTE44RGDDH6A6` | `SV1BPZTTB1J94PYE71AAG9TCA9B4BTE44RJS6AM5B` |
| Member 1 | `SQ3TYCGG6ZGMRGXSBWDMK83BE2D4XQY8RWPAT4ZCD` | `SV3TYCGG6ZGMRGXSBWDMK83BE2D4XQY8RWQKK5H00` |
| Member 2 | `SQ7DK1DH2ZYF8RCV5MN0R7X8XW6M8HSN3RD5X5D6` | `SV7DK1DH2ZYF8RCV5MN0R7X8XW6M8HSN3RSZ5Q0C` |
| Multisig | `SR1Z8T9M68VG05VNCX68Z1D7NW5W6059R7MR9502Y` | `SW16GM3BC7VRVX2YMXJ8TXC7JCJDXHFVK6NYS7RPZ` |

The network version in each member address changes the multisig policy
hash.

| Network | Multisig signer |
| ------- | --------------- |
| Mainnet | `7e8d268646e002eeace991f0b4f5e1786015383d` |
| Testnet | `4d0a0d6c3ef1be8bd4ec91aeb0f2649bd8bf7335` |

## Standard transactions

For each origin below, construct a standard mainnet STX transfer (chain ID
`0x00000001`) of 1 µSTX to `SP000000000000000000002Q6VF78`. Use nonce 7,
a fee of 20,000 µSTX, anchor mode `0x03`, post-condition mode `0x02`, no
post-conditions and a memo of 34 zero bytes.

| Origin | Signers | `presign-sighash` | Signed transaction size (bytes) |
| ------ | ------- | ----------------- | ------------------------------: |
| Member 0 | 0 | `b74d0c8099950905063ae16ebcad42a1a8724cb3b017b41f2215255036dadc0f` | 7,367 |
| Member 1 | 1 | `332b797e2d8ef33ce51271b2ab928d40cb2d0190c085233866f1396d0c8a7979` | 5,198 |
| Multisig | 0 and 2 | `3eabdbf99a4f260997c4fcbbfaebe41930b3574a2a6bc9555c05fe7dd2b07261` | 12,611 |

As a negative test, replace member 1 with its testnet address, sort
the addresses again and recompute the mainnet multisig address. Even
with valid signatures from both mainnet members, the verifier MUST
reject the policy because the third address is on the wrong network.

# Open questions

- **Address length.** Should new addresses use 256-bit policy hashes?
  This would increase collision resistance but require changes to the
  20-byte signer field and Clarity principals.
- **Signature algorithms.** Should `AuthPolicy` support ECDSA over P-384 or P-521?
- **Account migration.** Should existing accounts be able to set or
  update their `AuthPolicy` without changing their address? How would
  an account authorize the first update if its ECDSA key is compromised?
- **Sponsorship.** Should Phase 1 support sponsored transactions with
  either new mode? How should the sponsor commit to the completed origin
  when only one party uses a new mode?
- **Verification cost.** Should consensus limit the number of multisig
  members or signatures per transaction? Stacks Core's [mempool fee check]
  accounts for transaction size but runs after signature verification.
- **Tenure-change encoding.** Should the two new fields use a new
  payload type ID, or the existing one with fields read only from the
  first post-quantum cycle?
- **Registry encoding.** What are the exact [SIP-018] domain and message
  for a registry entry, and the largest key the contract's buffer
  admits?
- **Retention window.** Is 6 Bitcoin blocks the right depth for keeping
  every block's signatures?
- **Signer algorithm.** Should signers use ML-DSA-65? It costs about 28%
  more bandwidth at the chain tip.
- **Signers that do not register.** The stakers of a signer that is left
  out are still paid under `pox-5`, so rewards give a signer no reason
  to register. Is 95% of the weight the right threshold for scheduling
  the epoch, and what happens if it is not reached?
- **Signer and miner identity.** A signer's identity, its StackerDB
  slot and its registration still rest on its secp256k1 key, as do a
  miner's. Moving them to the ML-DSA key needs an ML-DSA verifier in
  Clarity. The ECDSA signatures stay in blocks after that move. Removing
  them is a separate, later decision.

[mempool fee check]: https://github.com/stacks-network/stacks-core/blob/4.1.0/stackslib/src/chainstate/stacks/db/blocks.rs#L6613-L6629

# Potential Phase 2 items

A second phase could introduce weighted multisig using the reserved
hash mode and address any [open questions](#open-questions) deferred
from Phase 1.
