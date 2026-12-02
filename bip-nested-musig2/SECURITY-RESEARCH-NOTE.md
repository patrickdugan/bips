# NestedMuSig2 Security Research Note (NMS2-03 Stage D)

- **Target specification:** `bip-nested-musig2.mediawiki` at `c0a867d8278921342e7603d70af25c10542da606` (bitcoin/bips#2297)
- **Normative dependency baseline:** BIP327 v1.0.5 / BIP340 at upstream commit `61a775497f821b5e985c132c3d5a01f9272d9d60`
- **Scope & epistemological discipline:** Every claim below is tagged as:
  - **[Proven result]** — directly established by a cited published theorem or verified mechanically by code/diff inspection.
  - **[Algebraic observation]** — direct consequence of the specification's equations or group/hash algebra, without claiming a formal reduction or an attack.
  - **[Open proof obligation]** — a gap between the concrete BIP instantiation and existing published proofs that requires formal cryptographic proof or explicit specification scoping.
- **No unverified vulnerability claims:** Nothing in this note claims a practical forgery or key-recovery attack against NestedMuSig2. Where we analyze potential attack surfaces (recursive MuSig2\*, X-only intermediate binding, depth degradation, error oracles), we state explicitly when no counterexample exists.

---

## 1. Concrete AGM+ROM Security Bounds vs. Nesting Depth ($D$) and Query Budgets

### [Proven result] Published Model & Asymptotic Structure
1. **Flat MuSig2 ($D = 1, \nu = 2$):** Nick, Ruffing, and Seurin (ePrint 2020/1261, Theorem 3 / Appendix) prove EUF-CMA security of two-nonce MuSig2 and MuSig2\* under the Algebraic One-More Discrete Logarithm (AOMDL) assumption in the Algebraic Group Model + Random Oracle Model (AGM+ROM). The reduction invokes the Forking Lemma once on the challenge oracle $H_{\text{sig}}$ (with algebraic extraction across $H_{\text{agg}}$ and $H_{\text{non}}$), incurring a square-root/quadratic loss in the random-oracle query budget $Q = q_h + q_s$: schematically $\epsilon_{\text{AOMDL}} \gtrsim \epsilon_{\text{forg}}^2 / Q - \mathrm{negl}(Q, n)$ over secp256k1 ($n \approx 2^{256}$).
2. **NestedMuSig2 ($\nu = 2$, bounded depth $D$):** Per Kohen (*Nested MuSig2*, ePrint 2026/223, Section 5.2, Theorem 2; Appendix C) as cited in `bip-nested-musig2.mediawiki` Footnotes 1–2 and recalled in Gerhart et al. (arXiv 2608.20705, Theorem 5 for $\nu = 2, D \le 2$), two-nonce NestedMuSig2 is EUF-CMA secure under AOMDL in AGM+ROM for bounded maximum nesting depth $D$.
3. **Depth-dependence comparison across variants** (reported in `bip-nested-musig2.mediawiki` Footnote 2):
   - **ROM-only NestedMuSig2 (Theorem 1):** requires $\nu = 2^{D+1}$ nonces per leaf (8 nonces at $D = 2$) and suffers **doubly exponential** security degradation in $D$.
   - **Compact AGM+ROM NestedMuSig2 (Theorem 2 — instantiated by this BIP):** fixes $\nu = 2$ nonces per leaf and exhibits **singly exponential** security degradation in $D$, depending also on signing-session ($q_s$) and random-oracle ($q_h$) query budgets.
   - **MerkleNestedMuSig2 (Appendix D, Theorem 4):** achieves **quartic** degradation in $D$ under AGM+ROM, at the cost of altering the signed message structure (not instantiated by this BIP).

*(Note on primary-source access: the ePrint 2026/223 PDF is gated behind a Cloudflare anti-bot challenge; accordingly, this note relies strictly on the theorem statements and descriptions cited in the BIP draft, arXiv 2608.20705, and standard multi-level Forking Lemma mechanics, and does not assert unverified constant factors from the gated PDF.)*

### [Algebraic observation] Structural Sensitivity to $D$, $q_h$, and $q_s$
In a depth-$D$ recursive Schnorr/MuSig2 tree, the leaf signing equation collapses all $D$ levels into:
$$s = k_1 + \left(\prod_{d=0}^{\Lambda-1} b_d\right) k_2 + c \left(\prod_{d=0}^{\Lambda-1} a_d\right) g \cdot g_{\text{acc}} \cdot d' \bmod n$$
where each level $d \in \{0, \dots, \Lambda - 1\}$ introduces a key-aggregation hash $a_d = H_{\text{agg}}(L_d, \text{pk}_d)$ and (for $d \ge 1$) an intermediate nonce-binding hash $b_d = H_{\text{non}}(\text{out}_d, \text{pk}_{d-1})$.

To extract a single discrete logarithm from an algebraic forger that controls cosigner keys at every level of the tree, a multi-level rewinding reduction must separate the honest leaf's contribution from adversarial cosigner contributions across each level of the path, multiplying the rewind/forking loss as a function of $D$:
- **Query-budget amplification:** With per-oracle query budgets $q_{\text{agg}}$ (key aggregation), $q_{\text{non}}$ (intermediate and root nonce binding), $q_{\text{sig}}$ (BIP340 challenge), and $q_s$ (honest signing sessions), a singly-exponential reduction loss of the generic form
  $$\epsilon_{\text{forg}} \le C \cdot Q_{\text{eff}}^{\alpha(D)} \cdot \epsilon_{\text{AOMDL}}^{1 / \beta(D)} + \mathrm{negl}(Q_{\text{eff}}, n)$$
  where $\beta(D) = c_0 \cdot c_1^D$ (singly exponential in $D$, $c_1 \ge 2$) rapidly compresses the *provable* security margin on a fixed 256-bit group (where generic AOMDL security is $\le 128$ bits, i.e., $\epsilon_{\text{AOMDL}} \approx 2^{-128}$ against $T \approx 2^{128}$ group operations).
- **Illustrative tightness cliff (structural, not a break):** Even ignoring polynomial query-budget factors $Q_{\text{eff}}^{\alpha(D)}$, any reduction whose root exponent scales as $2^{-D}$ reduces a 128-bit underlying hardness assumption to $128 / 2^D$ provable bits:
  | Depth $D$ | $128 / 2^D$ (pure exponent dilution) | Qualitative proof status |
  |---|---|---|
  | 1 (flat BIP327) | 64 bits (before query terms) | Standard Forking-Lemma non-tightness |
  | 2 | 32 bits | Primary motivating target in paper ("$D \le 2$") |
  | 3 | 16 bits | Provable concrete bound becomes vacuous for realistic $q_h \ge 2^{32}$ |
  | 4 | 8 bits | Provable concrete bound is vacuous on 256-bit curves |
- **Crucial distinction:** Bound vacuity at $D = 3, 4$ reflects **non-tightness of multi-level rewinding reductions**, NOT a known forgery attack. No sub-exponential or depth-amplified attack against NestedMuSig2 on secp256k1 is known, and we claim none.

### [Open proof obligation]
1. **Explicit Theorem 2 bound formula:** Record the exact closed-form Theorem 2 bound from ePrint 2026/223 (exact dependence on $D$, $q_{\text{agg}}$, $q_{\text{non}}$, $q_{\text{sig}}$, $q_s$, and node fan-out $u$) once verified against the published proceedings version, so implementers can inspect the concrete degradation rather than relying on an uncalibrated "2 to 4" heuristic.
2. **Specification guidance alignment:** As the BIP author noted in `bitcoin/bips#2297#issuecomment-7139503882`, "$D \le 4$" is engineering judgment rather than a theorem-derived cutoff, and keeping the paper's "small $D$" wording (with $D \le 2$ highlighted as the primary analyzed target, and noting that `tests/multi-level-tests/nested_examples.py` exercises deep trees solely for algebraic correctness) avoids implying a proven bound at $D = 4$.
3. **Tighter reductions:** Whether a tighter AGM+ROM reduction exists for $\nu = 2$ NestedMuSig2 (avoiding exponential blow-up in $D$ without moving to `MerkleNestedMuSig2`) remains open.

---

## 2. Recursive Use of BIP327's MuSig2\* Coefficient-One Optimization

### [Proven result]
- **Flat MuSig2\* ($D = 1$):** BIP327 `KeyAgg` assigns $a_i = 1$ to the second distinct public key in $L$ (and any duplicate equal to it), saving one scalar multiplication. Nick–Ruffing–Seurin (ePrint 2020/1261, Appendix) prove this preserves EUF-CMA security at a single aggregation level.
- **Abstract NestedMuSig2 paper:** Kohen's abstract construction computes $a_i = H_{\text{agg}}(L, X_i)$ for *every* key in $L$ without the coefficient-one optimization.
- **BIP instantiation:** `bip-nested-musig2.mediawiki` reuses BIP327 `KeyAgg` independently at every aggregation node and mandates `KeySort` at every node.

### [Algebraic observation] Adversarial Collapse of the Honest Leaf's Recursive Coefficient
Because `KeySort` orders 33-byte compressed public keys lexicographically at every level $d \in \{0, \dots, \Lambda - 1\}$ and an adversary controls cosigner keys $T_d$ adaptively:
1. Given an honest leaf key $P_{\Lambda-1}$ (unless $P_{\Lambda-1}$ is the minimum valid compressed point on secp256k1), the adversary chooses a cosigner key $K_{\Lambda-1} < P_{\Lambda-1}$ (lexicographically). After `KeySort`, $P_{\Lambda-1}$ is the **second distinct key** in $L_{\Lambda-1}$, so $a_{\Lambda-1} = 1$.
2. The resulting level-$(\Lambda-1)$ aggregate key is $Q_{\Lambda-2} = a(K_{\Lambda-1}) K_{\Lambda-1} + 1 \cdot P_{\Lambda-1}$.
3. At level $\Lambda - 2$, the adversary chooses $K_{\Lambda-2} < Q_{\Lambda-2}$, making $Q_{\Lambda-2}$ the second distinct key in $L_{\Lambda-2}$ so $a_{\Lambda-2} = 1$.
4. Repeating inductively to the root $d = 0$, the adversary deterministically forces:
   $$a_0 = a_1 = \dots = a_{\Lambda-1} = 1 \quad \Longrightarrow \quad \check{a} = \prod_{d=0}^{\Lambda-1} a_d = 1.$$

**Why this does NOT yield a trivial rogue-key attack:** Under this adversarial placement, the root aggregate public key is
$$Q_0 = P_{\Lambda-1} + \sum_{d=0}^{\Lambda-1} a_{d,\text{adv}} \cdot K_d,$$
where every adversarial key $K_d$ is the *first* distinct key at level $d$ and therefore STILL carries a random-oracle hash coefficient $a_{d,\text{adv}} = H_{\text{agg}}(L_d, K_d)$ that commits to $P_{\Lambda-1}$ (at $d = \Lambda - 1$) and to each intermediate aggregate $Q_d$ (at $d < \Lambda - 1$). Canceling $P_{\Lambda-1}$ requires choosing $K_d$ such that $\sum a_{d,\text{adv}} K_d = -P_{\Lambda-1}$, which remains blocked by the preimage/target-sum resistance of `KeyAgg list` and `KeyAgg coefficient`. **No counterexample or attack is known.**

### [Open proof obligation]
- In Kohen's AGM+ROM proof for NestedMuSig2 without MuSig2\*, the reduction can program the random-oracle coefficient $a_d = H_{\text{agg}}(L_d, \text{pk}_d)$ directly on the honest signer's key path at each level.
- When an adversary forces $a_d = 1$ along the entire honest path, that programming point disappears at every level $d = 0, \dots, \Lambda - 1$. The flat ($D = 1$) MuSig2\* appendix proof handles $a^* = 1$ at a single level by leveraging the algebraic representation of the other keys and the non-unit coefficient on the first distinct key, but **no published proof lifts that argument recursively to $D \ge 2$**.
- **Required action:** Either obtain a formal proof extending MuSig2\*'s coefficient-one lemma to depth-$D$ recursive key aggregation, or retain an explicit caveat in `bip-nested-musig2.mediawiki` stating that BIP327's MuSig2\* optimization has been formally analyzed only at $D = 1$.

---

## 3. X-Only Intermediate Nonce-Binding Proof Coverage

### [Proven result]
- In `4523ee0`, the BIP fixed a single definition of `AggNonceCoeffHash(aggnonce, Q)`:
  $$b_d = \mathrm{int}\!\left(\mathrm{hash}_{\texttt{NestedMuSig/aggnoncecoef}}(\text{aggnonce} \,\|\, \mathrm{xbytes}(Q))\right) \bmod n,$$
  a 98-byte input (66-byte internal aggregate nonce + 32-byte X-only aggregate key).
- Kohen's abstract protocol computes $b_d = H_{\text{non}}(\tilde{X}_d, \text{out}_d)$ over the full group element $\tilde{X}_d \in \mathbb{G}$ (corresponding to 33-byte compressed `cbytes(Q)`).

### [Algebraic observation] Negation Collision and Containment Analysis
1. **Exact 2-to-1 collision (reproduced):** Because $\mathrm{xbytes}(Q) = \mathrm{xbytes}(-Q)$ for every finite point $Q \in E(\mathbb{F}_p)$,
   $$\mathrm{AggNonceCoeffHash}(\text{out}_d, Q) = \mathrm{AggNonceCoeffHash}(\text{out}_d, -Q).$$
   The map $Q \mapsto \mathrm{xbytes}(Q)$ discards the 1-bit $y$-parity (`0x02` vs. `0x03`).
2. **Why negation substitution fails to forge or cross-replay:**
   - **Parent key binding uses full 33-byte plain keys:** `bip-nested-musig2.mediawiki` requires `pk_{d-1} = GetPlainPubkey(keyagg_ctx_d) = cbytes(Q_d)`. Replacing $Q_S$ with $-Q_S$ at level $d-1$ changes the 33-byte entry in $L_{d-1}$, which changes `KeyAgg list`, the parent coefficients $a_{d-1}$, the root aggregate key $Q_0$, and the root challenge $c$.
   - **Honest leaves recompute `pk_{d-1}` from their own subtree:** Inside honest subgroup $S$, an honest leaf reconstructs $Q_S$ from its own `pk` and `T_d` via `KeyAgg(L_d)` and verifies/signs under `cbytes(Q_S)`. A parent cosigner claiming $-Q_S$ receives a partial signature bound to the honest tree's $Q_0$ (containing $+Q_S$), not to a tree containing $-Q_S$.
   - **Cross-subgroup negation collision is KeyAgg-hard:** Constructing an adversarial cosigner set $L'$ whose aggregate key satisfies $\mathrm{KeyAgg}(L') = -Q_S$ for an honest subgroup key $Q_S$ reduces to finding a rogue/target aggregate key under `KeyAgg`, which is prevented by rogue-key resistance.
   - **Domain separation from root:** `NestedMuSig/aggnoncecoef` (98 bytes, no message) is domain-separated from `MuSig/noncecoef` (98 + $|m|$ bytes, root-only).
   - **No counterexample or attack is known.**

### [Open proof obligation]
- Formally adapt Kohen's AGM+ROM security reduction from injective group-element input $H_{\text{non}}(\tilde{X}, \text{out})$ to the 2-to-1 projection $H_{\text{non}}(\text{out} \,\|\, \mathrm{xbytes}(\tilde{X}))$, proving that any adversarial query colliding on $\{Q, -Q\}$ either yields an algebraic relation solving AOMDL (via `KeyAgg` binding of full signed points $Q$ vs. $-Q$) or does not assist extraction failure.

---

## 4. Dependency Upgrades and Wallet Spendability

### [Proven result] BIP327 v1.0.4 vs. v1.0.5 Audit (`61a775497f821b5e985c132c3d5a01f9272d9d60`)
Direct git diff between the BIP327 tree at `c0a867d` (v1.0.4) and upstream commit `61a775497f821b5e985c132c3d5a01f9272d9d60` (v1.0.5) establishes:
- `bip-0327/reference.py`: **0 bytes changed** (identical SHA-256).
- `bip-0327.mediawiki`: version bump (`1.0.4` → `1.0.5`), changelog entry, and one acknowledgement name; **0 normative algorithm, serialization, failure-condition, or tagged-hash changes**.
- `bip-0327/vectors/`: strictly additive/tightened regression test vectors (negated key pair, `k2' >= n`, 256-byte messages, 4-byte `extra_in`, non-repeated `rand_`/`sk` with odd-Y `pk`, single-signer signing/aggregation, odd-Y tweaked `Q`, `gacc` sign accumulation, and isolated `s = n` range check).

### [Algebraic observation] Spendability Exposure from Unpinned Dependencies
As raised by Edil (`bitcoin/bips#2297#pullrequestreview-6153708539`, Comments 2, 10, 11), NestedMuSig2 inherits ten BIP327 algorithms (`IndividualPubkey`, `KeySort`, `KeyAgg`, `KeyAggCoeff`, `GetXonlyPubkey`, `GetPlainPubkey`, `ApplyTweak`, `NonceGen`, `NonceAgg`, and root `PartialSigAgg`) plus all serialization primitives and five tagged hashes. Because funds locked to a NestedMuSig2 Taproot output depend on multi-party, multi-level agreement on both:
1. **Key derivation** (every `KeySort`, `KeyAgg`, `ApplyTweak` across the tree), and
2. **Signing equations** (`NonceAgg`, `MuSig/noncecoef`, `R = G` fallback, root `PartialSigAgg` tweak sign `g`),

any unpinned dependency upgrade that alters *any* of these rules (e.g., a hypothetical BIP327 v2.0.0 or a subtle serialization/encoding revision) causes one of two spendability failures:
- **Key-derivation divergence:** An upgraded wallet recomputes a different root X-only key $Q_0' \neq Q_0$ and fails to recognize or derive the funded scriptPubKey.
- **Cross-version signing incompatibility:** Heterogeneous cosigners (e.g., an online wallet upgraded to BIP327 vX and an air-gapped hardware signer still on v1.0.5) compute incompatible coefficients or nonces and cannot assemble a valid BIP340 signature for existing UTXOs.

### Mitigations & [Open operational obligations]
- **Completed in Stage B:** Pin normative references to BIP327 v1.0.5 at immutable commit `61a775497f821b5e985c132c3d5a01f9272d9d60`, add BIP `Version: 0.1.0` + semver changelog, and run authentic unmodified BIP327 v1.0.5 + root-interop tests (`bip327-compat/test_compat.py`) to detect behavioral drift.
- **Open:** Wallet recovery and upgrade safety ultimately also require a standardized nested descriptor / PSBT representation (outside the scope of this BIP, per BIP390's current prohibition on nested `musig()`) that records both the signer tree structure and the protocol version.

---

## 5. Error-Oracle and Secret-Memory Concerns (Edil Review Comments 3, 12, 13)

### 5.1 Error-Oracle Analysis (`bitcoin/bips#2297` Review Comment 3)

Examine every failure path in NestedMuSig2:

| Algorithm & Failure Condition | Inputs Governing Failure | Secret Dependence? | Potential Oracle Risk Across Trust Boundaries |
|---|---|---|---|
| `GetSessionValues` (`InvalidContributionError(d, "aggnonce")`, `InvalidContributionError(i, "pubkey")`, path/tweak length `ValueError`) | Public `session_ctx`, public `pk` | **No** (secret scalars not yet touched) | **Topology/privacy oracle:** Exposing level index `d` outside a subgroup reveals hidden nesting depth $\Lambda$, violating subgroup structure privacy (`Privacy of Nested Structure`). |
| `Sign` secnonce length / range (`k'_i == 0` or `k'_i >= n`) | Local `secnonce` | **Yes** (reflects whether nonce was already consumed or corrupted) | **State/liveness oracle:** If exposed to an untrusted coordinator/caller, reveals whether a pre-committed nonce handle has already been burned. |
| `Sign` key checks (`len(sk) != 32`, `d' == 0` or `d' >= n`, `IndividualPubkey(sk) != secnonce[64:97]`) | Local `sk`, `secnonce` | **Yes** (key-slot binding) | **Key-slot oracle:** Distinguishing key-mismatch from session-context failure leaks local signer configuration to remote callers. |
| `Sign` internal self-verification (`PartialSigVerify` returns `False`) | Local `sk`, `secnonce`, `session_ctx`, computed `psig` | **Yes** (only fails under hardware fault, memory corruption, or buggy implementation) | **Fault-injection oracle:** Distinguishing self-verify failure from input rejection aids active glitching attacks against conditional negations (`has_even_y(R)` / `has_even_y(Q)`). |
| `PartialSigVerify` / `PartialSigAggIntermediate` / `PartialSigAgg` | Public `psig`, `pubnonce`, `pk`, `session_ctx` | **No** | Standard identifiable-abort telemetry; no secret-key leakage, though subgroup-internal blame must not leak hidden tree structure to parent nodes. |

- **[Algebraic observation]:** Because an adversary does not control `sk` or `secnonce` directly in normal operation, NestedMuSig2's failure conditions do **not** create a chosen-ciphertext-style key-recovery oracle. However, forwarding fine-grained exception types or path-level blame indices `d` across trust or subgroup boundaries creates concrete **state-tracking, fault-assistance, and subtree-depth leakage** channels.
- **Design guidance:** Keep detailed blame objects (`level`, `participant`, `contrib`) local to the relevant subgroup for identifiable aborts, and collapse external wire/RPC failure responses across trust or subgroup boundaries to uniform error codes.

### 5.2 Constant-Time Operations and Secret-Memory Lifecycle (Review Comments 12 & 13)

- **[Proven result] Side-channel exposure of Schnorr/MuSig2 nonces:** In `NonceGen` ($k_1 \cdot G$, $k_2 \cdot G$, `sk XOR hash`) and `Sign` ($k_i = n - k'_i$, $d = g \cdot g_{\text{acc}} \cdot d'$, $s = k_1 + \check{b} k_2 + \check{c} d \bmod n$), timing or cache/branch side channels leaking even a small number of bits of the secret nonce scalars across repeated sessions enable lattice / Hidden Number Problem secret-key recovery (well-established class of attacks against non-constant-time ECDSA/Schnorr signers).
- **[Algebraic observation] Consumption-before-failure & managed runtimes:**
  - In `c0a867d`'s `reference.py:409-414`, `get_session_values` executes *before* `secnonce[:64]` is zeroed — violating the BIP's own `MUST` (`bip-nested-musig2.mediawiki:347, 602`). A malformed `SessionContext` from an untrusted aggregator leaves `secnonce` intact and allows a retry to reuse the same nonce scalars (addressed in Stage C2 with regression tests).
  - Clarifying **"consumed"** as *"already passed to any invocation of `Sign`, regardless of whether that invocation succeeds or fails"* eliminates ambiguity in Security Considerations:862.
  - Even in runtimes where deterministic physical memory zeroing is not guaranteed by the compiler/GC, **API-level linear/affine ownership** (moving/invalidating the secret-nonce handle before any fallible step) prevents accidental reuse at the protocol layer.
- **Specification policy (isolated for author review):**
  - Stage A6 (`nms2-a6-rfc2119-rfc8174-keywords`) introduces RFC 2119 / RFC 8174 terminology and normalizes lowercase normative prose without upgrading existing `SHOULD` requirements.
  - Stage A6b (`nms2-a6b-sidechannel-memory-must`) isolates Edil's proposed `SHOULD` → `MUST` strengthenings for production constant-time scalar arithmetic (line 855) and non-reusable consumed-nonce ownership (line 862) so the author and reviewers can evaluate them independently.

---

## 6. Summary of Outstanding Proof Obligations

| # | Obligation | Current Status | Blocking Interop? |
|---|---|---|---|
| O1 | Exact closed-form Theorem 2 AGM+ROM bound as a function of $(D, q_{\text{agg}}, q_{\text{non}}, q_{\text{sig}}, q_s, u)$ from ePrint 2026/223 | Cited qualitatively ("singly exponential in $D$"); PDF unavailable over automated fetch | No (spec should keep "small $D$" / highlight $D \le 2$ rather than uncalibrated $D \le 4$) |
| O2 | Formal recursive proof of BIP327's MuSig2\* coefficient-one optimization at nesting depths $D \ge 2$ under mandatory `KeySort` | Proven only for $D = 1$ (ePrint 2020/1261); no attack known at $D \ge 2$ | No (must remain explicitly caveated in Security Considerations) |
| O3 | Formal AGM+ROM proof covering 32-byte X-only `xbytes(Q)` input to `AggNonceCoeffHash` (2-to-1 collision on $\{Q, -Q\}$) | Paper proves group-element input; no attack known due to 33-byte parent `KeyAgg` binding | No (already listed in Security Considerations:666) |
| O4 | Formal analysis of root-only BIP327 `ApplyTweak` composition with NestedMuSig2 at $D \ge 2$ | Already acknowledged as an extension in Security Considerations:786 | No (verified algebraically and by upstream BIP327 root-interop tests) |
| O5 | Standardized nested descriptor / PSBT encoding for long-term wallet recovery & dependency-version pinning | Explicitly out of scope of this BIP (BIP390 currently forbids nested `musig()`) | No (operational follow-up BIP) |
