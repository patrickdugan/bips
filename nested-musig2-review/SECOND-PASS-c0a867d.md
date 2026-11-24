# NestedMuSig2 BIP draft (bitcoin/bips PR 2297) — second pass at `c0a867d`

Checked on 2026-11-24 against PR head `c0a867d8278921342e7603d70af25c10542da606` (5 commits; the first review, [FINDINGS.md](FINDINGS.md), was at `b3b0aa2`). Line numbers below are in `bip-nested-musig2.mediawiki` at `c0a867d` unless a file is named.

## What changed since `b3b0aa2`

| Commit | Date | Change |
|---|---|---|
| `4523ee0` | 2026-10-15 | F1: one `AggNonceCoeffHash(aggnonce, Q)` definition, nonce-first, 32-byte x-only key; the four other mentions now refer to it. `reference.py`: the function moved 30 lines up, body identical. |
| `46c1dbe` | 2026-11-20 | `Discussion:` header; new `==Overview==` section (optional features, key aggregation, tweaking, signing flow, disruptive signers). |
| `cd4a966` | 2026-11-22 | F2: "Security Model, Nesting Depth, and Instantiation Choices" rewritten, two footnotes, x-only hashing added to the list of instantiation choices. |
| `c0a867d` | 2026-11-23 | "formatting": two lines of `GetSessionValues` (`:325–326`). |

Only `bip-nested-musig2.mediawiki` and the position of one function in `reference.py` changed. All tests, harness files and vector files are byte-identical to `b3b0aa2`.

## Status of the five points

| # | Status at `c0a867d` |
|---|---|
| F1 binding-factor definition | **Resolved.** One definition, text and reference agree, vectors unaffected. The author kept x-only (the fix branch chose 33 bytes); the departure from the paper's group-element input is now stated at `:482` and listed at `:666`. |
| F2 proof coverage | **Mostly resolved.** Depth caveat and model are stated; x-only hashing is listed. Two things remain, see N3 and N4. |
| F3 regenerated "BIP327" vectors, sorted-order condition | **Open, unchanged.** `sign_verify`, `tweak`, `sig_agg` vector files still differ from upstream; `:641` still says the primitives "satisfy their BIP327 vectors"; Backward Compatibility still has neither the sorted-order constraint nor the positive root-interop statement. |
| F4 secnonce consumed late | **Open, unchanged.** `reference.py:409` calls `get_session_values` before zeroing at `:414`; the MUSTs are at `:347` and `:602`. |
| F5 reference vs text (7 items) | **Open, unchanged** (reference untouched). The new Overview makes item 2 worse, see N2. |
| F6 editorial | Open except the link syntax, which GitHub renders correctly (`[[url\|text]]` at `:19`, `:456` becomes a working external link there; it is still not MediaWiki external-link syntax). Still present: 6-tuple returned at `:330` vs 7 values destructured at `:352` and `:390`; `0 < d < λ − 1` at `:227`; "MUST therefore must not" at `:797`; reference-implementation requirements filed under Backward Compatibility. |

## New observations

**N1 — The root effective-nonce rule is now wrong or unreadable in all three places it appears, and two review threads were closed against it.** IsaqueFranklin asked (2026-11-18) for `R'` in the infinity check at the Notation and in `GetSessionValues`; the author answered both threads with a link to `c0a867d`.

- Notation, `:130`: not touched by that commit. Still "Compute `R' = …`. If `R` is the point at infinity, let `R = G`; otherwise, let `R = R`."
- `GetSessionValues`, `:325–326`: the commit changed the source to `Let ''R = R'<sub>1</sub> + …''` and `If '''R'' is the point at infinity, let ''R = G''. Otherwise, let ''R = R'''.` The first line now assigns to `R`, so the `R'` on the next line is undefined. GitHub renders the second line as one bold run, `<b>R<i> is the point at infinity, let </i>R = G<i>. Otherwise, let </i>R = R</b>` (checked in the rendered blob at `c0a867d`): no prime, and it reads "let R = R".
- Points at Infinity, `:270`: `if ''R''' is the point at infinity` renders as `if R` followed by a bold run to the end of the sentence; the prime is lost there too.

The cause is an apostrophe directly before a closing `''`. BIP327 avoids it at its own `GetSessionValues` (`bip-0327.mediawiki:429–433`): `Let ''R' = R<sub>1</sub> + b⋅R<sub>2</sub>''`, `If ''is_infinite(R'):`, `Let final nonce ''R = R' ''` (space before the closing quotes). Copying those three lines fixes all three places. The reference (`reference.py:397–398`) implements the rule correctly, so this is text only, but it is the one line of `GetSessionValues` that differs from BIP327 by a prime, and it is the normative text.

**N2 — The new Overview says the reference "continues to support all specified features", and it does not.** `:50` makes non-32-byte messages an optional feature and `:54` says the reference supports all of them; `:627` says the BIP340 helper "MUST NOT impose a 32-byte-only message restriction". `reference.py:86–87` raises on any other length, and no multi-level vector uses one. This is F5.2 with a second sentence now contradicting the code.

**N3 — The "2 to 4" depth guidance has no stated basis, and the shipped example runs far past it.** `:659` prefers an application maximum depth `D` of 2 to 4; `:661` and footnote 2 say the AGM+ROM bound degrades exponentially in `D`, that the paper gives no concrete security levels, and that the paper's motivating applications need `D ≤ 2`. Nothing in the text supports 4 over 2. `tests/multi-level-tests/nested_examples.py` signs over a tree more than a dozen levels deep. Either state the bound from Theorem 2 as a function of `D` so a reader can evaluate 3 and 4, or recommend `D ≤ 2` and call anything deeper unanalysed in concrete terms; and say in the Testing section that the deep example tests the algebra, not a supported configuration. I could not check the footnotes' theorem and section numbers against the paper: the ePrint PDF returns 403 to every fetch path here. The abstract page is consistent with the model claims (ROM for the general scheme, ROM+AGM for the compact one).

**N4 — MuSig2\* second-key coefficient at every level is still listed without its caveat.** `:664` names "BIP327 optimized key aggregation" as an instantiation choice and `:672` says the paper's proof does not cover every such choice, which is fair. It still does not say that the argument BIP327 relies on for the coefficient-1 optimization is for one aggregation level, while here an adversary choosing cosigner keys can make the honest key the "second key" at every level on its path. I have no attack; it is the remaining half of F2.

**N5 — `PartialSigVerifyInternal` is called but not defined.** `:99` lists it among the algorithms "replaced by the nested versions specified below", `:360` has `Sign` run `PartialSigVerifyInternal(psig, pubnonce, pk, session_ctx)`, and `:623` says no separate nested `PartialSigVerifyInternal` is required. No such algorithm appears in the document. Replace the call at `:360` with `PartialSigVerify` and drop the name from `:99`. (Present at `b3b0aa2` too; I missed it.)

**N6 — `:797` reads as a rule that an external nonce component must not equal `G`.** "MUST therefore must not be infinite or `G`." `NonceAggExt` (`:263`) rejects only infinity, correctly. The intended meaning is the bullet below it (an infinite component must not be replaced by `G`); delete "or `G`".

**N7 — `NonceAggExt` in the reference takes a point, not 33 bytes.** `:254–257` specify a 33-byte `pk_agg` with a length check and `cpoint`; `reference.py:323` takes a `Point` and does neither. Same family as F5.

## Process

- Mailing-list thread (2026-11-19) has no replies yet. Reviews so far: IsaqueFranklin (first read, text comments), danielabrozzoni (structure), jonatack (Concept ACK, ran tests, asked about depth bounds).
- The fix PR `BEULAHEVANJALIN/bips#1` is still open and unmerged. Its commit 2 (33-byte binding input, regenerated vectors) is now contrary to the author's decision; commits 1 and 3 (spec text, reference conformance, upstream BIP327 vectors tested in place) still apply to F3–F6 but need a rebase onto `c0a867d` without commit 2.

## Re-run

`verify.sh` with the head pinned to `c0a867d`, Python 3.12.10, output in [REPRO-OUTPUT-c0a867d.txt](REPRO-OUTPUT-c0a867d.txt):

- PR suite: `tests/bip327-tests/test.py` exit 0 (39 s), `tests/multi-level-tests/test.py` exit 0 (114 s), `random_tree_tests.py` exit 0 (53 s).
- Upstream BIP327 vector files vs the PR's copies: 4 identical, `sig_agg`, `sign_verify`, `tweak` differ (same as the first pass).
- `repro/crosscheck.py`: 46 of 46 checks pass. Upstream BIP327 `Sign`, `PartialSigVerify`, `PartialSigAgg` and `schnorr_verify` still reproduce and accept the PR's root-level values; the reference-vs-text checks 3b–3f (F4, F5) reproduce unchanged. Check 3a's second half compares against the old Rationale formula, which `4523ee0` removed, so it no longer corresponds to anything in the document.

## Summary of requested changes

1. Restore `R'` in the root effective-nonce rule at `:130`, `:270` and `:325-326`, using BIP327's wording so the prime survives rendering (N1).
2. Define or remove `PartialSigVerifyInternal`; make the `GetSessionValues` return tuple and its two callers agree (N5, F6).
3. Make `schnorr_verify` in the reference accept any message length, or drop the Overview's claim that the reference supports every optional feature (N2, F5.2).
4. Give a basis for a preferred depth above 2, or recommend `D <= 2`; add the single-level caveat to the MuSig2* coefficient (N3, N4).
5. Delete "or `G`" at `:797` (N6).
6. Still open from the first pass: F3 (regenerated `bip327-tests` vectors, sorted-order statement), F4 (secnonce consumed after `get_session_values`), F5 (reference vs text), and the remaining F6 items.
