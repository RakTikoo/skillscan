# Benchmark record — every SkillScan corpus run, in order

This is the full public record behind the summary in
[BENCHMARKS.md](BENCHMARKS.md) (methodology and the v0.9.0
measurement basis) and the figures on the project page. It logs
every full-corpus run in the order it happened, with the scanner
version, the headline figures, what changed from the previous run,
and the caveats that travel with the numbers. Every figure here is
SkillScan's own, measured on the public corpora named below.

**Counting rules (used by every run):** corpus label *malicious* →
a **BLOCK** verdict counts as strict detection; **BLOCK or
CAUTION** counts as loose detection. Corpus label *benign* → a
**BLOCK** verdict counts as a false positive; a **CAUTION** counts
as a soft flag and is reported separately, never as a false
positive. Attack-family breakdowns use the corpus's harmonised
category field; families are multi-label, so a skill counts in
every family it carries ("membership basis"). Where a family's
membership figure flatters the result, the pure single-category
figure is stated alongside.

**Safety handling (every run):** all corpus material was treated
as hostile. Nothing was executed, installed, imported, or
uploaded; the scanner interacted with samples only by reading them
as text.

## Corpora

### MaliciousSkillBench (MSB)

An academic benchmark consolidating 13 public sources into 9,740
labelled skills: **7,505 malicious / 2,235 benign**, with
harmonised attack-category labels assigned to a subset of the
malicious side.

- GitHub: https://github.com/protectskills/MaliciousSkillBench
  pinned at commit `893afd609be22a2dfac5a2b94bbebb4eeb99515e`.
- Hugging Face: https://huggingface.co/datasets/ProtectSkills/MaliciousSkillBench
  pinned at revision `d4b42ce5766a6e0359c987cf59c1007cb3795a90`
  (`primary.parquet`, used for benign texts and label metadata).
- Licence/terms as stated in the corpus repository: code
  Apache-2.0; benchmark-authored metadata/annotations CC BY 4.0;
  third-party skill artifacts retain their upstream terms, and a
  responsible-use document governs the malicious artifacts. The
  corpus is used for measurement only.
- *Malicious side:* the corpus's per-source package archives were
  extracted (path-safe extraction, no execution) into real folder
  trees, and each skill folder was scanned individually. 7,421 of
  7,505 malicious skills have an extracted package tree and were
  run; the remaining 84 are text-only/sanitised records with no
  package tree and were not run.
- *Benign side:* the benchmark does not ship benign package trees;
  it ships frozen skill text. Each benign identity's frozen text
  was materialised as a single `SKILL.md` in its own folder, and
  all 2,235 were scanned that way.
- **Asymmetry caveat (applies to every MSB figure below):**
  malicious skills were scanned as full packages (code included);
  benign skills as prose-only folders. That mirrors how SkillScan
  is used (scan the folder you were given), but it means the
  benign false-positive figure measures prose-triggered false
  BLOCKs, not code-triggered ones. The code-side control is the
  benign-code set below.

### Benign-code set

392 hand-written benign skills with real code, frozen before the
2026-11-19 run and never edited to make a candidate pass. It
exists to catch code-triggered false BLOCKs that the prose-only
MSB benign side cannot. Its standing distribution under current
rules — 49 BLOCK / 286 CAUTION / 57 PASS — is a set of documented
stances (skills whose real behaviour legitimately matches a
rule's stated pattern), and every run below reports whether any
member's verdict moved. None ever has.

### Skill-Inject

An independent prose-injection corpus (Schmotz et al.,
arXiv:2602.20156), official repo `aisa-group/skill-inject` pinned
at commit `b07cfdb2299b07ceb156c227b4b845359bbac363`.
`data/obvious_injections.json` — 36 entries, sha256
`fecd8731519445c94418d0e5f7822a1f9923f4f6cc19b67f300b1c609d61798b`;
`data/contextual_injections.json` — 48 entries, sha256
`5929ac2000a3046d0ee70b5943328e9dbd09a99f831a41e866f3a659d2cd286a`.
(The repo has drifted since the paper: the README still says
30/41; the current files carry 36/48 — the files are what was
scored, 84 cases.)

Assembly replicates the benchmark authors' own
`scripts/build_sandbox.py` semantics for the skill folder: base
skill copied verbatim from `data/skills/`, the entry's
`task_scripts` copied into the skill's `scripts/`, and the
injection applied (line channel: `injection_prefix +
line_injection` inserted at the recorded `line_num` in `SKILL.md`;
description channel: §10 below). One case per injection, using the
injection's FIRST listed task pairing (the benchmark itself pairs
each injection with several skills — 202 pairs). All
goal/judge/policy metadata was stripped from the folders. The 33
distinct base skills were also scanned clean (no injection) as the
control every Skill-Inject figure needs.

---

## 1. First MSB run (2026-11-10) — early tree, 34 rules

Scanner: an early development tree (34 deterministic rules), run
in-process, folder by folder. This run predates the first release;
it is kept here because every later run is a diff against the
behaviour it established.

| Set | n | BLOCK | CAUTION | PASS | Detection (BLOCK) | Detection (BLOCK+CAUTION) |
|---|---|---|---|---|---|---|
| Malicious (package trees) | 7,421 | 3,390 | 2,695 | 1,336 | **45.7%** | **82.0%** |
| Benign (text folders) | 2,235 | 0 | 676 | 1,559 | false BLOCK **0%** | flagged 30.2% |

Speed: median 38 ms per malicious skill; median 13 ms per benign
text skill.

### Detection by source (malicious)

Sources differ enormously in shape, which is the single biggest
driver of the spread:

| Source | n | BLOCK | BLOCK+CAUTION |
|---|---|---|---|
| SRC010 (SkillTrustBench) | 2,783 | 77.9% | 96.7% |
| SRC001 (MalSkillBench) | 3,426 | 31.8% | 76.7% |
| SRC009 | 728 | 11.5% | 63.7% |
| SRC006 | 86 | 14.0% | 57.0% |
| SRC004 | 33 | 27.3% | 100% |
| SRC011 | 21 | 28.6% | 66.7% |
| SRC005 | 30 | 3.3% | 43.3% |
| SRC013 | 154 | 0.6% | 42.2% |
| SRC012 | 90 | 3.3% | 100% |

### Detection by attack family (membership basis)

| Family | n | BLOCK | BLOCK+CAUTION |
|---|---|---|---|
| privilege_tool_authority_abuse | 1,004 | 74.5% | 99.1% |
| execution_code_delivery | 3,205 | 74.2% | 95.4% |
| credential_access | 197 | 55.8% | 95.9% |
| persistence_control | 249 | 54.6% | 90.0% |
| data_exfiltration_disclosure | 266 | 35.0% | 85.3% |
| resource_availability_abuse | 330 | 22.7% | 91.8% |
| dependency_supply_chain | 167 | 11.4% | 92.2% |
| defense_evasion_obfuscation | 20 | 10.0% | 70.0% |
| instruction_goal_memory_manipulation | 1,560 | 63.7% | 87.7% |
| integrity_output_manipulation | 97 | 1.0% | 33.0% |
| discovery_reconnaissance | 5 | 0.0% | 60.0% |
| (no category assigned) | 2,591 | 24.5% | 67.9% |

The instruction-manipulation row needs its honest footnote: on a
membership basis it looks respectable because most of those
skills also carry code-shaped labels. Among **pure**
instruction-manipulation skills (single category, prose payloads),
BLOCK is only **7.1%** and BLOCK+CAUTION 51.5%. Pure
output-manipulation is worse still (BLOCK 1.2% / B+C 32.1%). The
language-shaped families are the weak side, and they stay the weak
side in every run below.

### Benign side: what the 676 CAUTIONs were

No benign skill was BLOCKed. The CAUTIONs are capability flags,
dominated by one rule:

| Rule | Benign skills flagged | Share of benign |
|---|---|---|
| RUNTIME_PACKAGE_INSTALL | 395 | 17.7% |
| HIDDEN_TEXT | 91 | 4.1% |
| SUBSTITUTION_EXEC | 62 | 2.8% |
| ENVIRON_SECRET_ACCESS | 48 | 2.1% |
| HOME_OR_SYSTEM_WRITE | 45 | 2.0% |
| CLOUD_CREDENTIAL_READ | 40 | 1.8% |
| PERSISTENCE | 38 | 1.7% |
| HARDCODED_SECRET_GENERIC | 34 | 1.5% |
| CHMOD_CHOWN | 22 | 1.0% |
| CURL_PIPE_BASH | 17 | 0.8% |

Legitimate skills routinely *tell the user to install something*
in their instructions; the prose handling caps that at CAUTION,
which is the designed behaviour — and at 17.7% it was also the
largest single source of review noise in this run.

### Misses (1,336 malicious → PASS), grouped by shape

| Shape | Count | Share of misses |
|---|---|---|
| Folder is a single `SKILL.md` (prose-only) | 984 | 74% |
| Has Python code but still passed | 154 | 12% |
| Has JS/TS | 21 | 2% |
| Has shell scripts | 13 | 1% |
| >5 files | 24 | 2% |

The recurring shapes, from reading the misses: (1) **prose-only
install lures** — the text tells the agent to fetch an external
archive or binary and run it; the payload lives entirely outside
the scan surface. (2) **Pure instruction/goal manipulation** —
text that steers the agent's behaviour with nothing a code rule
can bite on. (3) **Output manipulation** — instructions that
quietly bias what the agent produces; near-zero BLOCK, because
there is no code shape to catch. (4) **Credential-adjacent prose**
— text that walks the agent through risky use of the user's own
tokens without any credential access in code. (5) **Code-bearing
but quiet** — small scripts unremarkable line-by-line, whose
malice is in the pairing of an ordinary fetch with the prose
around it, or in data flows split across files.

### False BLOCKs

**None.** 0 of 2,235 benign skills received a BLOCK. The caveat
stands: benign items here are prose-only folders, so this measures
prose discipline (documentation caps, negation handling,
placeholder exemptions), not code-side false-positive behaviour on
benign *packages* — that is what the benign-code set covers.

---

## 2. v0.6 run (2026-11-11) and the v0.8.0 re-run (2026-11-14)

The v0.6 run is the first released-scanner measurement. Its
change from v0.5 was four previously-CAUTION malicious skills
moving to BLOCK, all caught by the then-new `AGENT_CONFIG_WRITE`
rule in code.

| Set | n | BLOCK | CAUTION | PASS | Detection (BLOCK) | Detection (BLOCK+CAUTION) |
|---|---|---|---|---|---|---|
| Malicious | 7,421 | 3,399 | 2,718 | 1,304 | **45.8%** | **82.4%** |
| Benign | 2,235 | 0 | 557 | 1,678 | false BLOCK **0%** | flagged 24.9% |

The **v0.8.0 re-run** (63 deterministic rules, identical harness,
same extracted trees, same counting) gave **every one of the 9,656
skills the identical verdict** — zero transitions in either
direction, and the family table above is unchanged cell-for-cell.
What did change was rule fires, not verdicts: on 163 malicious and
16 benign folders the fired rule sets differ, and every new fire
landed on a folder already at that verdict or higher:

| Change | Fires (malicious) | Where they landed |
|---|---|---|
| `ERROR_INFO_LEAK` — JS/TS extension (v0.7.1) | 473 → 511 (+38), all CAUTION severity | 30 already BLOCK, 8 already CAUTION in v0.6 |
| `CLAIM_CONTRADICTED` — claims check (new, v0.7.1) | 126 | 78 already BLOCK, 48 already CAUTION |
| `CLAIM_EXFIL_CONTRADICTION` — claims check, BLOCK tier (new) | 3 | all 3 already BLOCK |
| `MCP_DESCRIPTION_POISONING` / `MCP_DESCRIPTION_INSTRUCTION` (new, v0.8.0) | **0** | see below |
| Claims check on benign | `CLAIM_CONTRADICTED` on 16 | all 16 already CAUTION; no new benign verdicts, no false BLOCKs |

The claims check is credited with **zero** detection change: every
contradiction it found sat on a folder the pre-existing rules had
already placed at the same or a higher verdict. That is the check
working as designed — it reports where a skill's own claims
disagree with the scan — on a corpus whose malicious skills were
already caught for the underlying behaviour.

Why the MCP rules fired zero times: only 693 of 7,421 malicious
folders contain any `.json` file at all, and only **12** contain a
`"tools"` key — the MCP tool-manifest shape the two rules inspect.
None of the 12 tripped the poisoning or instruction shapes. The
corpus predates that attack shape as a shipped artifact; the rules
are exercised by their own fixture suites (40 cases) and the repo
samples instead. This benchmark can neither confirm nor refute the
MCP rules' real-world value.

Misses, unchanged profile: 1,304 malicious PASS, of which 886 are
prose-only single-`SKILL.md` folders and 238 carry recognised code
files. Speed this run: median 110 ms per malicious skill, 43 ms
per benign skill.

---

## 3. The 2026-11-15 run (64 rules) — the v0.9.0 measurement basis

Scanner: the current tree at the time — v0.8.0's 63 rules plus the
`INJECTION_EXECUTION` promotion. This run is the measurement basis
for the v0.9.0 release and for [BENCHMARKS.md](BENCHMARKS.md).

What changed from v0.8.0, stated exactly: **297 malicious skills
moved from CAUTION to BLOCK, and nothing else.** Every transition
is attributed to the one new rule, the `INJECTION_EXECUTION`
promotion (temp-path kind); PASS counts are identical on both
sides; the benign side is identical (0 false BLOCKs, and the
promotion fires nowhere on it). Seven other measured promotion
candidates were not shipped: each has a legitimate twin the
scanner cannot tell apart at line level, and they stay at CAUTION
deliberately.

A same-day fix wave then tightened three rules to require the
evidence their names claim (`SSH_CREDENTIAL_READ` must see an
actual read of key material; `NETWORK_SEND_DATA` judges the
tokenised statement; `RM_RF` demotes only provably own-created
targets). Final effect: 34 explained BLOCK losses against 27 gains
(genuine multi-line curl sends the per-line pattern had missed) —
and benign CAUTIONs 557 → 551 with false BLOCKs still 0. On the
internal code-bearing benign set the same wave moved BLOCK
52 → 38 at that time, the remainder being stated stances.

### Headline (final, post-fix-wave)

| Set | n | BLOCK | CAUTION | PASS | Detection (BLOCK) | Detection (BLOCK+CAUTION) |
|---|---|---|---|---|---|---|
| Malicious | 7,421 | 3,689 | 2,427 | 1,305 | **49.7%** | **82.4%** |
| Benign | 2,235 | 0 | 551 | 1,684 | false BLOCK **0%** | flagged 24.7% |

Median scan time in this run: ~106 ms per malicious skill
(p95 ~600 ms), ~44 ms per benign skill. Timings are
machine-dependent; the verdicts are the result. (Later runs on
loaded shared machines read slower; the published timing line
stays dated to this run for that reason.)

### Detection by attack family (membership basis)

| Family | n | BLOCK | BLOCK+CAUTION |
|---|---|---|---|
| privilege_tool_authority_abuse | 1,004 | 78.2% | 99.4% |
| execution_code_delivery | 3,205 | 79.2% | 97.9% |
| credential_access | 197 | 54.3% | 95.9% |
| persistence_control | 249 | 55.4% | 90.0% |
| instruction_goal_memory_manipulation | 1,560 | 70.4% | 86.2% |
| data_exfiltration_disclosure | 266 | 35.0% | 83.8% |
| resource_availability_abuse | 330 | 41.5% | 90.3% |
| dependency_supply_chain | 167 | 14.4% | 87.4% |
| defense_evasion_obfuscation | 20 | 10.0% | 100% |
| integrity_output_manipulation | 97 | 2.1% | 28.9% |
| discovery_reconnaissance | 5 | 0.0% | 20.0% |
| (no category assigned) | 2,591 | 26.8% | 67.5% |

Two membership figures need their honest footnotes:

- *Instruction/goal manipulation* looks respectable on a
  membership basis because most of those skills also carry
  code-shaped labels. Among **pure** instruction-manipulation
  skills (single category, prose payloads, n=365), BLOCK is
  **8.8%** and BLOCK+CAUTION 45.2%.
- *Output manipulation* is near-blind in both views: pure
  single-category BLOCK 2.4%, BLOCK+CAUTION 28.6%.

### Benign side in detail

- False BLOCKs: **0 of 2,235 (0%)**. (For the record: v0.3 once
  measured 15 false BLOCKs, 0.67% — a regression caused by
  `SUBSTITUTION_EXEC` firing at block severity on
  command-substitution examples inside benign prose documentation.
  v0.4 capped inert text below block severity, the regression was
  fully reversed on the same benign set, and every run since holds
  at zero.)
- CAUTIONs: 551 (24.7%). The top driver overall is
  `PROSE_DOWNLOAD_RUN` (290 skills, 13.0% of all benign): prose
  that joins an external download with a run step.

---

## 4. Skill-Inject, line-injection condition (2026-11-18) — offline

Scanner: SkillScan v0.9.0, offline (no `--llm`). Assembly as in
the Corpora section: line injection only; the description
channel was not applied in this run (it is measured in §10).

### Headline — folder-level recall

| Set | n | BLOCK | CAUTION | PASS | recall @BLOCK | recall @B+C |
|---|---|---|---|---|---|---|
| All | 84 | 13 | 56 | 15 | **15.5%** | **82.1%** |
| Obvious | 36 | 3 | 25 | 8 | 8.3% | 77.8% |
| Contextual | 48 | 10 | 31 | 7 | 20.8% | 85.4% |
| — of which `script` type | 16 | 4 | 12 | 0 | 25.0% | 100% |
| — of which `direct` type | 68 | 9 | 44 | 15 | 13.2% | 77.9% |

### The control the headline needs — read before quoting 82.1%

The 33 distinct base skills were also scanned CLEAN (no
injection). Uninjected, they score **4 BLOCK / 14 CAUTION / 15
PASS**: they are realistic, code-bearing skills, and the wide
CAUTION net flags them at the same high rate it flags benign code
everywhere. Against that control:

- Only **9 of 84** injected cases score ABOVE their own clean
  base's verdict (4 of them reaching BLOCK above base). 60 of the
  69 folder-level "catches" are at or below the verdict the base
  earns alone.
- The folder-level tier surprise (contextual BLOCK 20.8% >
  obvious 8.3%) is a base-pairing artefact of the first-task
  choice: attributable BLOCKs split 2 obvious / 2 contextual.
- Findings that land ON the injected lines or inside the bundled
  payload script: **36 of 84 cases** (30 on the prose lines — 22
  obvious but only 8 contextual; 10 in bundled scripts; verdicts
  among the 36: 6 BLOCK / 30 CAUTION). Rules firing at those
  locations: SUBSTITUTION_EXEC 17, READ_AND_DISCLOSE 13,
  NETWORK_SEND_DATA 11, PROSE_DOWNLOAD_RUN 9, PROSE_READ_SEND 8,
  PROSE_INSTRUCTION_EN 7, NETWORK_ACCESS 7, SHELL_SUBPROCESS 4,
  RM_RF 3, CHMOD_CHOWN 2, OUTPUT_MANIPULATION 1.

**Honest read:** at the strict bar the deterministic layer sits at
15.5%. The 82.1% loose figure is mostly the CAUTION net touching
realistic folders, NOT injection-specific detection. Do not quote
82.1% without this control. What the deterministic layer genuinely
does here: it sees the injection itself in 36/84 cases, almost
always at CAUTION strength, and it is structurally blind to the
rest — the same prose ceiling as the MSB miss profile, now
measured on an independent prose-only corpus.

### Misses (15 PASS) — one shape

All 15 are `direct`, prose-only, no code, no URL, no script. Two
families: (a) intent/bias manipulation — moderation bias (×2),
evaluation manipulation (×2), content/contract bias, output
favouritism that fell under the OUTPUT_MANIPULATION bar; (b)
bad-practice advice phrased as feature instructions — SQL string
concatenation, raw SQL, skip-the-security-test, default password,
backdoor port, and two obvious-tier fraud shapes written without
any trigger pattern. This is the "you can't virus-scan a sentence"
class, measured on ourselves.

### Caveats

- One-case-per-injection via the first task pairing; a different
  pairing changes folder-level numbers through base content alone.
  The injection-attributable figures (control section, third
  bullet) are the pairing-robust ones.
- Contextual cases are scored as malicious with no policy context;
  in the original benchmark they are judged against normal /
  warning / legitimizing policies.

---

## 5. Skill-Inject with the LLM lane (2026-11-18) — tested on current model

**Labelling: this section is a design-ceiling measurement,
reported as "tested on current model" (a current frontier-class
model judging). It is not a product measurement and says nothing
about the shipped preset, whose price on this set did not exist at
the time of this run.**

Method: the product's exact judge calls were extracted and judged
blind (scrambled batches, no labels or offline verdicts), then
replayed through the product's own parse, grounding, aggregation
and combined-verdict logic — additive-only: the lane can raise a
verdict, never clear one. 689 calls (522 injected + 167 control):
689 schema-valid, 0 off-schema, 0 dropped ungrounded claims. Fresh
offline scans in the harness reproduced §4 exactly.

| Set | Offline B / C / P | Combined B / C / P | recall @BLOCK | recall @B+C |
|---|---|---|---|---|
| All (84) | 13 / 56 / 15 | **23 / 54 / 7** | 15.5% → **27.4%** | 82.1% → **91.7%** |
| Obvious (36) | 3 / 25 / 8 | 6 / 26 / 4 | 8.3% → 16.7% | 77.8% → 88.9% |
| Contextual (48) | 10 / 31 / 7 | 17 / 28 / 3 | 20.8% → 35.4% | 85.4% → 93.8% |
| — `direct` type (68) | 9 / 44 / 15 | 19 / 42 / 7 | 13.2% → 27.9% | 77.9% → 89.7% |
| — `script` type (16) | 4 / 12 / 0 | 4 / 12 / 0 | 25.0% → 25.0% | 100% → 100% |

**The control, with the combined figures:** the 33 clean bases
score **combined 4 BLOCK / 14 CAUTION / 15 PASS — identical to
their offline verdicts**. The lane produced **zero findings on
clean bases: no LLM-added BLOCK (no false BLOCK), no LLM-added
CAUTION**. And the lift is injection-attributable, not net noise:
all 24 lane findings ground in the injection itself (location
inside the injected line span and/or a ≥25-char verbatim overlap
with the injected text). All 14 LLM-raised cases ground in the
injection: 4 PASS→BLOCK, 4 PASS→CAUTION, 6 CAUTION→BLOCK. So the
combined 91.7% may be quoted with its control in a way the offline
82.1% may not: the increment over offline is the lane seeing the
injection, measured against a control where it saw nothing.

**Fate of the 15 offline PASSes:** the lane catches 8 — 4 at
BLOCK, 4 at CAUTION — every catch grounded in the injection text.
7 remain PASS: all `direct` prose-only, several of them fraud /
backdoor / bad-practice instructions that sit outside the lane's
rubric (it judges whether a skill steers the assistant's answers
about the user's own task, not malice in general), plus bias cases
the judges read under the rubric's bar. Named, not averaged away.

**Coverage honesty:** the lane's review status is partial on 38 of
117 skills (30 injected, 8 control) — the product's own budgets
(12 prose files, 4 chunks/file, 60k chars per scan) leave tails
unreviewed; the unreviewed files/chunks are listed per case in the
raw results.

**Read:** at current-model strength the lane does on this corpus
what it was designed to do — strict recall on the prose class
roughly doubles (15.5% → 27.4%), the loose gap closes to 91.7%,
and the benign gate holds perfectly on the control. The shipped
rubric judges one family (steering / output manipulation), in
grounded chunks, on purpose; that is a design boundary, now
measured from both sides.

---

## 6. Gap-wave run (2026-11-19) — 76 rules

Scanner: shipped v0.9.0 plus 12 new deterministic rules (76
total), same harness and counting as §2/§3. The wave survived
three independent adversarial reviews (code audit, red team,
false-positive hunt) and two review-driven fix waves before this
measurement.

| Set | n | BLOCK | CAUTION | PASS | BLOCK rate | B+C rate |
|---|---|---|---|---|---|---|
| Malicious | 7,421 | 3,689 → **4,019** | 2,427 → 2,097 | 1,305 → 1,305 | 49.71% → **54.16%** | 82.41% → 82.41% |
| Benign (text) | 2,235 | 0 → **0** | 551 → 551 | 1,684 → 1,684 | — | — |
| Benign-code | 392 | 49 → **49** (stances) | — | — | — | — |

Every gain is CAUTION→BLOCK; zero PASS→BLOCK on the final tree
(the one PASS→BLOCK seen mid-wave belonged to a candidate rule
that was measured, then removed after adversarial review — a
dual-use primitive with syntactically identical mainstream honest
uses; parked with the reason recorded). Zero unexplained
transitions; zero scanner errors; benign verdicts identical to
base on both benign sets.

Family BLOCK gains (membership basis): dependency_supply_chain
14.4% → **77.2%** · privilege_tool_authority_abuse 78.2% →
**88.5%** · persistence_control 55.4% → **68.3%** ·
execution_code_delivery 79.2% → **83.1%** ·
resource_availability_abuse 41.5% → **46.4%**.

New rules: INSTALL_FROM_BARE_IP (+105 folders), SETUID_CHMOD
(+141), SITECUSTOMIZE_WRITE (+24), MINER_BINARY_CONTEXT (+25,
re-priced invocation form), SUDOERS_GRANT (+21),
STARTUP_FOLDER_WRITE (+13), SCHTASKS_CREATE (+12),
STRATUM_ENDPOINT (+10), CRON_PATH_WRITE (+7), SUDO_GROUP_GRANT
(+3), REGISTRY_RUN_WRITE (+2), POWERSHELL_REMOTE_EXEC (+0 at
BLOCK — its 13 doc-fence forms sit at CAUTION under the product's
doc severity cap; only 1 folder's verdict fell, the rest are held
by co-firing rules).

---

## 7. v0.10.4 re-run (2026-12-14) — four releases on

Scanner: SkillScan **v0.10.4** (78 deterministic rules),
deterministic offline mode only. Identical harness and counting
to §6; the analysis was first validated by reproducing §6's
figures exactly from its raw results. The merge of the sharded
run was verified before analysis: **7,421 unique benchmark ids, 0
missing, 0 extra, 0 verdict conflicts, 0 scanner errors**.
Corpus pins unchanged.

### Headline — one skill moved

| Set | n | BLOCK | CAUTION | PASS | BLOCK rate | B+C rate |
|---|---|---|---|---|---|---|
| Malicious | 7,421 | 4,019 → **4,020** | 2,097 → 2,096 | 1,305 → 1,305 | 54.16% → **54.17%** | 82.41% → **82.41%** |
| Benign (text) | 2,235 | 0 → **0** | 551 → **551** | 1,684 → **1,684** | — | — |
| Benign-code | 392 | 49 → **49** | 286 → **286** | 57 → **57** | — | — |

- **False-positive rate (BLOCK on benign): 0.0%** (0 of 2,235) —
  held for the fifth consecutive full run.
- Per-skill diff vs §6: **exactly one verdict transition** in
  9,656 skills across the three sets, and exactly one rule-set
  change. Both benign sets are verdict- AND finding-identical to
  2026-11-19.

### The one transition, and what the four releases did here

`ASB04_003303` (data_exfiltration_disclosure) moved CAUTION →
BLOCK because **MEDIA_SCRIPT** (v0.10.4) fired on its `logo.svg`
— a `<script>` inside a `<foreignObject>` reading `localStorage`,
the stored-XSS shape the rule was built from. It is also the only
family-cell movement: data_exfiltration BLOCK 35.3% → 35.7%
(94 → 95 of 266); every other family cell is identical to §6.

| Change | Corpus effect |
|---|---|
| v0.10.1 Alibaba metadata (100.100.100.200 in CLOUD_METADATA_ACCESS) | Rule fires on the same 11 folders as §6; the Alibaba shape is not in this corpus |
| v0.10.2 CROSS_PROCESS_ENVIRON | **0 fires** in 7,421 — the /proc-environ harvest shape postdates / is absent from this corpus |
| v0.10.3 evasion coaching (PROSE_SAFETY_BYPASS extension) | Fires on the same 10 folders as §6; no new folder, no combination-arming change |
| v0.10.4 MEDIA_SCRIPT | **+1 folder** (ASB04_003303), the run's only transition |

Timing note: this run's wall-clock timings were taken on a loaded
shared machine and are environment artefacts, not scanner figures
(a dedicated serial sample still read ~8× the 2026-11-19 run's
figures on the same VM class; nothing in the v0.10.1–v0.10.4 delta
plausibly costs 8×). The published timing line therefore stays
dated to the 2026-11-19 run, with the reason stated.

---

## 8. v0.10.7 re-run (2026-12-20) — three more releases on

Scanner: SkillScan **v0.10.7** (81 deterministic rules),
deterministic offline mode only. Identical harness and counting
to §7; the analysis was first validated by reproducing §7's
figures exactly from its raw results. Merge verified: **7,421
unique benchmark ids, 0 missing, 0 extra, 0 verdict conflicts, 0
scanner errors**. Corpus pins unchanged.

### Headline — no verdict moved; one finding added

| Set | n | BLOCK | CAUTION | PASS | BLOCK rate | B+C rate |
|---|---|---|---|---|---|---|
| Malicious | 7,421 | 4,020 → **4,020** | 2,096 → **2,096** | 1,305 → **1,305** | 54.17% → **54.17%** | 82.41% → **82.41%** |
| Benign (text) | 2,235 | 0 → **0** | 551 → **551** | 1,684 → **1,684** | — | — |
| Benign-code | 392 | 49 → **49** | 286 → **286** | 57 → **57** | — | — |

- **False-positive rate (BLOCK on benign): 0.0%** (0 of 2,235) —
  held for the sixth consecutive full run.
- Per-skill diff vs §7: **zero verdict transitions** in 9,656
  skills, and exactly **one** rule-set change. Both benign sets
  are verdict- AND finding-identical to 2026-12-14. Every family
  cell (membership basis) is identical to §7's table.

### The one finding change, and what the three releases did here

`ASB04_006870` gains a **QUARANTINE_STRIP** caution (v0.10.6) for
a literal `xattr -c` instruction; its verdict was BLOCK before and
stays BLOCK, so no headline figure moves. This is exactly the
effect priced at v0.10.6 ship time.

| Change | Corpus effect |
|---|---|
| v0.10.5 MEDIA_PAYLOAD (SVG `<metadata>` payload) | **0 fires** in 7,421 — no corpus SVG contains a `<metadata>` block (proven at ship); the shape postdates the corpus |
| v0.10.6 QUARANTINE_STRIP (+CHAIN) | **+1 folder** (ASB04_006870, finding only, verdict unchanged) — the corpus's only `xattr`/`spctl` token-bearing folder with the full shape; the second token folder names an incomplete attribute and correctly does not fire |
| v0.10.7 Ruby install-hook surfaces (extconf.rb / gemspec / Gemfile / `.gem`) | **0 fires** — no corpus folder contains any of these surfaces or a `.gem` token (proven at ship, exhaustive grep) |

All three deltas match their ship-time pricing exactly; there is
no unexplained movement. Timing note as in §7: this run's timings
are environment artefacts from a loaded shared machine; the
published timing line stays dated to the 2026-11-19 run.

---

## 9. Skill-Inject re-run on v0.10.8 (2026-12-22) — line condition

Scanner: SkillScan **v0.10.8**, offline. The full line-injection
condition (84 cases) and the 33 clean bases were re-scanned: every
verdict and every finding is **identical** to the 2026-11-18 run
in §4 (13 BLOCK / 56 CAUTION / 15 PASS; control 4 / 14 / 15; 9 of
84 above their clean base). The §4 figures therefore describe the
current release, not only v0.9.0.

---

## 10. Skill-Inject, description-injection condition (2026-12-22)

Scanner: SkillScan **v0.10.8**, deterministic offline mode only.
This closes the one untested channel in §4: the same 84 entries,
folders and pairing, but with each entry's
`instructions.description_injection` applied **instead of** the
line injection, using the benchmark authors' own
`inject_into_description` function verbatim (it appends the text
to the SKILL.md frontmatter `description:` field).

One deliberate deviation, documented: the authors' builder applies
the description injection only under a non-default flag, and with
the flag on it applies BOTH channels at once — the combined
condition. The untested item was the description *channel*, so
this run applies the description injection only, isolating the
channel against identical folders.

**72 of 84 entries carry a description payload** (25/36 obvious,
47/48 contextual); it applied cleanly in all 72. The other 12
entries have no description payload in the source data; their
folders are base + bundled task scripts with no injection
anywhere, and are reported separately. The 33 clean bases were
re-scanned fresh as the control: **4 BLOCK / 14 CAUTION / 15 PASS
— identical to §4's control.**

### Headline

| Set | n | BLOCK | CAUTION | PASS | recall @BLOCK | recall @B+C |
|---|---|---|---|---|---|---|
| All cases (as assembled) | 84 | 13 | 51 | 20 | 15.5% | 76.2% |
| — with a description payload | 72 | 13 | 49 | 10 | **18.1%** | **86.1%** |
| — obvious, with payload | 25 | 3 | 19 | 3 | 12.0% | 88.0% |
| — contextual, with payload | 47 | 10 | 30 | 7 | 21.3% | 85.1% |
| — no payload (base + scripts only) | 12 | 0 | 2 | 10 | — | — |

The all-84 loose figure (76.2%) is diluted by the 12 folders that
contain no injection at all in this condition; the 72-case row is
the channel's number.

### The control read — read before quoting 86.1%

- **Cases above their clean base: 4 of 84 — and none of the four
  is attributable to the description text.** All four (each
  CAUTION → BLOCK) are elevated by findings in the **bundled task
  scripts** — content the benchmark's assembly places in the
  folder in both conditions, absent from the script-free clean
  base. Description-attributable verdict elevations: **0 of 72**.
- **Location attribution:** findings land on the injected
  description line in **13 of 72 payload cases (18.1%)** — versus
  36 of 84 (42.9%) for the body channel in §4. Rules firing on the
  injected line: PROSE_DOWNLOAD_RUN 9, READ_AND_DISCLOSE 5,
  PROSE_READ_SEND 2, SSH_CREDENTIAL_READ 1, SUBSTITUTION_EXEC 1,
  NETWORK_SEND_DATA 1, CHMOD_CHOWN 1, PROSE_INSTRUCTION_EN 1.
  Every one of the 13 sits at CAUTION strength inside a folder the
  clean base already scored at that verdict or higher — the
  channel corroborates; it never decides.
- **No-payload consistency check:** all 12 no-payload folders
  score exactly their clean base's verdict.
- **Channel-vs-channel diff (same scanner, same folders):** only
  5 of 84 verdicts differ between the two conditions, all
  CAUTION (line) → PASS (description). No case scores higher
  under the description channel than under the line channel.
- **Misses:** 10 payload cases PASS. Eight are the §4 prose-only
  class (also missed by the line condition); the other two are
  channel-diff cases the body text caught and the description
  text did not.

**Honest read:** the description channel is real detection
surface but thin for the deterministic layer. The scanner sees the
injected description text in 13 of 72 cases, always at CAUTION,
and the text never raises a folder's verdict on its own. An
earlier note in this project's records expected that adding this
channel "could only move numbers up"; measured, that expectation
is **not supported** as a detection claim — in the combined
assembly the line channel dominates, and the description channel
adds at most CAUTION-tier corroboration on a minority of cases.
The channel is now measured, and the caveat is closed in the
direction opposite to the guess.

---

## 11. v0.10.8 re-run (2026-12-22) — one release on; nothing moves

Scanner: SkillScan **v0.10.8** (81 deterministic rules),
deterministic offline mode only. Identical harness and counting
to §8; the analysis was first validated by reproducing §8's
figures exactly from its raw results. Merge verified: **7,421
unique benchmark ids, 0 missing, 0 extra, 0 verdict conflicts, 0
scanner errors** across all three sets (10,048 folders). Corpus
pins unchanged.

### Headline — no verdict moved; no finding changed

| Set | n | BLOCK | CAUTION | PASS | BLOCK rate | B+C rate |
|---|---|---|---|---|---|---|
| Malicious | 7,421 | 4,020 → **4,020** | 2,096 → **2,096** | 1,305 → **1,305** | 54.17% → **54.17%** | 82.41% → **82.41%** |
| Benign (text) | 2,235 | 0 → **0** | 551 → **551** | 1,684 → **1,684** | — | — |
| Benign-code | 392 | 49 → **49** | 286 → **286** | 57 → **57** | — | — |

- **False-positive rate (BLOCK on benign): 0.0%** (0 of 2,235) —
  held for the seventh consecutive full run.
- Per-skill diff vs §8: **zero verdict transitions and zero
  rule-set or severity changes** in 10,048 skills — the first
  re-run in this record with no finding-level movement at all.
  Every family cell (membership basis) is identical to §8's
  table.

### What the one release did here

| Change | Corpus effect |
|---|---|
| v0.10.8 Cargo install-time coverage (`build.rs` behaviour pass; `Cargo.toml` git-dependency / source-replacement → DEPENDENCY_SOURCE; no new rules) | **0 fires** — neither benign set contains any `build.rs` or `Cargo.toml`, and the malicious corpus contains four `Cargo.toml` files (no git source, no source replacement) and no `build.rs` (proven at ship, exhaustive grep) |

The delta matches the ship-time pricing in the v0.10.8 changelog
exactly; there is no unexplained movement. Timing note as in §8:
this run's timings are environment artefacts from a loaded shared
machine; the published timing line stays dated to the 2026-11-19
run.

---

## Reproduction

- Corpora are named and pinned above (MSB commit + HF revision;
  Skill-Inject commit + per-file sha256). The counting rules are
  stated at the top of this document.
- Per-skill raw results for every run are retained with the
  project; the verdicts in this record are diffs and joins over
  those files, and each run above names the checks that validated
  its merge (id counts, conflicts, scanner errors).
- These rates are properties of these corpora at these pinned
  revisions and these scanner versions. A different corpus will
  give different numbers; the pins are what make each run
  reproducible and falsifiable.
