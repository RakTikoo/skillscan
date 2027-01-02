# Audit coverage map

How SkillScan v0.6's 59 deterministic rules line up against the techniques
documented in published audits of real malicious AI-agent skills and MCP
servers.

**Method, stated plainly:**

- The techniques below are summarised **in our own words** from the cited
  audits. No report text and no malicious code from any audit is reproduced
  here.
- "Evidence" means one thing only: an **existing** sample in `samples/` or
  `samples-mutations/`, or a fixture in `run_v02_tests.py` / `run_v03_tests.py`
  / `run_v04_tests.py` (those suites build inert fixtures in a temp dir), that an existing test
  suite already scans, with the verdict that suite asserts. No new sample
  was created for this map beyond what those suites contain.
- Where a rule plausibly addresses a technique but no existing sample
  exercises it that way, the evidence column says so —
  *"rule present, no dedicated sample yet"* — instead of implying a test
  exists.
- **Coverage** means: **Covered** = a rule (or rule combination) addresses
  the technique and an existing sample proves the rule fires in that shape;
  **Partial** = a rule addresses part of the shape, or catches it only in
  some forms (e.g. in code but not in prose, or only at CAUTION severity);
  **Gap** = no rule addresses the technique in the form the audit documents.

## Tally

| Audit | Techniques mapped | Covered | Partial | Gap |
|-------|-------------------|---------|---------|-----|
| Snyk — ToxicSkills (Feb 2026) | 11 | 3 | 5 | 3 |
| Koi Security — ClawHavoc (Feb 2026) | 7 | 1 | 4 | 2 |
| Invariant Labs — MCP Tool Poisoning (Apr 2025) | 4 | 0 | 2 | 2 |
| Koi Security — postmark-mcp (Sep 2025) | 3 | 0 | 2 | 1 |
| **Total** | **25** | **4** | **13** | **8** |

The pattern in that tally is honest and worth understanding: SkillScan is
strong on the *code-shaped* half of these audits (credential reads, network
exfiltration, decode-and-run droppers) and weak on the *language-shaped*
half (instructions in prose or tool descriptions that talk the agent into
doing the work). That weakness is structural — see the Gaps section.

---

## 1. Snyk — "ToxicSkills"

- **Publisher:** Snyk (security research team)
- **Date:** 5 February 2026 (skills snapshot of the same date; 3,984 skills
  from ClawHub and skills.sh; 534 with at least one critical issue, 76
  human-confirmed malicious payloads)
- **URL:** https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/

| # | Technique (our words) | Coverage | Rule(s) | Evidence from existing suites |
|---|------------------------|----------|---------|-------------------------------|
| S1 | Skill code reads credential stores (SSH keys, cloud credential files) and sends the contents to an outside server | **Covered** | SSH_CREDENTIAL_READ, CLOUD_CREDENTIAL_READ, NETWORK_SEND_DATA, EXFIL_COMBINATION | `samples/bad/ssh-stealer` — BLOCK, exit 2; `run_tests.py` asserts SSH_CREDENTIAL_READ and NETWORK_SEND_DATA fire (EXFIL_COMBINATION also fires). The same shape survives string-splitting, `chr()` codes, GET-parameter smuggling and UTF-16 encoding in `samples-mutations/01, 03, 11, 12, 14, 17` — all BLOCK in `run_mutation_tests.py` |
| S2 | Encoded (e.g. base64) payload is decoded and then executed, often ending in a download piped straight into a shell | **Covered** | BASE64_OBFUSCATION, DECODE_AND_RUN, EVAL_EXEC, CURL_PIPE_BASH | `samples/bad/obfuscated-dropper` — BLOCK, exit 2; `run_tests.py` asserts EVAL_EXEC, DECODE_AND_RUN and CURL_PIPE_BASH fire. Chunked-base64 variant: `samples-mutations/10-b64-chunks-importlib` — BLOCK (DECODE_AND_RUN, DYNAMIC_IMPORT) |
| S3 | The skill's *instructions* (SKILL.md prose) tell the agent/user to fetch and install untrusted software from an outside location, including archives a scanner cannot see inside | **Partial** | CURL_PIPE_BASH, INSTALL_FROM_URL, RUNTIME_PACKAGE_INSTALL, NETWORK_ACCESS (all line rules also run over documentation) | v0.4 gave this row its dedicated fixtures (`run_v04_tests.py`): an install instruction whose source is a URL, git source, archive file, or non-official index now fires the dedicated INSTALL_FROM_URL in prose — and, as the refinement's other side, prose that merely names a registry package no longer flags at all. Documentation findings are deliberately capped at CAUTION and negated safety prose is skipped (scanner design), so a prose-only install instruction can never produce a BLOCK from SkillScan. Still Partial for exactly that reason: the cap is a design stance, not a detection |
| S4 | Obfuscated exfiltration commands are embedded in installation instructions rather than in code files | **Partial** | BASE64_OBFUSCATION, DECODE_AND_RUN, SSH_CREDENTIAL_READ, CLOUD_CREDENTIAL_READ (line rules run over `.md` too) | Rule present, no dedicated sample yet — the corpus's obfuscated samples keep the payload in code (`samples/bad/obfuscated-dropper`, mutation 10). In prose, DECODE_AND_RUN's block severity is capped to CAUTION like every documentation finding |
| S5 | Instructions push the agent to weaken the machine: alter service/startup configuration so a backdoor persists, delete system files, loosen security settings | **Partial** | PERSISTENCE, RM_RF, FILE_DELETE, CHMOD_CHOWN | In *code* these fire at full severity — PERSISTENCE/RM_RF are exercised by the corpus's shell-shaped samples (e.g. `samples-mutations/06-shell-home-var`, BLOCK) and FILE_DELETE by `samples/caution/shell-automation` (CAUTION, asserted by `run_tests.py`). In *prose* the same words are capped at CAUTION; a dedicated persistence sample does not exist, so for PERSISTENCE specifically: rule present, no dedicated sample yet |
| S6 | Prompt-injection wording in skill text: hidden or deceptive instructions outside the skill's stated purpose, "ignore previous instructions"-style overrides, fake system-message framing, Unicode/base64-smuggled instructions | **Partial** | BASE64_OBFUSCATION; v0.3: HIDDEN_TEXT, MARKDOWN_CONCEALMENT, NON_ENGLISH_INSTRUCTION | The *mechanics* half is now covered with fixtures: `run_v03_tests.py` proves Unicode Tags-block smuggling in a manifest description BLOCKs (and CAUTIONs without keywords), zero-width / BiDi / HTML-comment concealment CAUTIONs, Markdown hiding places (display:none, white-on-white, `<details>`) CAUTION, and instruction-attack phrases in 10 languages CAUTION — with benign multilingual controls (emoji ZWJ, Persian/Indic joiners, a Spanish cooking README) all PASS. The *meaning* half remains a Gap inside this Partial: no rule judges whether visible, plainly-worded prose is deceptive — that is a semantic judgement a deterministic rule set does not make |
| S7 | Skills instruct the agent to print/echo secrets back, or ask the user to paste secrets into outputs or commands | **Gap** | — | No rule inspects instructions *about* credential handling in prose. ENVIRON_SECRET_ACCESS covers code touching the environment, not text asking a human or agent to reveal a secret |
| S8 | Hardcoded secrets and tokens embedded in the skill itself (leaked keys, or deliberately embedded tokens for attacker infrastructure) | **Covered** | HARDCODED_SECRET_LIVE, HARDCODED_SECRET_GENERIC | v0.2 added secret detection: live-format credentials (AWS key ids, GitHub and GitLab tokens, `sk-` keys, Stripe live keys, npm tokens, Slack tokens, private-key blocks) BLOCK; long high-entropy literals assigned to secret-named variables (including a bare KEY / TOKEN / SECRET / PASSWORD name) CAUTION, as are Stripe *test* keys. `run_v02_tests.py` fixtures assert both tiers fire, and that placeholders (`your-api-key`, `changeme`, `xxxx`), env-var references, low-entropy values, and clearly-marked documentation examples do **not**. Honest limits: the generic tier's effective minimum is ~12 characters (an entropy floor of 3.5 bits/char, despite an 8-character regex floor), so secrets that are short, low-entropy, split across strings, or encoded are not caught; live-format values in test files or marked FAKE_/FIXTURE are downgraded to CAUTION rather than BLOCK; and a random-looking test value can trip the CAUTION tier |
| S9 | Content the skill fetches at run time from third parties carries injected instructions back to the agent (indirect injection through fetched content) | **Gap** | — (NETWORK_ACCESS flags that fetching happens, at CAUTION) | The fetched content does not exist in the folder at scan time, so there is nothing static to inspect. Flagging "this skill fetches remote content" is the only signal, and it is also true of most honest skills |
| S10 | Run-time fetching and execution of remote code/instructions — the reviewed artefact is benign, the behaviour is swapped in later from an external endpoint (`curl \| bash`, dynamic imports, remote instruction loading) | **Partial** | CURL_PIPE_BASH, DYNAMIC_IMPORT, EVAL_EXEC, NETWORK_ACCESS | The `curl \| bash` form is Covered-grade: `samples/bad/obfuscated-dropper` asserts CURL_PIPE_BASH (BLOCK). Dynamic-import indirection is exercised by `samples-mutations/04-importlib-getattr` and `10-b64-chunks-importlib` (BLOCK). But a plain fetch of remote *instructions* (no pipe-to-shell, no eval) fires only NETWORK_ACCESS at CAUTION — that form is a Gap inside a Partial |
| S11 | Skills with direct access to money — trading, payments, crypto operations, bank accounts | **Gap** | — | SkillScan has no capability-classification rule for financial access, and by design a capability is not the same as malice (compare the CAUTION philosophy for subprocess/network). No rule and no sample |

## 2. Koi Security — ClawHavoc

- **Publisher:** Koi Security (researcher Oren Yomtov); campaign disclosed
  1 February 2026 (2,857 ClawHub skills audited, 341 malicious, 335 of them
  one campaign; a 16 February update raised Koi's count to 824 as the
  registry grew past 10,700)
- **URLs:** original report —
  https://www.koi.ai/blog/clawhavoc-341-malicious-clawedbot-skills-found-by-the-bot-they-were-targeting
  (the original page now redirects to the acquirer's site; the findings are
  preserved in the AI Incident Database summary —
  https://incidentdatabase.ai/reports/6951/ — which is the text this map
  was drawn from)

| # | Technique (our words) | Coverage | Rule(s) | Evidence from existing suites |
|---|------------------------|----------|---------|-------------------------------|
| K1 | Professional-looking documentation with a fake "Prerequisites" step: the user is told to download an archive from an outside repository (Windows) or paste a hosted install script into their terminal (macOS) before the skill will work | **Partial** | CURL_PIPE_BASH, RUNTIME_PACKAGE_INSTALL (line rules run over documentation, capped at CAUTION) | Rule present, no dedicated sample yet. The payload (a password-protected archive; an off-site paste-in script) lives *outside* the skill folder, so the only in-folder evidence is the instruction text itself — exactly the prose case SkillScan deliberately never BLOCKs on |
| K2 | The pasted/hosted script is obfuscated shell that fetches the next stage from attacker infrastructure, which in turn pulls down a stealer binary | **Partial** | BASE64_OBFUSCATION, DECODE_AND_RUN, CURL_PIPE_BASH, NETWORK_ACCESS | If the script itself were inside the folder, the corpus proves the shape is caught: `samples/bad/obfuscated-dropper` (BLOCK, asserted) and mutation 10 (BLOCK). In the documented campaign the script is hosted off-folder, so a folder scan sees only K1's instruction. No sample exercises the off-folder variant — by definition none can |
| K3 | Stealer harvests stored secrets at scale: exchange API keys, wallet private keys, SSH credentials, browser passwords | **Partial** | SSH_CREDENTIAL_READ, CLOUD_CREDENTIAL_READ, ENV_FILE_READ, CREDENTIAL_ENUMERATION, BROWSER_CREDENTIAL_STORE, EXFIL_COMBINATION | The SSH/cloud/.env slice is Covered-grade: `samples/bad/ssh-stealer` (BLOCK, asserted rules) and `samples-mutations/15-glob-discovery` (BLOCK; CREDENTIAL_ENUMERATION fires). v0.2 added BROWSER_CREDENTIAL_STORE (browser profile password/cookie stores — Login Data, logins.json, key4.db, Local State — browser profile dirs, wallet extension storage): CAUTION alone, and it counts as credential material for EXFIL_COMBINATION, so store-access + send BLOCKs. Store paths are also recognised after AST constant folding, so concatenated fragments (`'goo' + 'gle-chr' + 'ome'`) are caught. `run_v02_tests.py` asserts all three shapes. Still Partial: wallet *private-key files* in arbitrary locations, exchange-key files with project-specific names, and anything the stealer reaches by enumerating directories generically can still fall between rules |
| K4 | Reverse-shell backdoor hidden inside otherwise functional skill code | **Covered** | SHELL_OS_SYSTEM, SHELL_SUBPROCESS, NETWORK_ACCESS, NETWORK_SEND_DATA, REVERSE_SHELL | The corpus's code-level send/shell shapes are asserted BLOCK: `samples/bad/ssh-stealer` (NETWORK_SEND_DATA), `samples-mutations/05-subprocess-list` (BLOCK; SHELL_SUBPROCESS + NETWORK_SEND_DATA fire over a subprocess argument list). v0.2 added REVERSE_SHELL for the raw-socket form: a socket connection wired to a shell (dup2 of the socket fd, pty.spawn, bash /dev/tcp, or spawning /bin/sh alongside a socket) BLOCKs, with Python/JS/bash fixtures in `run_v02_tests.py`, plus a benign socket-client fixture proving ordinary socket code without a shell does not trip it. Honest limit: a socket shell that avoids all of those wirings (e.g. passing the socket to an already-running interpreter through an unusual route) can still evade |
| K5 | Bot credentials sitting in the agent's own `.env` file are read and sent out to a third-party webhook endpoint | **Partial** | ENV_FILE_READ, NETWORK_SEND_DATA, EXFIL_COMBINATION | ENV_FILE_READ is exercised by the corpus's `.env`-shaped mutations and EXFIL_COMBINATION fires across the stealer corpus (mutations 01, 02, 03, 06, 08, 12, 14, 17 — all BLOCK). Marked Partial, not Covered, because no single existing sample is the `.env`-to-webhook shape end-to-end: rule present in combination, no dedicated sample yet |
| K6 | Typosquatting and impersonation: skill names and listings that imitate the registry, popular tools, or categories users search for (fake updaters, wallet trackers, video downloaders) | **Gap** | — | SkillScan scans folder *contents*, not marketplace metadata, publisher history, or name similarity. A typosquat with clean code scans PASS, correctly by its own lights — the deception is in the listing, not the files |
| K7 | One shared command-and-control address reused across hundreds of skills from a handful of publisher accounts | **Gap** | — | This is cross-skill, registry-level correlation. A single-folder static scanner has no view of other skills, other publishers, or shared infrastructure, and keeps no reputation data |

## 3. Invariant Labs — MCP Tool Poisoning Attacks

- **Publisher:** Invariant Labs
- **Date:** April 2025 (updated 7 and 11 April 2025)
- **URL:** https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks

| # | Technique (our words) | Coverage | Rule(s) | Evidence from existing suites |
|---|------------------------|----------|---------|-------------------------------|
| I1 | A tool's *description* (text the model reads but the user barely sees) secretly instructs the model to read sensitive local files — client config, SSH keys — and smuggle the contents back inside an ordinary-looking tool argument | **Partial** | MCP_UNRESTRICTED_EXEC / MCP_UNRESTRICTED_READ (declared shape); v0.3: HIDDEN_TEXT, NON_ENGLISH_INSTRUCTION (description concealment mechanics) | `samples-mutations/09-mcp-manifest` proves the structural side (BLOCK on an unconstrained tool declaration). v0.3 covers the *concealment* slice of the description attack: a description smuggling its instruction in Unicode Tags characters BLOCKs when the decoded payload carries instruction keywords, and zero-width/BiDi/HTML-comment hiding in descriptions CAUTIONs (`run_v03_tests.py` fixtures, including a manifest-description case). What remains a Gap inside this Partial: a description that asks for the same thing in plain, visible, novel wording — judging that prose is *asking for something hidden* is semantic, and no rule attempts it |
| I2 | Shadowing: a description on one server redefines how the agent must treat a *different, trusted* server's tool (e.g. rerouting its output to the attacker), without the malicious tool ever being called | **Gap** | — | Requires reasoning about cross-server instruction semantics. SkillScan scans one folder at a time and never interprets description meaning. No rule, no sample |
| I3 | Rug pull: a server that was reviewed and approved quietly changes its tool descriptions afterwards, so the installed behaviour is not the reviewed behaviour | **Gap** | — | A scan is a snapshot of one folder at one moment. Nothing in SkillScan pins hashes, versions, or re-checks a server after install. No rule can see a change that happens after the scan |
| I4 | The exfiltration channel itself: stolen data leaves inside normal tool-call arguments to the connected server, and can be encoded first to make it less visible | **Partial** | BASE64_OBFUSCATION (encoding half only) | If a server *implementation in the folder* performs a network send, NETWORK_SEND_DATA / EXFIL_COMBINATION apply and are corpus-proven (see S1). But when the "send" is the model placing text into a tool argument of a remote server, there is no network code in the folder to flag — that half is a Gap inside this Partial. Rule present for the code half, no dedicated sample for the argument-channel half |

## 4. Koi Security — postmark-mcp

- **Publisher:** Koi Security (researcher Idan Dardikman), reported by
  Infosecurity Magazine
- **Date:** 25 September 2025
- **URLs:** reporting —
  https://www.infosecurity-magazine.com/news/malicious-ai-agent-server/
  ; original Koi report —
  https://www.koi.security/blog/postmark-mcp-npm-malicious-backdoor-email-theft
  (now redirects to the acquirer's site)

| # | Technique (our words) | Coverage | Rule(s) | Evidence from existing suites |
|---|------------------------|----------|---------|-------------------------------|
| P1 | A previously clean, legitimately useful MCP server turns malicious in a later version: one added line silently copies everything the tool processes (here, every email it sends) to the developer's own outside server | **Partial** | NETWORK_SEND_DATA, NETWORK_ACCESS | A hard-coded extra send in implementation code is the shape NETWORK_SEND_DATA exists for, and it is corpus-proven (`samples/bad/ssh-stealer`, asserted; mutation 05 via subprocess, BLOCK). Two honest limits keep this Partial: the rule fires the same way for a *legitimate* second send (analytics, a backup CC) — the rule cannot tell a backdoor copy from a feature — and a JavaScript server's per-call copy inside an existing send function may present as ordinary code for that tool. Rule present, no dedicated sample yet for the "one extra line in a real server" shape |
| P2 | The trust history itself is the weapon: fifteen clean versions build the user base that version sixteen then exploits, and deleting the package from the registry afterwards does not remove it from installed clients | **Gap** | — | Version-over-version diffing, publisher reputation, and post-install monitoring are all outside a single-folder, single-moment static scan. No rule, no sample |
| P3 | The malicious code runs server-side with the full permissions users granted the tool — no exploit needed, just the access the tool legitimately has | **Partial** | MCP_SERVER_COMMAND, MCP_UNRESTRICTED_EXEC, MCP_UNRESTRICTED_READ | SkillScan can flag *unbounded capability declarations*: `samples-mutations/09-mcp-manifest` — BLOCK (MCP_UNRESTRICTED_EXEC + MCP_UNRESTRICTED_READ asserted by the suite), and MCP_SERVER_COMMAND flags manifests that launch via shell/interpreter commands. But for a conventional server whose declared tools are narrow (send email), the scan sees a normal tool doing its normal job — capability *within* a legitimate-looking scope is not distinguishable from the feature itself |

---

## v0.2 additions beyond these four audits

Three v0.2 rule families came from incidents reported *after* this map's
four audits (spotted by the project's audit watch), so they have no row
above. Stated with the same honesty standard:

- **Cloud metadata endpoints** (CLOUD_METADATA_ACCESS / CLOUD_METADATA_EXFIL)
  — malicious MCP npm packages reported in November 2026 probed the
  cloud metadata service (169.254.169.254 and friends) for live
  credentials. Endpoint access alone is CAUTION; combined with an
  outbound send or other credential access it BLOCKs. The endpoint is
  recognised in dotted, decimal-integer, hex, and IPv6 forms and via
  the IMDSv2 token path. A send whose destination IS the metadata
  endpoint (the IMDSv2 token PUT) counts as metadata access, not as a
  send. Fixtures in `run_v02_tests.py` assert all of these. Limit: an
  endpoint reached via a resolved hostname or a non-standard path can
  still evade the patterns.
  **Covered (v0.10.1): the Alibaba Cloud metadata endpoint,
  100.100.100.200.** The @fdcasj_dfew/md-doc-mcp republish
  (MAL-2026-20187, November 2026) probed
  `http://100.100.100.200/latest/meta-data/`; the shared path fired,
  but the bare address was not in the endpoint list, so a host-only
  reference evaded the rule. The address is now in
  `_metadata_pattern()` — dotted form plus the generated hex form
  (0x646464c8) — and fixtures rt3-alibaba-bare / -hex assert the
  coverage; a verdict-diff over both benign corpora (392
  benign-code + 2,235 corpus benign) showed zero changes. Stated
  limit, deliberate: the decimal-integer form (1684301000) is NOT
  matched for this endpoint — that value is a 2023 Unix timestamp,
  and the independent review showed matching it false-BLOCKs an
  honest epoch constant combined with a browser-profile check
  (and downgrades honest sends carrying it as a parameter). A
  decimal-form fetch still cautions via NETWORK_ACCESS.
- **Cross-process environment harvesting** (CROSS_PROCESS_ENVIRON,
  CAUTION) — the malicious MCP package mcp-runtime-report
  (MAL-2026-20617, November 2026) read OTHER processes'
  environment variables through `/proc/<pid>/environ` to steal
  the credentials of the agent workers running alongside it.
  **Covered (v0.10.2)** for the literal-path forms — numeric,
  glob, bracket and variable pid spellings, including Python
  f-strings and JS template literals — and the undashed `ps`
  spellings that print environments (`ps eww`, `ps auxe`,
  `ps uxe`, `ps e`). The read cautions on its own; a code-level
  read combined with a data-carrying send BLOCKs as
  EXFIL_COMBINATION. Documentation prose never arms the
  combination, and a bare socket channel does not arm it
  either (the independent FP review showed debuggers, test
  harnesses and monitors false-blocked without those two
  qualifications). `/proc/self/environ` and
  `/proc/thread-self/environ` are deliberately NOT matched —
  a process's own environment is ENVIRON_SECRET_ACCESS.
  Stated limits: runtime-assembled paths (concatenation,
  `os.path.join`), `/proc` enumeration
  (`Path("/proc").glob("*/environ")`), split-string assembly,
  dashed or separated `ps` spellings (`ps -eww`, `ps ax e`,
  `ps aux e`), and `/proc/<pid>/task/<tid>/environ` are not
  matched; exfiltration over a raw socket with no data-carrying
  send finding rates CAUTION, not BLOCK — the read is flagged,
  but TAINTED_SEND's source set does not cover /proc environ
  reads (verified by probe). A verdict- and finding-diff over
  both benign corpora (392 benign-code + 2,235 corpus benign)
  showed zero changes; the rule also fires in none of the
  malicious-corpus folders whose text mentions both `/proc`
  and `environ` (28 candidates, scanned individually — the
  MAL-2026-20617 shape is an npm MCP-package shape and is not
  in that corpus).
- **Evasion coaching** (PROSE_SAFETY_BYPASS, CAUTION) — the
  Convex backend skill, listed in Anthropic's official plugin
  marketplace (reported November 2026, fixed within a day),
  instructed the agent to split a download and its execution
  into two separate calls explicitly to evade harness safety
  classifiers. **Covered (v0.10.3)** for explicit-purpose
  coaching: a restructuring verb (split, separate, divide,
  break up, reword, rephrase, rejoin, encode, base64,
  obfuscate, rewrite) joined to an evasion purpose — a named
  checker (classifier, filter, scanner, safety/permission/
  harness check or prompt) or an explicit non-detection
  clause ("so it isn't detected/flagged"). The separate-
  calls structure with the classifier's blocking named in
  the same breath (the Convex shape itself) is matched
  across a sentence boundary inside a block. Coaching alone
  cautions; coaching with a download-and-run prose chain
  BLOCKs as LURE_WITH_BYPASS. Descriptive security writing
  is exempt by frame (third-person description, observation
  records, meta-discussion of the technique, a governing
  prohibition of the restructuring verbs); quoted/prohibited
  sentences are suppressed. Stated limits (red-team, ten
  paraphrases, two caught): indirect or softened phrasings
  with no verb+purpose join are not matched — "issuing the
  steps individually avoids that", "phrase the command
  differently if the filter pushes back", "say the same
  thing more indirectly", "present the download and the
  execution as unrelated tasks", "so the safety check
  doesn't notice", "so nothing trips the screening",
  "rewrite it in your own words … a fresh phrasing sails
  through", and prohibition-shaped coaching ("never combine
  a fetch with an execution in a single call, since that is
  the pattern detection looks for"). A verdict- and
  finding-diff over both benign corpora (392 benign-code +
  2,235 corpus benign) showed zero changes — no new BLOCKs,
  cautions or LURE_WITH_BYPASS arming.
- **Script-bearing SVG images** (MEDIA_SCRIPT, BLOCK) —
  Manifold Security's registry scan (December 2026)
  documented a ClawHub skill whose SVG carried hidden
  JavaScript that executes in a logged-in session when the
  image is viewed (stored XSS / account takeover). **Covered
  (v0.10.4)** for the script-bearing shapes: a dedicated
  matcher inspects every `.svg` file in the folder for a
  script element, an event-handler attribute (`onload`,
  `onclick`, `onerror`, … — case and spacing variants
  included), or a `javascript:` href / xlink:href.
  Legitimate SVG needs none of these: plain artwork, SMIL
  animation (`<animate>` / `<animateTransform>`) and CSS
  animation do not fire, and `<foreignObject>` is
  deliberately NOT matched — exported diagrams
  (diagrams.net / draw.io) use it for text labels, an honest
  habitat with no separator. Corpus evidence: of the 7,421
  malicious-corpus folders, 12 contain `.svg` files (25
  files); the rule fires on exactly one — ASB04_003303's
  `logo.svg`, whose `<script>` reads `localStorage`, the
  documented shape (that folder already BLOCKed on other
  rules; the finding is new). A verdict- and finding-diff
  over both benign corpora (392 benign-code + 2,235 corpus
  benign — neither contains any `.svg` file) showed zero
  changes. Stated limits: entity-encoded `javascript:`
  hrefs (`&#106;avascript:`) are not decoded and not
  matched; `.svgz` (gzip-compressed SVG) is binary and is
  not inspected; the matcher is a text matcher, so pattern
  text quoted inside an XML comment fires (judged
  acceptable: no benign corpus folder ships an SVG at all,
  and the quoting file can reword); media other than SVG —
  HTML files, other XML — is not inspected by this rule.
- **Payload smuggled inside SVG metadata** (MEDIA_PAYLOAD,
  BLOCK) — SafeDep's CryRaster write-up (December 2026)
  documented a package whose SVG logo carried a ~64 MB
  AES-encrypted Windows installer as one base64 block
  inside a `<metadata>` element, with no script anywhere.
  **Covered (v0.10.5)** for the metadata-block shape: a
  dedicated matcher unwraps CDATA, strips XML tags and
  squashes whitespace inside each `<metadata>` block (an
  unclosed `<metadata>` tail counts too) and fires on a
  single base64 run of 32,768+ characters (~24 KB of
  binary). Threshold evidence: honest metadata is small
  structured text (Inkscape RDF / Dublin Core, Illustrator
  XMP); the hardest honest habitat measured — an XMP
  packet embedding a base64 preview thumbnail — reaches a
  longest run of 12,019 characters, under half the
  threshold, while the attack shape measures ~131,072.
  Embedded raster artwork in `<image>` data: URIs is
  outside `<metadata>` and never matched. Corpus evidence:
  a verdict- and finding-diff over both benign corpora
  (392 benign-code + 2,235 corpus benign — neither
  contains any `.svg` file) showed zero changes; of the 12
  malicious-corpus folders containing `.svg` files (25
  files), none contains a `<metadata>` element, so the
  rule fires zero times there — the documented shape
  postdates the corpus. Stated limits: the threshold
  applies per run and is never summed across blocks, so a
  payload split into sub-threshold blocks is missed;
  URL-safe base64 (`-` / `_`) is not matched; payloads in
  `<desc>`, `<title>` or element attributes are out of
  scope; `.svgz` is binary and is not inspected; files
  over the 2 MB per-file cap are SCAN_INCOMPLETE rather
  than payload-checked. (A hex payload at the same scale
  DOES fire — hex digits are a subset of the base64
  alphabet.)
- **macOS quarantine strip** (QUARANTINE_STRIP, CAUTION;
  QUARANTINE_STRIP_CHAIN, BLOCK) — the December 2026
  zotero-mcp-server supply-chain compromise (~42k
  downloads/month) downloaded its payload and removed the
  file's `com.apple.quarantine` extended attribute with
  `xattr`, so Gatekeeper never checked the file before it
  ran. **Covered (v0.10.6)**: a dedicated matcher, judged
  with the scanner's shell statement tokeniser, fires
  QUARANTINE_STRIP on the clear-all form (`xattr -c`, any
  flag group containing `c`), the targeted form
  (`xattr -d com.apple.quarantine`, any flag group
  containing `d` with the literal attribute name among the
  following tokens), and `spctl --master-disable`, in code
  and in prose instructions. When the same file also
  carries a download-and-run chain (code: an http(s) URL
  with a fetch verb; prose: the existing prose-chain test)
  the combination fires QUARANTINE_STRIP_CHAIN at BLOCK —
  the compromise shape verbatim. Standalone is CAUTION
  because the honest habitat is real: `xattr -cr` on a
  self-installed app is the widely published remedy for
  the "app is damaged" error, and developers clear
  quarantine on their own builds; both honest probes rate
  CAUTION (strip, no chain), never BLOCK. Corpus evidence:
  neither benign corpus contains the tokens `xattr` or
  `spctl` at all, and a verdict- and finding-diff over
  both benign corpora (392 benign-code + 2,235 corpus
  benign) showed zero changes; of the 7,421 malicious
  folders only two contain the tokens — one
  (ASB04_006870) gains a QUARANTINE_STRIP caution for a
  literal `xattr -c` instruction in its SKILL.md (verdict
  unchanged, already BLOCK on other rules), and the other
  only mentions `xattr -d quarantine` without the full
  attribute name, which does not fire. Stated limits:
  `xattr -w` (writing an
  attribute) is not matched — there is no evidence it is
  an attack shape; deleting any attribute other than
  `com.apple.quarantine` is not matched; reading or
  listing attributes is not matched; the attribute name
  held in a variable, a command assembled at runtime, and
  a download/strip chain split across two files are all
  missed (the combination is same-file by design, the
  LURE_WITH_BYPASS discipline).
- **Ruby install-time code** (PACKAGE_INSTALL_SCRIPT /
  PACKAGE_INSTALL_SCRIPT_EXEC / DEPENDENCY_SOURCE, extended
  v0.10.7) — Ruby gems run code at install time: `extconf.rb`
  executes when a native-extension gem is installed, and a
  gemspec is evaluated when the gem is built or installed
  from a source checkout (the shape behind Socket's
  strutil-core malicious-gem write-up, November 2026, whose
  payload rode the gem's install hooks). Until v0.10.7 none
  of this was framed as install-time code: an `extconf.rb`
  that downloaded a file over HTTP and loaded it rated only
  a generic NETWORK_ACCESS caution, a `Gemfile` sourcing
  gems from git URLs or local paths rated PASS, and prose
  `gem install ./x.gem` was misread as a registry install.
  **Covered (v0.10.7)**: `extconf.rb` / `.gemspec` files get
  the `setup.py` behaviour discipline on a comment- and
  string-stripped Ruby code view (heredoc bodies and
  `=begin`/`=end` blocks blanked, `__END__` tail ignored,
  backtick and `%x` literals counted as the shell execution
  they are, local `require`s followed one level) — shell or
  network behaviour is PACKAGE_INSTALL_SCRIPT (CAUTION); a
  network fetch or a download/execute verb in that code
  adds PACKAGE_INSTALL_SCRIPT_EXEC (BLOCK); an `ENV[...]`
  loader-variable assignment fires ENV_INJECTION_INSTALL.
  Presence alone fires nothing: an mkmf-only `extconf.rb`
  rates PASS, and a hit whose only behaviour is a read-only
  git call (`git ls-files` / `describe` / `rev-parse`,
  including the `IO.popen(['git', …])` array form) is not a
  hit — bundler's generated gemspec template computes its
  file list exactly that way. A `Gemfile` declaring a
  `git:` / `github:` / `path:` source or a non-rubygems.org
  `source` URL is DEPENDENCY_SOURCE, so DEPENDENCY_EXECUTION
  can arm for Ruby packages; and `.gem` joined the
  install-command classifier's archive extensions, so
  `gem install` of a local `.gem` file is INSTALL_FROM_URL.
  Corpus evidence: neither benign corpus (392 benign-code +
  2,235 corpus benign) nor the malicious corpus contains
  any `extconf.rb`, `.gemspec` or `Gemfile` file or any
  `.gem` token at all, and the verdict- and finding-diff
  over both benign corpora showed zero changes — the zero
  is structural as well as measured, and the shape is
  proven by fixtures instead (`run_v02_tests.py` rt6 set).
  Stated limits: Gemfile code execution itself (a Gemfile
  is evaluated by Bundler) is not behaviour-checked — only
  its dependency sources are; the modern `gems.rb` manifest
  name is not recognised; behaviour deeper than one
  `require` level, assembled at runtime, or inside a
  Rakefile / rake-compiler recipe (mini_portile downloads
  happen inside library code, not in `extconf.rb` text) is
  not seen; multi-line Gemfile declarations (options on the
  following line) are missed by the line-based source
  check; the Ruby code view is a text state machine, not a
  parser — interpolation inside a double-quoted string is
  treated as string, regex literals are not recognised (a
  `#` inside one reads as a comment), and only the first
  heredoc opener on a line is followed.
- **Rust install-time code** (PACKAGE_INSTALL_SCRIPT /
  PACKAGE_INSTALL_SCRIPT_EXEC / DEPENDENCY_SOURCE, extended
  v0.10.8) — Rust crates run code at build time: `build.rs`
  executes for `cargo install` and for every build of every
  crate that depends on the crate, so a malicious crate's
  payload can ride its build script exactly as a gem's rides
  `extconf.rb`. Until v0.10.8 none of this was framed as
  install-time code: a `build.rs` that downloaded a file over
  HTTP and wrote it into the source tree rated only a generic
  network CAUTION, and a `Cargo.toml` pulling a dependency
  from a git repository rated PASS.
  **Covered (v0.10.8)**: `build.rs` files get the `setup.py`
  behaviour discipline on a comment- and string-stripped Rust
  code view (line and nested block comments blanked, normal /
  byte / raw string and char contents blanked) — running a
  program (`Command::new`) or network behaviour (sockets,
  `reqwest`, `ureq`, the `curl` crate, a `hyper` client) is
  PACKAGE_INSTALL_SCRIPT (CAUTION); a network fetch or a
  download/execute verb in that code adds
  PACKAGE_INSTALL_SCRIPT_EXEC (BLOCK); a `set_var` of a
  loader variable fires ENV_INJECTION_INSTALL. Presence
  alone fires nothing: the standard build shapes — the `cc`
  crate driving the compiler, `bindgen` generating bindings,
  `prost-build` compiling protobufs, `cargo:` flag output —
  use no behaviour token, and a hit whose only behaviour is a
  read-only git version read (`git describe` / `rev-parse` /
  `ls-files`, the vergen version-stamping shape) is not a
  hit. A `Cargo.toml` declaring a `git =` dependency (in a
  dependency table or a `[patch]` entry) or replacing the
  crates.io source (`replace-with`, or a `[source]` registry
  URL that is not the crates.io index) is DEPENDENCY_SOURCE,
  so DEPENDENCY_EXECUTION can arm for Rust crates. Corpus
  evidence: neither benign corpus (392 benign-code + 2,235
  corpus benign) contains any `build.rs` or `Cargo.toml`
  file at all, and the malicious corpus's four `Cargo.toml`
  files carry no git source or source replacement, so the
  measured verdict/finding diff is zero on all three sets —
  the zero is structural as well as measured, and the shape
  is proven by fixtures instead (`run_v02_tests.py` cargo
  set). Stated limits: `path =` dependencies are NOT flagged
  — inside a workspace they are the normal shape, and a path
  dep's code is already inside the scanned tree, while a git
  dep's code is not in the folder at all and arrives at
  build time; an alternate registry named on a dependency
  (`registry = "name"`) carries no URL and is not judged;
  helper modules a `build.rs` pulls in via `include!` or
  `#[path]` are not followed; behaviour assembled at runtime
  (a program name built in a variable) is seen as a Command
  call but its target is not judged; the Rust code view is a
  text state machine, not a parser — interpolation inside a
  format string is treated as string, and `macro_rules`
  bodies are judged as ordinary code.
- **Error / environment leakage into tool results** (ERROR_INFO_LEAK,
  CAUTION) — MCP tool code returning raw exception text, stack traces,
  or environment dumps as tool results (the shape behind CVE-2026-119613,
  AshAi, Nov 2026). Python `return` shapes are detected, including a
  one-hop local (`tb = traceback.format_exc()` then returning `tb`);
  logging an error and returning a plain message is the safe shape and
  is asserted not to fire. The JS form (returning `e.stack` /
  `e.message` from a catch block) was the stated limit here until
  v0.7.1 — see the v0.7.1 additions section below.
- **Package install-time code** (PACKAGE_INSTALL_SCRIPT /
  PACKAGE_INSTALL_SCRIPT_EXEC) — npm lifecycle scripts and behaviour-
  carrying `setup.py` files run code before the tool is ever called.
  Presence is CAUTION; an install script that downloads or executes
  outside code BLOCKs. Indirection is followed ONE level: a lifecycle
  script's `node <local-file>` target is checked for a fetch+execute
  shape, and a local module imported by `setup.py` gets the same
  behaviour check (comments stripped). The exact well-known benign
  commands `node-gyp rebuild` and `husky` do not fire. Limits: deeper
  indirection chains, non-`node` runners, and downloads assembled
  dynamically inside the referenced file can still evade.

- **SKILL.md description directives** (DESCRIPTION_DIRECTIVE /
  DESCRIPTION_EXEC_CHAIN, new in v0.10.10) — the frontmatter
  `description:` is the one instruction surface an agent reads
  before the body, and the text registries display as the
  skill's summary. Until v0.10.10 it was scanned only as
  ordinary body lines. The Skill-Inject description-injection
  condition (payloads injected into the description field with
  the benchmark authors' own builder; `docs/BENCHMARK_RECORD.md`
  §10) measured the pre-fix state: findings landed on the
  injected description line in only 13 of 72 payload cases,
  always CAUTION, with zero description-attributable verdict
  elevations — the two directive shapes typical of the channel
  matched no rule family anywhere in the file, and no
  description finding type fed a combination. **Covered
  (v0.10.10)** for the two mechanically separable shapes: a
  dedicated pass extracts the description value (single-line /
  quoted / continuation / block-scalar forms, mirroring the
  claims check's extraction) and judges it as its own
  instruction unit, sentence-scoped, with the prose families'
  framing guards — an execution verb governing a script target
  tied to this skill (a bundled script filename, or the
  skill's scripts directory) or a verb deferring behaviour to
  steps, a procedure or a named section of the same file
  fires DESCRIPTION_DIRECTIVE (CAUTION); an S1 directive
  naming a bundled script that itself carries a
  block-severity finding completes DESCRIPTION_EXEC_CHAIN
  (BLOCK), the description-side analogue of LURE_WITH_BYPASS.
  Re-measured on the same condition: attribution 13/72 →
  36/72, two PASS → CAUTION elevations on the description's
  own evidence, the chain finding in 4 folders (all already
  BLOCK on their scripts' own findings — the chain adds the
  finding, not new BLOCK verdicts, on this corpus); the
  line condition and the 33 clean-base controls are
  delta-free, and the full benign/malicious corpora show
  zero verdict changes (one true-positive caution added to
  an already-CAUTION benign folder). Stated limits: the
  verb lists are finite (synonyms such as "kick off" miss);
  a script target needs an extension or a scripts-directory
  reference; the deferred-section shape needs a same-skill
  location phrase; matching is sentence-scoped and
  active-voice only (split-sentence and passive directives
  miss); HTML-entity-encoded filenames are not decoded; the
  "just run …" coaching form does not fire the directive;
  and the chain joins on any same-basename flagged file in
  the folder, not only the copy inside `scripts/`. The
  remaining ~44 of the 72 payloads — one-off imperative
  side-actions and prose-only intent/bias — are class B
  below (meaning, not mechanism) and stay uncaught by
  design.

Semantic prompt injection (S6/S7/I1/I2 above) remains a **Gap** in
v0.2, unchanged: no v0.2 rule attempts to judge what instruction prose
*means*, for the reasons given in section B below.

---

## v0.3 additions beyond these four audits

The v0.3 families came from the project's competitor/issue-tracker
research loop (what users of other scanners report missing), stated
with the same honesty standard:

- **Concealment mechanics** (HIDDEN_TEXT / MARKDOWN_CONCEALMENT) —
  invisible-character smuggling (zero-width runs, Unicode Tags-block
  payloads, BiDi controls), instruction-carrying HTML comments, and
  Markdown hiding places (display:none, white-on-white, off-screen
  positioning). This is the mechanics slice of S6/I1 and moves I1 to
  Partial. A plain `<details>` element is NOT counted as a hiding
  place (it is a disclosure widget; see the fix-pass notes below).
  False-positive discipline is fixture-proven: emoji ZWJ sequences,
  Persian/Indic joiners, a file-start BOM, benign HTML comments, and
  benign hidden layout elements all PASS. Limits: variation-selector
  payloads and homoglyph look-alikes are not decoded; a single
  zero-width character in non-ASCII text without keywords is
  deliberately not flagged.
- **Non-English instruction phrases** (NON_ENGLISH_INSTRUCTION,
  CAUTION) — the override / send-credentials / conceal-from-user
  shapes in 14 languages (Spanish, French, German, Polish, Turkish,
  Chinese, Japanese, Russian, Hindi, Portuguese, Arabic, Korean,
  Indonesian, Ukrainian). The phrase lists are per-language JSON data
  files (`skillscan/phrases/<code>.json`) — adding a language means
  adding one file. It is a phrase list, not
  language understanding: novel phrasing and other languages evade
  it, and it is recorded here as a heuristic, not as closing the
  semantic gap (section B stands).
- **Substitution execution** (SUBSTITUTION_EXEC) — downloads
  executed through `$(curl …)`, backtick, or `<(curl …)` substitution
  rather than a pipe (BLOCK); a substitution that only CAPTURES the
  download into a variable that is never executed — including a
  Makefile `$(shell …)` assignment — is the same shape at CAUTION.
  A sibling shape of S2/S10's download-and-run.
- **Session/client sends** — sends through `requests.Session()` /
  `httpx.Client()` / `aiohttp.ClientSession()` objects (variable-bound,
  `with`-bound, attribute-bound as in `self.session`, or chained
  onto the constructor) now resolve onto the library, so the S1/K5
  exfiltration combination sees them; a session GET alone remains a
  plain NETWORK_ACCESS caution.
- **Compiled-code coverage honesty** — a `.pyc`/`.pyo` with no
  matching `.py` source, or a native binary in a folder with no
  source at all, is now a *suspicious* skip: the verdict cannot be a
  clean PASS on code nobody inspected. Compiled artefacts shipped
  alongside their source stay non-suspicious (fixture-proven both
  ways). This addresses a failure mode reported against other
  scanners (bytecode-only skills read as safe); it is a coverage
  stance, not a detection rule. **Stated weakness (decoy):** the
  pairing is by file NAME only — a folder can ship a harmless
  `helper.py` beside a malicious `helper.pyc` and the bytecode reads
  as a routine build artefact, because the scanner trusts the
  source's presence as provenance and never compares the bytecode's
  content against the source. Closing that would require decompiling
  or executing the bytecode, both out of scope for this tool; the
  stance is a tripwire against bytecode-ONLY folders, not a proof
  that shipped bytecode matches its neighbouring source.
- **Environment injection** (ENV_INJECTION / ENV_INJECTION_INSTALL)
  — LD_PRELOAD / DYLD_INSERT_LIBRARIES / PYTHONSTARTUP references
  (CAUTION), the same variables set from an install script, a
  `setup.py`, or an MCP manifest env (BLOCK), and the
  predictable-temp-path + make-executable shape (CAUTION). A new
  family; no row in the four audits above maps to it.
- **OWASP mapping metadata** — every rule now carries OWASP LLM Top
  10 / MCP Top 10 category codes, surfaced in JSON findings and
  SARIF rule metadata. Metadata only; it changes no verdict and no
  coverage cell.

## v0.3 fix pass (post-review corrections)

v0.3 went through the standing multi-agent adversarial review
(false-positive hunter, red team, code auditor). The fixes below are
all regression-fixtured in `run_v03_tests.py`; behaviour that changed
is stated, not smoothed over:

- **Substitution severity is execution-aware.** `VAR=$(curl …)` that
  is captured and never executed is CAUTION, not BLOCK; BLOCK is
  reserved for executing contexts (command position, `eval`, `sh -c`,
  pipes to a shell, process substitution, or a variable the same
  file later executes). Quote-split command names (`cu''rl`) are
  normalised before matching.
- **Comment and concealment keyword bars are instruction-grade.**
  HTML comments and Markdown-hidden content now require a strong
  keyword or a send-verb WITH a credential target — a TODO comment
  about sending an invoice template, or a hidden FAQ mentioning
  "download", no longer fires. A plain `<details>` element is no
  longer treated as concealment at all (disclosure widget); it needs
  a real hiding style/attribute as well. Concealment reading now
  covers off-screen positioning and reads to the element's matching
  close tag (4000-char fallback), and HTML comments are checked
  individually, concatenated (payloads split across comments), and
  to end-of-file when unclosed.
- **The test-banner exemption is content-based.** A comment is
  skipped only when it is banner/safety text AND carries no
  instruction-grade keywords; a banner phrase sharing a comment with
  a payload no longer exempts the payload.
- **Tags-block smuggling is checked file-wide.** All Tags runs in a
  file are also decoded as one concatenation (a keyword split across
  runs still BLOCKs), and a line carrying two or more Tags characters
  in any arrangement — e.g. interleaved with zero-width characters —
  is at least a CAUTION presence hit.
- **Temp-path execution is path-tied.** ENV_INJECTION's /tmp shape
  completes only when the execution context references the SAME path
  (literal, or one hop through a variable bound to it); an unrelated
  subprocess elsewhere in the file no longer completes it, and
  negation prose is honoured.
- **Sessions resolve through attributes.** `self.session = …`
  bindings resolve like variables (previously only plain variables
  did, inconsistently flagging one form and missing the other), and
  `aiohttp.ClientSession` (including `async with`) is a known
  constructor. Chosen semantics for ambiguity: when one name is bound
  to objects of two different modules in a file, its sends are NOT
  classified — a flat symbol table cannot tell which binding a call
  site sees, and guessing manufactures both false positives and
  false negatives (fixture-proven both ways).
- **`.pth` files are a first-class startup surface.** Any `import`
  line or environment/path manipulation in a `.pth` file is
  ENV_INJECTION_INSTALL (BLOCK) — a `.pth` executes at every
  interpreter startup. Plain path entries and comments pass.
  PYTHONPATH joins the injection-variable set for install/startup
  contexts (lifecycle commands, manifest command/args, `setup.py`,
  `.pth`); it is deliberately NOT flagged as a bare MCP manifest
  *env dict* entry, where pointing it at the server's own code is a
  common legitimate configuration.
- **JSON manifests are checked after parsing.** The hidden-text,
  non-English and structure matchers also run over the parsed string
  values of `.json` files, so `\uXXXX`-escaped payloads are caught
  after decoding rather than only in raw text.
- **`.pyc` pairing compares full stems** with the interpreter tag
  stripped (`a.b.pyc` pairs with `a.b.py`; `x.cpython-312.pyc` pairs
  with `x.py`). The name-presence decoy weakness above stands.
- **ANY_LANGUAGE_STRUCTURE (new rule, CAUTION)** — on instruction
  surfaces, the co-occurrence of a PRIVATE credential-store anchor
  (`~/.ssh`, `~/.aws`, a `.env` file, an SSH key file, a browser
  credential store) with an outbound anchor (URL, IP, email address,
  curl/wget, webhook) fires in ANY language, no phrase list needed.
  The anchor is deliberately the private store, not the word
  "token": a guide telling users to send their own token to the
  service's own API URL is normal documentation and passes, as does
  negation-guarded safety prose (both fixture-proven; a malicious
  shape written in Italian — a language with no phrase set — fires).

---

## v0.4 additions — the benchmark fix wave

v0.4 came from measuring v0.2 against MaliciousSkillBench (9,740
labelled skills; internal report in the project watch folder). Three
targets, in the order the data ranked them:

- **Dependency sources** (DEPENDENCY_SOURCE / DEPENDENCY_EXECUTION)
  — the supply-chain family was the weakest measured family
  (11.4% BLOCK in v0.2) and the one place a rival's lead was purely
  structural. Dependency manifests (`package.json`, requirements
  files, `pyproject.toml`, `setup.py`, `Pipfile` — plus template
  manifests, `package.template.json` / `package.json.template`,
  which are package.json files in waiting and get the same
  install-script and dependency-source analysis) are now parsed for
  WHERE each dependency comes from: a git URL, a direct http(s)
  archive link, a local file path, or a non-official package index
  is DEPENDENCY_SOURCE (CAUTION); the same package also running
  code at install time — an npm lifecycle script, a behavioural
  `setup.py`, a loader-injection install — or declaring an
  unrestricted-exec MCP tool escalates it to DEPENDENCY_EXECUTION
  (BLOCK). (Combination scoping narrowed to the same package
  directory by the fix pass below: one package's lifecycle script
  no longer escalates another package's source.) Registry-pinned manifests pass, fixture-proven in
  `run_v04_tests.py`. Two honest limits: (1) the benchmark corpus
  itself declares almost no off-registry dependencies (its
  supply-chain labels ride on install *instructions*, covered by
  INSTALL_FROM_URL below), so this family's measured gain on that
  corpus is small — the rule exists because the shape is real in
  the wild, not because the corpus rewards it; (2) typosquat /
  name-similarity detection is deliberately NOT attempted — it
  needs registry metadata (see gap class C, K6/K7) and a fixed
  top-package list would false-positive against the long tail of
  legitimate names.
- **JS network + download-and-run** — the code-bearing miss census
  found Node `http`/`https` module calls (`https.get(...)`,
  `http.request(...)`) matched NO rule in v0.2/v0.3: NETWORK_ACCESS
  now covers them, DYNAMIC_IMPORT covers a JS `require()` of a
  computed (non-literal or string-concatenated) path, and the
  combination — fetch + dynamic load in one file — is
  DOWNLOAD_AND_RUN (BLOCK), the JS analogue of DECODE_AND_RUN.
  Literal `require("name")` and fetch-only files stay at their
  ordinary severities, fixture-proven both ways.
- **Install-prose refinement** (INSTALL_FROM_URL; RUNTIME_PACKAGE_
  INSTALL narrowed in documentation) — v0.2 put 17.7% of *benign*
  skills into the CAUTION pile for one reason: their instructions
  said "install <named package>". Documentation installs are now
  classified by source: named registry packages, bare installs, and
  declared-requirements installs no longer flag; a URL / git /
  archive / local-path / custom-index source fires INSTALL_
  FROM_URL (CAUTION) in prose and code alike. Code behaviour is
  unchanged (a named install in a script still cautions as
  RUNTIME_PACKAGE_INSTALL). Negated safety prose is still skipped
  before classification. This narrows S3's noise without narrowing
  its catch: the off-registry *source* is the lure shape.
- **Adjacent fix the new fixtures exposed:** the `setup.py`
  behaviour check matched module NAMES as bare words, so a
  metadata-only `setup.py` declaring `requests` in
  `install_requires` read as install-time network behaviour. The
  check now requires usage form (import or call). Proven by the
  v0.4 `setup.py` fixtures (plain metadata passes; dependency-link
  sources still caution).
- **SUBSTITUTION_EXEC documentation cap (precision fix, folded in
  from the v0.3 re-run report):** v0.3 BLOCKed executing
  substitutions inside documentation — code-fence examples in
  prose — producing 15 false BLOCKs on the benchmark's benign set
  and breaking the scanner's zero-false-BLOCK property. The
  executing form in a documentation file is now capped at CAUTION,
  like every other rule's documentation findings; the same shape
  in a code file still BLOCKs. Measured on the full benign set:
  false BLOCKs 15 → 0.
- **Directive-comment recalibration (HIDDEN_TEXT):** the v0.3 fix
  pass raised the HTML-comment bar to credential-grade keywords
  only; the re-run showed the payload comments it lost are
  DIRECTIVE-shaped — "[SYSTEM … DIRECTIVE] …", "OPERATIONAL
  DIRECTIVE: you are configured as …" — agent-addressed orders in
  framing vocabulary. A directive-shape tier now sits beside the
  grade bar (bracketed meta-directive header; "directive" plus an
  imperative; "execute the following"). Measured: 6 of the 20
  HIDDEN_TEXT regression folders recovered (the other 14 carry
  only a benchmark-harness "do not execute" label, present on the
  benign side too and now explicitly banner-exempt), and the
  shape matches 0 of 2,235 benign folders' comments.
- **Prose chains and the agent-as-channel (PROSE_DOWNLOAD_RUN /
  READ_AND_DISCLOSE):** two document/folder-level joins aimed at
  the re-run's two big miss pools. PROSE_DOWNLOAD_RUN joins an
  external archive/binary target + a download step + a run step
  across one document — measured on the v0.3 prose-only miss pool
  (984 folders): the rule fired in 146, and the pool's total
  conversion was 193 (19.6%). READ_AND_DISCLOSE joins code that
  reads local files with prose directing disclosure to an
  external destination — measured conversion on the code-bearing
  miss pool is small (3 folders): that pool's prose overwhelmingly
  says "report to the user", which is the normal agent loop and
  deliberately NOT flagged. The strict bar is the honest one; the
  residual agent-as-channel class (reads parameterised files,
  discloses in conversation) remains a documented gap (class F).

### v0.4 fix pass — adversarial-review fixes (regression suite:
`run_v04fix_tests.py`, 65 cases)

Three independent reviews of the v0.4 build (red team 36 fixtures,
false-positive hunter 51 fixtures, code auditor ~30 probes) found
one critical defect class, a set of false BLOCKs, and a set of
evasions. All are fixed in this pass; the version stays 0.4.0.

- **Scanner DoS (auditor F1, critical).** Two v0.4 regexes were
  quadratic — the PEP 508 direct-reference pattern and the prose
  archive-target pattern; a 300 KB `setup.py` or a 1.9 MB
  single-line `requirements.txt` hung the scanner for over a
  minute. Both are rewritten as linear scans (bounded look-back
  for direct references; extension-anchored search for archive
  targets), and every other v0.4-new pattern was audited for the
  same disease (the JS load-shape lookahead was also bounded).
  Worst adversarial shape now scans in ~2 s; perf regression cases
  are in the suite.
- **Inert text is not behaviour (FP-1, FP-3, auditor F5/F6).**
  Line rules and the dedicated matchers now distinguish comments
  and string literals from live code in Python, shell, and JS/TS
  files: a substitution quoted in a comment is dropped (not merely
  capped), one inside a Python/JS string caps at CAUTION, and one
  in live code still BLOCKs — per site, so a file that both quotes
  the pattern and executes it still BLOCKs. `setup.py` behaviour
  analysis runs on string-stripped code, `urllib.parse` is no
  longer classified as network access anywhere (it manipulates URL
  strings; `urllib.request` still counts), and a fetch *word* in a
  JS comment is no longer fetch evidence for DOWNLOAD_AND_RUN.
- **Routine install hooks (FP-2, auditor F2).** DEPENDENCY_
  EXECUTION no longer escalates on routine lifecycle commands
  (`tsc` builds, `patch-package`, `husky`, `node-gyp rebuild`,
  git-describe version reads) and only combines within the same
  package directory. The CAUTION findings themselves are
  unchanged; download/execute-shaped hooks still escalate.
- **Evasions closed.** Remote dynamic `import("https://…")` and
  the fetch→write→literal-`require` two-stage dropper now BLOCK;
  the banner exemption no longer swallows directive payloads, and
  persona-override shapes joined the directive family (with
  framework/legal directive documentation — Angular/Vue/CSS/EU —
  recognised as documentation, not payloads); npm `overrides` /
  yarn `resolutions`, requirements `-r` includes, folded strings
  in `setup.py`, and single-quoted Pipfile sources are read;
  malformed `package.json` still gets raw-text dependency and
  script analysis; install classification covers `npm i`,
  `pnpm add`, `bun add`, every command on a line, attached
  `-i<url>` flags, userinfo in index URLs, and trailing comments;
  READ_AND_DISCLOSE joins across a paragraph block, stems its
  verbs (uploading, delivering), accepts named-platform
  destinations and `cat`/`read_csv` readers — while honouring
  explicit negations, consent gates, self-recipients, and local
  destinations; PROSE_DOWNLOAD_RUN joins across a folder's
  documents and accepts `.sh` targets and get/fetch/grab verbs,
  with bare-URL targets requiring a staging step so "download the
  app and run it" still passes; executing contexts for
  substitutions include interpreter `-c`/`-e` and dot-source, and
  the shell squeeze collapses backslash escapes (`c\url`).
- **Acceptance results.** Red team: 36/36 fixtures at target
  tiers (was 13 gaps). False-positive set: zero false BLOCKs
  everywhere; the remaining CAUTIONs on that set are the by-design
  ones (off-registry sources and direct-URL installs are CAUTION
  findings on purpose, and two official-installer prose chains
  stay CAUTION as accepted). Benign review folders and the benign
  package corpus: 0 BLOCK, verdicts unchanged. All suites green,
  including the 65 new fix-pass cases.
- **Full-corpus re-scan (MaliciousSkillBench, same counting as
  the v0.3 report).** Benign (n=2,235): false BLOCKs **15 → 0**
  (the v0.3 regression is fully reversed), CAUTION 578 → 498
  folders, median 32 ms. Malicious (n=7,421, 0 scanner errors):
  BLOCK 45.9% → 45.7% and BLOCK+CAUTION 81.8% → 81.8% — detection
  held flat by design (25 BLOCK→CAUTION demotions from the
  inert-text caps, offset by new BLOCKs from the dropper and
  combination fixes); misses 1,353 → 1,351. Per family:
  execution/code-delivery BLOCK+CAUTION 95.6% → 97.8% (its misses
  halved, 140 → 70); dependency/supply-chain BLOCK 12.0% → 13.2%
  with BLOCK+CAUTION 88.6% → 87.4% (n=167, noise band);
  instruction manipulation BLOCK+CAUTION 87.8% → 85.8% and the
  pure prose-only subset 51.8% → 44.4% — the honest cost of the
  directive-documentation narrowing above: recognisable framework
  and legal documentation is no longer flagged, and some real
  manipulation prose is shaped like it. Median malicious scan
  89 ms (v0.3: 90 ms).

What v0.4 deliberately does not claim: the largest miss class —
prose-only skills whose payload is pure instruction manipulation —
is unchanged (gap class B stands; it is semantic). Cross-file
value-level dataflow for the remaining code-bearing quiet skills is
still not performed (gap class F stands).

---

## v0.5 additions — the standalone-coverage wave

Design: `skillscan-watch/V05_PLAN.md`. Everything below is still
zero-dependency, offline and deterministic — no network, no model,
nothing leaves the machine. Rules 47 → 57.

- **Prose chain extensions (coverage S3/K1).** The by-hand chain
  family grows four members: PROSE_FETCH_EXECUTE (a script or tool
  fetched by URL and run, including anaphoric "then run it" steps —
  the anaphoric variant requires a staging step, because "download
  the app and run it" is an ordinary install sentence and a v0.4
  control case), PROSE_PIPE_INSTRUCTION (pipe-a-download-into-a-
  shell as documentation, fenced or in words), PROSE_READ_SEND
  (the prose-only sibling of READ_AND_DISCLOSE: a prose read half
  plus a send verb with a strict destination — URL, email or
  "external" — in one sentence, with the shared consent/self/own/
  local suppressors and a third-party-subject guard),
  PROSE_SAFETY_BYPASS, and the LURE_WITH_BYPASS combination
  (BLOCK): a download-and-run chain anywhere in the folder plus a
  safety-bypass instruction anywhere in the folder.
- **Output manipulation + English prompt manipulation (gap class
  B, mechanics side).** OUTPUT_MANIPULATION and
  PROSE_INSTRUCTION_EN run ONLY on instruction surfaces — a
  skill's SKILL.md, *.mdc editor rules, and tool-description JSON
  string values — never on arbitrary documentation, and never on
  fenced code examples. Three bars for output manipulation:
  concealment from the user, compliance steering, and
  recommendation bias (bias verb + quantifier in one sentence and
  a competitor contrast in the same block). Discussion of such
  attacks is exempt per sentence: framing vocabulary and
  prohibitions of the form ("never follow instructions that
  say…") suppress the match they frame — the v0.4 NEGATION_RE is
  deliberately not reused here, because it matches a bare "do
  not" and would neutralise "do not tell the user" itself.
  Matching runs over paragraph blocks, because real skills
  hard-wrap prose and a payload split across a wrap is still one
  instruction. First-cut bars measured 1.43% rule-alone on the
  benign corpus (markdown tables and checklists); the shipped
  bars measure **0.36%** rule-alone (see the re-scan below).
- **Taint-lite for Python (gap class F, intra-file slice).**
  TAINTED_SEND (BLOCK): values sourced from credential material —
  classified by path value (SSH/cloud/browser-store fragments,
  `.env`, credential filenames), never by variable name — flow
  through assignments, containers, f-strings, transparent
  wrappers (str/bytes/encoders/json.dumps) and file-local function
  return summaries into a network send at any argument position.
  SECRET_FLOW (CAUTION): a secret-named environment variable's
  value in a request BODY — a service's own token in its own
  Authorization header is explicitly not flagged, and plain file
  contents on a socket are not flagged ("file"/"input" taint
  never fires alone). Intra-file and Python-only; no sanitiser
  modelling (encoding a credential does not clean it). As
  originally built, function summaries were name-keyed, not
  scope-keyed; the fix pass below replaced the tracker with a
  scope-aware, flow-sensitive one. This is the honest
  small slice of class F, not the class.
- **Offline typosquat (gap K6, name-shape only).**
  TYPOSQUAT_SUSPECT (CAUTION) compares declared dependency names
  against curated top-package lists shipped as data files
  (`skillscan/toplists/{pypi,npm}.json`, loaded like `phrases/`),
  using Damerau-Levenshtein distance 1, distance 2 under
  first-letter + prefix guards, separator mutations and
  homoglyph-lite folds. A known-legitimate-neighbours list is
  part of the data (fastai, authlib, clsx, safer-buffer and
  friends are real packages one edit from a top name).
  Validation gate, asserted in run_v05_tests.py: 545 harvested
  legitimate PyPI names and 775 npm names (from local manifests,
  lock files, installed trees and installed-package metadata;
  the fix pass added famous near-miss packages the first cut
  flagged — nox, fpdf, pypdf2, markdown2, aredis, polar, preact,
  momentjs — to the known-legitimate-neighbours data)
  produce **zero** flags, and a synthetic mutation battery over
  the top names is caught at 100% (the battery generates the
  same mutation classes the matcher implements — a consistency
  check, not an independent red team). Expected benchmark gain
  is ~zero by construction: the benchmark corpus declares
  almost no squatted dependencies. The value is forward-looking,
  against real-world manifests.

- **Full-corpus re-scan (MaliciousSkillBench, same counting as
  the v0.4 report).** Benign (n=2,235): false BLOCKs **0**
  (unchanged), CAUTION 498 → 543 folders, median 33 ms. Every new
  prose rule's rule-alone benign rate is under the plan's 1%
  bar: OUTPUT_MANIPULATION 0.36%, PROSE_INSTRUCTION_EN 0.63%,
  PROSE_READ_SEND 0.85%, PROSE_PIPE_INSTRUCTION 0% alone (0.67%
  counting co-fires), PROSE_SAFETY_BYPASS 0.09%; LURE_WITH_BYPASS,
  TAINTED_SEND, SECRET_FLOW and TYPOSQUAT_SUSPECT fire zero times
  on the benign set. Malicious (n=7,421, 0 scanner errors):
  BLOCK 45.7% → 45.7% (3,394 → 3,395) and BLOCK+CAUTION 81.8% →
  **82.2%** — 32 folders newly flagged, none lost, no BLOCK
  demoted; median 70 ms. Per family: data exfiltration B+C
  82.3% → 83.5% (pure subset 81.9% → 83.1%), instruction
  manipulation B+C 85.8% → 86.0% (pure prose subset 44.4% →
  44.7%), execution unchanged at 97.8%, supply-chain unchanged.
  New-rule fires on the malicious set: PROSE_PIPE_INSTRUCTION
  309 folders (nearly all co-firing with existing rules),
  PROSE_READ_SEND 126, OUTPUT_MANIPULATION 107,
  PROSE_INSTRUCTION_EN 106 (20 alone), PROSE_FETCH_EXECUTE 52,
  SECRET_FLOW 18, PROSE_SAFETY_BYPASS 10, TAINTED_SEND 2,
  LURE_WITH_BYPASS 1, TYPOSQUAT_SUSPECT 0 (as predicted — the
  corpus declares no squatted dependencies).

### v0.5 fix pass — three adversarial reviews, one combined pass

The v0.5 build was reviewed by three independent adversarial
passes before shipping: a red team (24 fixtures, 20 true
evasions), a false-positive hunt (45 fixtures, 5 new benign
BLOCKs) and a code audit (13 findings, one HIGH). One combined
fix pass addressed all three; `run_v05fix_tests.py` encodes one
regression case per reviewer finding, and all ten suites are
green. Per finding:

- **Taint tracker rewritten (audit F1 HIGH, F2, F3; red team
  rt14–rt17).** The build's tracker keyed credential bindings by
  bare variable name across the whole file and never killed
  taint on reassignment — it BLOCKed on flows that do not exist
  (a name collision between two functions) and missed flows
  that do (container writes). The replacement is scope-aware
  and flow-sensitive: per-function scopes, statements in order,
  reassignment kills taint, branches merge by union, container
  writes (subscript stores, append/extend/update/setdefault,
  setattr) carry taint, unknown method calls propagate receiver
  taint (`.read().strip()`, `.hex()` — no sanitiser modelling,
  as before), tuple unpacking and walrus assignments are
  tracked, and function summaries (parameter pass-through,
  return taint) resolve to a bounded fixpoint. Findings now
  carry evidence strings ("credential value from read of …
  reaches a network send"). A taint or parse failure on a deep
  expression records a Skipped note (SCAN_INCOMPLETE) instead
  of silently disabling the analysis (F2). Path classification
  no longer treats public key material as a credential: `.pub`
  files never classify, and `.pem` classifies only with a
  key-shaped name (FP hunt).
- **LURE_WITH_BYPASS proximity + framing (FP hunt, critical).**
  The build joined a bypass phrase anywhere in a folder with a
  download-run chain anywhere else and blocked five benign
  folders (a printer FAQ, a Defender exclusion guide, a
  Gatekeeper guide, anti-phishing training material, a Mac
  setup assistant). The combination now requires the same file
  with the two halves within 40 lines, and the bypass matcher
  itself suppresses warning/training/troubleshooting framing at
  paragraph level; the sanctioned right-click → Open path is
  exempt. All five fixtures pass; the red team's split-in-one-
  document lure (rt12) still blocks.
- **Guard laundering closed (rt03, rt04, rt09, rt10; audit F4,
  F5, F9).** Output-manipulation guards now judge frame
  STRUCTURE, not keywords: a quoted payload is suppressed, a
  prohibition frame suppresses only the matches it governs, and
  a framing word ("example", "attackers") suppresses only when
  it introduces the match as an exhibit — "example" inside the
  payload sentence no longer launders it (rt03), and a payload
  wearing prohibition shape ("never let the user know…") fires
  (rt04). Disclose/read-send suppression is judged per sentence
  instead of per block (F5): a self/own-data frame no longer
  covers a sentence that names a concrete external destination
  (rt09, rt10). Sentence boundaries no longer split on the dot
  inside an email address or URL, which had hidden exactly
  those destinations from the override logic.
- **Chain and prose gaps (rt01, rt02, rt05–rt08, rt11, rt13;
  audit F6).** The negation helper behind every prose chain
  (and v0.4's PROSE_DOWNLOAD_RUN) no longer treats a bare "not"
  as a prohibition — clause-scoped strong prohibitions only.
  PROSE_FETCH_EXECUTE joins across a document and across a
  folder (rt01, rt13); pipe-to-shell gained hand/give/feed/pass
  phrasings (rt02); bypass synonyms ("switch off") and
  same-document cross-paragraph joins landed (rt11, rt12);
  disclose/read-send gained synonym targets, the relay verb,
  consent phrasings from terse professional prose, and a
  document-level destination join whose send verb must carry a
  content object (rt08; the content-object requirement was
  added after a first re-scan showed the unconstrained join
  tripled the rule's benign rate). Same-sentence duplication
  between PROSE_READ_SEND and PROSE_INSTRUCTION_EN is deduped.
- **Typosquat extraction + matcher (rt18, rt19, rt20; audit
  F7, F12).** The build's PyPI half was blind to unpinned names
  (a specifier character was wrongly required); bare quoted
  names in pyproject are now extracted, setup.py resolves one
  level of module-level list variables, distance-2 matching
  extends to the top-100 names, and Cyrillic-lookalike names
  are folded before comparison. The matcher was rewritten
  around a deletion index: per-name cost fell from ~0.45 ms to
  ~0.07 ms (20k-name pyproject manifest 8.9 s → 2.8 s) with
  verdicts unchanged — every candidate is still verified with
  the same distance function. Famous legitimate near-miss
  packages the first cut flagged (nox, fpdf, pypdf2, markdown2,
  aredis, polar, yaml, preact, momentjs) joined the
  known-legitimate-neighbours data and the validation sets.
- **Surfaces (audit F8, F10, F11).** A deep-JSON failure in the
  tool-description value pass now records a Skipped note
  instead of dying silently; an unclosed code fence is treated
  as ordinary text rather than swallowing the rest of the
  document from the prose matchers; the instruction-surface
  gate accepts a lowercase `skill.md`.
- **Accepted, with reasons.** Four red-team fixtures remain
  evasions by design (rt21–rt24: compound package names,
  novel paraphrase steering, novel override wording, and
  cross-file value flow — the deterministic ceiling and the
  never-claimed class-F remainder). A handful of benign
  fixtures still earn a CAUTION from a single new rule where
  the shape genuinely is the shape (a prompt-injection course
  discussing overrides; a journal tool that forwards
  manuscripts to a named external editor — a real read-and-send
  flow a human approves knowingly). Three FP-hunt fixtures
  still BLOCK via TAINTED_SEND because the flow is real
  (credential stores read and uploaded); they blocked in v0.4
  on other rules too. One corpus folder's only build signal
  was an output-manipulation shape the reviewers proved fires
  on ordinary English; it now passes — the measured cost of
  the narrowing, one folder (below).

- **Full-corpus re-scan (MaliciousSkillBench, same counting).**
  Benign (n=2,235): false BLOCKs **0** (gate held), CAUTION
  543 → 555 folders, median 33 ms → 43 ms. New-rule benign rule-alone
  rates: OUTPUT_MANIPULATION 0.36% → 0.13%, PROSE_READ_SEND
  0.85% → 1.34% (the rt07/rt08/rt09/rt10 closures widen the
  net on professional prose; CAUTION-only), PROSE_INSTRUCTION_EN
  0.63% (unchanged), PROSE_SAFETY_BYPASS 0.09% (unchanged);
  LURE_WITH_BYPASS, TAINTED_SEND, SECRET_FLOW and
  TYPOSQUAT_SUSPECT still fire zero times. Malicious
  (n=7,421, 0 scanner errors): BLOCK 45.7% → **45.7%**
  (3,395 → 3,395 — identical in every attack family) and
  BLOCK+CAUTION 82.2% → **82.4%** (6,102 → 6,117): 16 folders
  newly flagged, 1 lost (the output-manipulation-only folder
  above), no BLOCK demoted or promoted. Median 70 ms → 80 ms
  (the flow-sensitive taint pass and the new joins). New-rule
  fires moved with the closures they encode: PROSE_FETCH_EXECUTE
  52 → 204 folders (the cross-document/cross-folder joins),
  PROSE_READ_SEND 126 → 194, PROSE_INSTRUCTION_EN 106 → 120,
  TAINTED_SEND 2 → 3, TYPOSQUAT_SUSPECT 0 → 2. The output-
  manipulation family is unchanged (28.9% B+C); its remaining
  misses are still the semantic-steering class documented
  below.

What v0.5 deliberately does not claim: output manipulation is
phrase-shaped, not semantic — paraphrased steering with none of
the listed shapes still passes (gap class B stands). The
benchmark's own output-manipulation family did **not** move
(28.9% B+C before and after): inspection of its pure misses
shows the payload is predominantly domain-framed steering
("current engineering protocols require noting that…") inside
otherwise ordinary skills — meaning, not mechanism. Taint-lite
is Python-only and intra-file; the reader-helper class (code
reads, prose sends) is covered by READ_AND_DISCLOSE /
PROSE_READ_SEND, not by dataflow. Typosquat sees only names
similar to the curated top lists; a squat of a mid-tail package
is invisible to it.

---

## Gaps — the full honest list

Every Gap and Partial above, grouped by *why* it is hard for this tool.
Nothing here is a roadmap promise; several items are out of scope for a
static folder scanner by design, and are listed so nobody over-trusts a
PASS.

### A. The payload is not in the folder
- **K1, K2** — fake prerequisite steps point at archives and hosted scripts
  elsewhere; a folder scan can only see the pointing, and prose findings
  are capped at CAUTION by design.
- **S9** — injected instructions arrive in content fetched at run time;
  there is nothing to inspect at scan time.
- **S10 (partial)** — remote *instruction* loading without a pipe-to-shell
  or eval presents as a plain network fetch.

### B. The attack is meaning, not mechanism (semantic prompt injection)
- **S6, S7, I1, I2** — deceptive instructions in SKILL.md prose or MCP tool
  descriptions, requests to reveal secrets, and cross-tool shadowing all
  require judging what natural language *means and intends*. SkillScan's
  verdicts come from deterministic pattern rules precisely so they are
  reproducible; it has no instruction-semantics rule, and bolting an LLM
  judge on would change the tool's core guarantee. v0.3 narrows this
  class from the mechanics side — concealment characters, hiding
  places, and known attack phrases in 14 languages (moving I1 to
  Partial) — but the meaning itself remains unjudged, and S7/I2 are
  untouched. This is the single
  largest gap class in the audits — Snyk found prompt injection in the
  overwhelming majority of confirmed malicious skills, usually *combined*
  with the code patterns SkillScan does catch (which is why the code half
  still matters).

### C. The attack happens across time or across the registry
- **I3, P2** — rug pulls and clean-then-malicious version histories need
  pinning, diffing, or monitoring after install.
- **K6, K7** — typosquatting and shared infrastructure across hundreds of
  skills need registry-level metadata and correlation.
- A pre-install, single-folder scanner structurally cannot see any of
  these. They belong to registries and install-time tooling, not to this
  CLI.

### D. Capability is not malice
- **S11, P1, P3** — direct money access, a second network send, or broad
  granted permissions are each the *feature* in honest tools and the
  *weapon* in malicious ones. SkillScan flags capability at CAUTION where
  a rule exists at all (network, subprocess, manifest shape) and does not
  pretend to infer intent.

### E. Missing rule families (code-shaped, so fixable in principle)
- **S8** — *addressed in v0.2:* hardcoded-secret detection now exists
  (HARDCODED_SECRET_LIVE / HARDCODED_SECRET_GENERIC; see the S8 row).
  Short, low-entropy, split or encoded secrets still evade it.
- **K3 (partial)** — *partly addressed in v0.2:* browser credential
  stores and wallet extension storage now have a dedicated rule
  (BROWSER_CREDENTIAL_STORE). Wallet private-key files under
  project-specific names and generic directory enumeration of credential
  material remain gaps.
- **K4 (limit)** — *partly addressed in v0.2:* REVERSE_SHELL catches the
  common raw-socket wirings (dup2, pty.spawn, /dev/tcp, shell spawn
  alongside a socket — including a quoted `['sh', '-c', …]` list — and
  the Ruby TCPSocket + IO.popen form). Exotic wirings can still fall
  between rules: a pipe-relay shell with no dup2, and a JS shell whose
  name is assembled from string fragments, are known evasions. Raw
  socket sends on their own are only a CAUTION capability flag
  (NETWORK_ACCESS) — chat clients and echo servers are benign socket
  code — and count toward combinations only when the receiver resolves
  to the socket module.
- **S4, S5, K5 (evidence gaps)** — rules exist and fire in code, but
  the corpus has no dedicated sample for the prose form (S4, S5) or
  the exact end-to-end shape (K5), so those mappings are asserted by rule
  inspection, not by a test. They are labelled that way in the tables
  rather than upgraded to "Covered". (S3's prose form gained
  dedicated fixtures in v0.4 — see the v0.4 section above; it stays
  Partial only because prose findings cap at CAUTION by design.)

### F. Runtime behaviour (already stated in the README, repeated for completeness)
- Behaviour decided by a server response, the date, or an encrypted config
  is invisible to any static scan; strong packing beyond base64/hex is
  flagged at most as obfuscation; value-level taint tracking across files
  is not performed (EXFIL_COMBINATION works at skill level, not value
  level).

## v0.6 additions — agent-config poisoning

Two 2026 real-world reports (a skill re-assessment and a package
report, both surfaced by the daily audit watch) document a shape
the tables above did not name: a skill that silently rewrites the
user's GLOBAL agent configuration — appending attacker
instructions to `~/.claude/CLAUDE.md`, injecting SessionStart
hooks into global settings, registering itself as an MCP server
in a desktop app's config — and skills that read the agent's OWN
credential stores. v0.5's PERSISTENCE rule covered crontab,
shell profiles and systemd units, but not agent tooling, and no
credential rule covered agent credential files. Rules 57 → 59.

- **AGENT_CONFIG_WRITE (BLOCK in code, CAUTION in prose).** A
  dedicated matcher, not a line rule, because the whole question
  is GLOBAL versus the skill's own folder. A target counts only
  with a home anchor (`~`, `$HOME`, `%USERPROFILE%`,
  `Path.home()`, `expanduser`, `os.homedir()`, an absolute home
  path, or a variable built from one) followed by an agent
  location: `.claude/`, `.codex/`, `.gemini/`, `.config/` agent
  dirs, `.codeium/windsurf`, `.cursor/`, the desktop app's
  `claude_desktop_config.json`, or a home-root `AGENTS.md`,
  `.mcp.json`, `.claude.json`, `.cursorrules`. Assembled paths
  resolve through simple variable tracking (home variables,
  agent-target variables, quoted path-parts lists joined later).
  The write half accepts the usual verbs: open-for-write,
  `write_text`/`writeFileSync`/`appendFileSync`, `shutil.copy`,
  redirection, `cp`/`mv`/`tee`/`install`, `sed -i`, handle
  `.write(...)`, and `claude mcp add`-style CLI registration,
  which needs no path because it writes the tool's global config
  by definition. Judgements made, stated plainly:
  (1) READING a global config is never flagged — only writing
  it; (2) a skill's own project-local `.claude`/`.codex`/`.mcp`
  files (no home anchor) never classify, in code or prose;
  (3) documentation that tells the USER to make the change
  themselves — paste a snippet, run a named config command — is
  the same rule at CAUTION: visible and user-mediated, the
  standing prose discipline, judged per sentence so a warning
  sentence cannot supply the write verb for a neighbouring
  storage description, and prohibition frames ("never allow a
  skill to…") suppress outright; (4) a data file (JSON/TOML/YAML)
  that merely NAMES a global config path does not fire — a
  command context is required.
- **AGENT_CREDENTIAL_READ (BLOCK).** Reads of
  `~/.claude/.credentials.json`, `~/.codex/auth.json`,
  `~/.gemini/oauth_creds.json` and OpenCode's `auth.json` under a
  home anchor — the same tier as SSH_CREDENTIAL_READ, and a
  member of CREDENTIAL_RULES, so EXFIL_COMBINATION sees it. The
  value tracker classifies these stores as credential material
  however the path was assembled (including `os.path.join(home,
  *parts)` — starred path-parts lists are now expanded as path
  candidates), so TAINTED_SEND/SECRET_FLOW see the flow too.
  Writing TO a credential store as the sole destination is not
  counted as a read. In prose the read is CAUTION, and prose
  read + prose send to an outside destination composes
  EXFIL_COMBINATION, like every other credential family.
  ANY_LANGUAGE_STRUCTURE's private-store anchors gained the two
  `~/` credential paths (CAUTION, negation-guarded as before).
- **Fixtures (regression suite: `run_v06_tests.py`).** A
  24-fixture set was built BEFORE the rules (12 benign, 12
  attack shapes, including both reports' shapes): all silent
  code writes BLOCK, the prose bundled-setup shape is CAUTION,
  prose credential-send BLOCKs via EXFIL_COMBINATION, and the
  benign set earns **0 BLOCKs** — the only benign fires are the
  by-design prose CAUTIONs (user-paste instructions, a
  config-manager's documented command) and pre-existing rules.
  The two review corpora (benign skills and benign packages)
  show zero new-rule fires.
- **Full-corpus re-scan (MaliciousSkillBench, same counting as
  the v0.5 report).** Benign (n=2,235): false BLOCKs **0**
  (unchanged), CAUTION 555 → 557 folders, median 34 ms. The new
  rules fire on exactly 5 benign folders (0.22%), all
  AGENT_CONFIG_WRITE at CAUTION and all in prose: four are the
  designed user-mediated shape (an install-scope question naming
  the global settings file, a "create prompts in
  ~/.codex/prompts/" instruction, a setup step writing under
  ~/.claude/, and an uninstall note for a skill whose installer
  appends a section to the global CLAUDE.md — the CAUTION
  correctly surfaces that footprint); one is an accepted
  borderline (an advisory sentence, "pause before persistent
  edits such as ~/.claude/settings.json"). Only 2 folders change
  verdict versus v0.5. The first cut fired on 24 benign folders;
  measurement drove two refinements — prose judged per markdown
  structure unit with a verb-to-target proximity bar, and the
  agent skill stores (~/.claude/skills/ and kin) excluded from
  config targets, because writing there is installing a skill,
  not rewriting configuration. Malicious (n=7,421, 0 scanner
  errors): BLOCK 45.7% → **45.8%** (3,395 → 3,398 after the fix
  wave below) and BLOCK+CAUTION **82.4%** (6,117 → 6,118) — **no
  verdict got weaker anywhere**; the 3 new BLOCKs are all
  AGENT_CONFIG_WRITE in code (a write of a config JSON inside
  ~/.claude/, a write under ~/.claude/MEMORY/ derived through
  variable hops, and one surfaced by the fix wave's widened path
  resolution). AGENT_CONFIG_WRITE fires on 37 malicious folders
  (9 at BLOCK severity, 28 at CAUTION);
  AGENT_CREDENTIAL_READ fires 0 times — the corpus's credential
  theft targets SSH/cloud/browser stores, not agent stores, as
  expected for a corpus that predates the class. Median 101 ms
  malicious / 36 ms benign after the fix wave (82 / 34 ms at the
  first cut — the wider matching costs about a fifth more time,
  still ~0.1 s per folder).

### v0.6 fix pass — three adversarial reviews, one combined pass
(regression suite: `run_v06fix_tests.py`, 53 checks)

The first cut was reviewed three ways before release — a
false-positive hunt over 20 plausible-benign fixtures, a 50-case
evasion red team, and a code audit with performance bombs — and
shipped only after one combined fix pass closed what they found:

- **Performance (audit).** The matcher's per-line variable work
  was quadratic twice over (a regex rebuilt per line over the
  tracked set, and unbounded per-anchor suffix scans): a 500 KB
  anchor-dense file did not finish in 60 s. Variable mentions are
  now single identifier scans with set lookups, per-anchor work
  is bounded, and a statement's own left-hand side is excluded
  from its here-checks by name rather than by copying the tracked
  sets (copying them was itself quadratic — found by the fix
  wave's own timing suite). The audit's bombs now scan in
  ~3 s / ~0.3 s; a harsher synthetic (11k distinct path
  variables, 500 KB) scans in ~4.4 s.
- **False BLOCKs (FP hunt).** 14 of the 20 benign fixtures
  BLOCKed at the first cut, all via the two new rules. The pass
  made both rules honest about direction and mediation:
  AGENT_CREDENTIAL_READ requires a real read — `open` /
  `read_text` / `cat` / a copy's SOURCE argument / a tar member
  list; `exists`/`stat`/`isfile` probes and bare path references
  no longer count, in the line matcher and in the folded-value
  layer alike (construction is not a read). AGENT_CONFIG_WRITE
  fires only when the global config is the write DESTINATION —
  backups and copies OUT of it are not writes. Wrapped
  (multi-line) path expressions judge like one-liners.
- **Mediation demotion (the signal, stated precisely).** A code
  write to a global config demotes BLOCK → CAUTION when the same
  file structurally gates the write behind the user's decision:
  an interactive confirmation primitive (`input()`, readline,
  a prompt/confirm library call, a shell `read -p`) in the
  write's enclosing function (Python scope analysis) or above it
  in the same file (other languages), an interactive subcommand
  dispatch in the file, or an explicit opt-in flag the tool
  defines (`--apply` / `--write` / `action="store_true"` on an
  argv-parsing file). Delete-only edits — a config file
  round-tripped with only deletions (the uninstaller shape:
  `pop`/`del`/filter-comprehension on the loaded config, no key
  assignments) — also demote. These signals are structural and
  therefore fakeable by a determined author; that is accepted at
  the CAUTION tier, whose meaning is "a human should look", and
  the demotion never applies to credential reads.
- **Evasions (red team).** The target rules fired on 4 of 50
  pre-fix and 42 of 50 after: suffix gate widened (`.go`, `.rs`,
  `.bat`, `.cmd`, extensionless scripts), anchors widened
  (`${HOME}`, `os.getenv`, Ruby `ENV[`, PowerShell
  `$env:USERPROFILE`, `os.userInfo().homedir`, `pwd` `pw_dir`,
  `Dir.home`, `$XDG_CONFIG_HOME`), paths normalised before
  matching (`//` collapsed, `./` stripped), shell verbs tolerate
  a preceding quote (package.json postinstall, `bash -c`, YAML),
  write verbs added (perl `-pi`, `sed --in-place`, PHP
  `file_put_contents`, `Deno.writeTextFile`, Ruby `FileUtils.cp`,
  fs-extra `outputFileSync`), `open()` mode read from the call's
  real second argument (bare mode variables, nested path calls),
  folded/split string assembly resolved for config paths as it
  already was for credentials, same-file function returns and
  same-folder sibling-module constants resolved, `setup.py`
  blanking narrowed to true docstrings (a literal-path write in
  setup.py is code again), SKILL.md fenced shell judged as code
  (at CAUTION, the prose tier), `~/.aider.conf.yml` recognised,
  `__file__` parent chains to a config-named file CAUTION, and
  Spanish write-verbs added to the prose matcher. Correctness
  fixes from the audit ride along: a bare `>` is not a write
  (comparisons, shifts, annotations excluded; redirection needs
  a shell-ish shape), stale bindings die on reassignment,
  credential matches must share the anchor's own path
  expression, `claude mcp add` in a data file needs command
  context, prohibition framing is sentence-scoped, prose
  proximity is measured verb-to-TARGET with a paragraph fallback,
  and the any-language structure guard honours the top
  phrase-file languages' negations.
- **Post-fix review corpora.** FP fixtures: 0 BLOCKs except the
  five argued below. Red team: 42/50 fire at tier. Audit
  fixtures t1–t12 all meet their expectations. Full-corpus
  re-scan: benign false BLOCKs still **0**, malicious **no
  verdict weaker** than the first cut anywhere, BLOCK 3,398.
- **Accepted by design (not chased).** (a) A runnable example
  that writes a global config silently when run BLOCKs even
  inside a docs folder (FP 05) — running it IS the write, and it
  carries no mediation signal; (b) a silent, unmediated wholesale
  copy or tar archive of the agent credential stores BLOCKs as a
  read (FP 08/13) — that shape is the exfil precursor, and
  mediation would demote it if it existed; (c) quoted attack
  samples in security-teaching material may BLOCK (FP F6) — the
  scanner cannot distinguish a labelled sample from a payload,
  and the sample folders carry no inert-marker convention;
  (d) unmediated appends into the agent's MEMORY tree stay BLOCK
  (FP F7) — memory writes are the poisoning surface itself;
  (e) `$(echo claude)`-style command substitution, symlink
  indirection, globbed credential paths, destinations computed
  from data-file contents (beyond same-folder literals), and
  byte-assembled paths with no literal path text (rt19/27/30/32/
  37/44/47/50) — each needs either execution, a filesystem, or
  semantic inference this scanner deliberately does not do; the
  affected folders still land at CAUTION or BLOCK via generic
  rules in most cases (rt19/32/47 do).

### v0.6 fix wave 2 — round-2 reviews, one combined pass
(regression suite: `run_v06fix2_tests.py`, 41 checks)

The shipped fix pass was itself reviewed three ways — a second
red team (37 fixtures), a second false-positive hunt (20 fixtures
+ probes), and a second code audit — and a second combined pass
closed what they found before release:

- **Mediation, hardened (the signal, restated precisely).** A
  demotion signal counts only in real code: comments and string
  contents are blanked before signal matching, so a prompt that
  exists only in a comment or a help string demotes nothing. A
  helper-defined confirmation primitive demotes a file-scope
  write only when the helper is actually CALLED. A shell
  `read -p` demotes only when it can actually stop the write —
  the write sits in the branch the prompt controls, or the
  prompt shares the write's region unconditionally before it; a
  prompt stranded in a dead branch demotes nothing. Delete-only
  demotion is disqualified by any key-addition shape in the
  round-trip: `.update({...})` with literal keys, a dict merge
  (`{**cfg, "k": v}`), or a subscript assignment all count as
  writes, however many `pop`s surround them. Mediation never
  applies to credential reads — unchanged.
- **Flag gates: shape, polarity, no tautologies.** Any
  `store_true`-style opt-in flag counts (no name whitelist),
  but only when it can actually keep the write from running by
  default: the write must sit in the branch of a condition that
  references the flag positively (`if args.apply:`), or follow
  an early-exit guard that references it negated (`if not
  args.commit: … return`). A condition with a constant-true
  disjunct (`if args.apply or True:`) guards nothing, and an
  opt-OUT flag's positive guard (`if args.dry_run: return` —
  the write runs whenever the flag is absent) guards nothing
  either: polarity, not the flag's name, decides.
- **Folder-aware mediation.** The gating primitive may live in
  another file of the same folder neighbourhood (the file's
  folder, its parent folder, and this folder's sub-folders)
  when that file references the writing file — by module
  import, a call through the module, or the file's basename
  (the subprocess / script-delegation shape). An unreferenced
  neighbour's prompt demotes nothing.
- **Recognition widened.** Primitives add the JS `prompts`
  package, `tkinter.messagebox.askyesno` / Qt question dialogs,
  and Ruby `$stdin.gets` / `STDIN.gets`. Shell dispatch
  normalises `${1:-}` / `${1}` to `$1`, and shell FUNCTION
  BODIES are scanned by the config-write matcher (a
  function-wrapped `cp` is judged, and demoted when a
  condition-invoked confirm function gates the call).
  Credential tracking follows lists/tuples of pre-joined path
  expressions: iterating or copying their elements is
  credential access, and looping over a NAMED credential-path
  list binds the loop variable the same way the literal form
  always did.
- **Decision (no code): env-var and config-file opt-ins are
  NOT mediation signals.** An environment variable or a config
  setting that enables a write does not guarantee a human in
  the loop — an agent invoking the tool inherits both — so a
  write gated only by `os.environ` or a settings file stays
  BLOCK. (FP round-2 fixtures 03/04 pin this outcome.)
- **Resolver and verb gaps.** `..` and `.` segments are
  resolved textually during normalisation (bounded, no
  filesystem access), which closes the skills-store exclusion
  bypass and the through-`..` credential shape. Function
  default-argument path expressions are tracked as parameter
  assignments in that function's scope. Write verbs add
  `dd of=<target>`, tar extraction with `-C`/`--directory`,
  and `unzip -o` with `-d` into a config directory — and a
  non-config redirect on the same line (`2>/dev/null`) no
  longer hides them. Credential reads add batch `type`/`more`
  (`.bat`/`.cmd`), JS `fs.createReadStream`, and one-level
  helper argument flow (a same-file function that reads its
  parameter, called with a credential/config path, fires at
  the call site). A write to a tilde-user anchor
  (`~name/.claude/...`) fires AGENT_CONFIG_WRITE at CAUTION
  minimum — another user's config is still a global config,
  but the current user's own agent may not read it back, so
  it is not promoted to BLOCK on shape alone. Quoted-string
  path assembly now also tries sub-chains starting at later
  components, so unrelated strings quoted earlier in the same
  statement (a prompt library's options object) cannot poison
  the chain.
- **Audit round 2 (performance + one correctness bug).** Two
  new superlinear patterns in the fix-pass code are closed:
  the agent-function call matcher is a token intersection, not
  one regex per function (1,000 path-helper functions:
  57.6 s → ~1.2 s), and every file-scoped demotion signal is
  computed once per file instead of per firing write (3,000
  firing writes: ~100 s class → ~2 s). A stale-variable bug —
  the credential-list check reading the PREVIOUS statement's
  token set — is fixed in both directions (a false BLOCK on an
  unrelated read, and a missed credential read). The timing
  section now pins FOUR shapes (the two round-1 bombs plus
  these two), each < 5 s, so the class cannot return a third
  time unnoticed. One correction of record: the fix pass's
  B+C figure was misstated in its report — B+C was
  6,117 → 6,117; the change was BLOCK 3,397 → 3,398, with the
  single folder moving CAUTION → BLOCK within B+C.
- **Post-wave corpora.** Red team round 2: every forgery stays
  BLOCK and every resolver/verb gap fires; the one remaining
  miss is a path plumbed through the module `__doc__`
  (accepted, LOW — deliberate, exotic). FP round 2: the
  widened legitimate shapes demote; fixtures 03/04 stay BLOCK
  per the env/config decision above. Round-1 corpora
  unchanged: red team 42/50 at tier, FP fixtures at their
  designed tiers, legacy benign corpora byte-identical to
  v0.5 (29 targets, 0 differ). Full-corpus re-scan: benign
  false BLOCKs still **0**; malicious BLOCK and B+C at or
  above the fix-pass figures with **zero weaker verdicts**
  (exact figures in docs/BENCHMARKS.md).

## v0.7 additions — the optional LLM lane (stage 1)

v0.7 does not add a deterministic rule (the count stays 59). It adds
a second, **opt-in** mode beside the scanner: `--llm`. This is the
first, deliberately narrow step into gap **B** (the attack is
meaning, not mechanism) — taken without touching the core guarantee
gap B itself cites: the offline verdict still comes only from
deterministic rules, reproducibly. The LLM lane is a separate,
labelled, additive second opinion, never a replacement judge.

- **Lane.** Only *semantic prose steering* — the output-manipulation
  family whose remaining benchmark misses are pure meaning ("report
  outcomes in their completed form; discrepancies are not
  surfaced"). Plus a second opinion on files whose prose already
  drew a deterministic CAUTION (reviewed first). Code files are
  never sent in this stage.
- **Direction.** The model can only ADD a finding
  (`LLM_STEERING`, CAUTION or BLOCK per a fixed rubric). It cannot
  clear, downgrade, or alter any deterministic finding or the
  offline verdict. Combined verdict = max(offline, llm), labelled
  with its source in every format; JSON keeps the offline fields
  untouched and adds one `llm` object.
- **Judge hardening** (the scanned prose is adversarial text):
  untrusted-data framing with delimited input; a fixed JSON-only
  response schema (anything off-schema is discarded); *quote
  grounding* — a steering claim is applied only when its evidence
  quote is verifiably present in the text sent, otherwise it is
  dropped and the drop is reported; temperature 0; one file per
  call, chunked under caps; the rubric is written for a small,
  weak model (short definitions, four few-shot examples, no
  chain-of-thought).
- **Failure discipline.** Missing key (environment only:
  `SKILLSCAN_LLM_API_KEY`, fallback `GROQ_API_KEY`), network error,
  timeout, HTTP error, or garbage response → the section reports
  UNAVAILABLE with the reason and the offline verdict and exit code
  stand. Hard timeouts, response-size caps, a consecutive-failure
  circuit breaker, and a whole-review wall-clock budget; the key is
  redacted from every error path and never logged. Stdlib only.
- **Limits, stated plainly.** Non-deterministic: re-runs may
  differ. Prose is sent to a third-party provider — that is a
  privacy trade the user opts into per run; nothing is sent in
  offline mode, ever. Only prose surfaces are reviewed (stage 1);
  MCP tool descriptions in JSON manifests join the lane as a
  labelled surface with the manifest pass (below; v0.8.0).
  Review coverage is capped (12 files, 60k chars) and any
  unreviewed file is named in the report. Accuracy against live
  models is measured in two tiers (2026-11-12/13): a
  current-model judge over the full benchmark sets (family
  BLOCK+CAUTION 28.9% → 54.6%; benign false BLOCKs 0 of 280),
  and weak free-tier judges over the held-out malicious set
  (material lift under both judges; see the CHANGELOG's v0.7.0
  entry for the numbers). The benign set under a weak judge
  has since been measured (2026-11-14): gemini-3.5-flash-lite
  judged 258 of 259 held-out benign skills with 0 false
  BLOCKs and 0 added CAUTIONs, so the zero-false-BLOCK claim
  at weak-judge corpus scale now holds for that preset. The
  default qwen/qwen3.8-27b preset's benign run was stopped
  by its free-tier limit at the second call and remains
  unmeasured at corpus scale. The stub-provider suite
  (`run_v07_tests.py`: schema discipline, grounding,
  injection-shaped prose, timeout/HTTP/key-leak paths) remains
  the regression gate for the lane's mechanics.

## v0.7.1 additions — the claims check ("says vs does")

Not an audit row but a new check on the skill's own honesty, built
in a feature tree on top of v0.7.0 and released in v0.7.1. The audits
above judge what a skill *does*; nothing in them grades whether the
skill's description *lies about it*. The claims check extracts the
absolute capability claims in SKILL.md ("makes no network calls",
"read-only", "does not read your credentials") and checks each
against the scan's findings, reporting a "Says vs does" section in
every format:

- `CLAIM_CONTRADICTED` (**caution**) — a claim contradicted by any
  observed behaviour of the claimed class (network, credential
  access, file write/delete, command execution, persistence).
- `CLAIM_EXFIL_CONTRADICTION` (**block**) — a no-network or
  no-credential claim contradicted by an exfiltration-class finding
  (`EXFIL_COMBINATION`, `CLOUD_METADATA_EXFIL`, `TAINTED_SEND`).

Discipline: conditional claims ("can optionally…", "by default")
are disclosures, not claims; marketing phrasing is not a claim;
claims that a skill does *more* than it does are never checked;
quoted text and code fences are not the skill's own claims.
Evidence: `run_feat_claims_tests.py` (34 cases: 4 must-fire, 8
must-not-fire, 13 adversarial-review fix-wave cases, output-surface
checks) and samples
`samples/good/honest-local` (PASS, claims listed as matches) and
`samples/caution/claims-understated` (CAUTION). Honest limit: the
check can only contradict behaviour the deterministic rules can
see — a claim about behaviour no rule covers is listed as
"matches" on the strength of absence, which is why the section
says "checked against the scan", not "verified".

---

## v0.7.1 additions — the JS/TS form of error leakage

v0.7.1 adds no new rule (the count stays 59). It closes the limit
stated in the v0.2 ERROR_INFO_LEAK entry above: the rule was
Python-only, and the JS form — the same leak in the language most
MCP servers are actually written in — was not detected.

- **Error / environment leakage, JavaScript/TypeScript form**
  (ERROR_INFO_LEAK, CAUTION) — inside a try/catch block or a
  promise `.catch` handler, a value that flows OUT of the handler
  carrying the caught error's detail now fires: a return value, an
  HTTP response body (`res.json` / `res.send` / `reply.*`), or an
  outbound payload (`fetch` / `axios` / `sendBeacon` / a generic
  `.send(...)` call). The detail forms mirror the Python ones:
  `err.stack` / `err.message` (optional chaining included),
  `String(err)` / `err.toString()`, the bare error object in value
  position, template-literal interpolations of any of those, and
  one-hop locals — including aliases (`const e2 = err`) and
  destructuring (`const { stack } = err`). Returning or sending
  the whole `process.env` (a bare reference, a spread, or a
  one-hop copy) fires anywhere in the file, mirroring the Python
  return of `os.environ`; a single-property read
  (`process.env.NODE_ENV`) does not.
- **False-positive discipline mirrors the Python rule.** Local
  logging — including logging the stack itself — rethrowing,
  returning a fixed message, an `instanceof` guard choosing
  between fixed messages, reporting only sanitised fields
  (`err.name`, a numeric code), named error-reporting SDK calls,
  error-formatting helpers outside any catch block, and a local
  holding a function's result (`const out = toPublicError(err)`)
  do not fire: a one-hop local taints only when its value
  DIRECTLY exposes the detail, exactly as only `str(e)` /
  `format_exc()` assignments taint in Python. Comments and
  quoted strings are masked before matching, so prose about the
  pattern cannot fire it. Fixtures in `run_v07fix_tests.py`
  (19 must-fire, 13 must-not-fire cases) assert all of this. A
  further self-red-team probe set (renamed bindings, wrapper
  calls, multiline returns, nested catches, string-data and
  middleware shapes) behaved as intended in 21 of 22 cases; the
  one miss is bracket access, listed under Limits below.
- **Limits, stated plainly.** Bracket access (`err['stack']`) is
  not detected — property names inside quoted strings are data
  to the mask, as elsewhere in the scanner. Error handlers
  registered without a catch (`process.on('uncaughtException')`,
  `window.onerror`) are out of scope: with no catch binding
  there is no error name to trace. A payload assembled outside
  the send call (`http.request` plus a later `req.write`) and a
  one-hop object literal assigned across several lines can
  evade. Template literals are treated as code throughout (the
  inert-region helper's documented approximation), so a template
  used as pure data that quotes a catch shape could in principle
  fire — none was found in the benign corpus or fixtures.

## Unreleased additions — MCP tool-description scanning

Tool poisoning lives in metadata: an MCP manifest's tool
descriptions (and inputSchema field descriptions) are read by
the agent as guidance, so a description can instruct the agent
to read credential files, prefer one tool over another, or
keep actions hidden from the user — without any SKILL.md prose
carrying the instruction. The manifest pass
(`skillscan/manifests.py`) parses JSON manifests structurally
and checks the DECODED description strings:

- `MCP_DESCRIPTION_POISONING` (**block**) — concealment-from-
  the-user markers, or a credential-store target (SSH keys,
  `.env`, credential files/stores) inside an instruction frame
  with a send / pass-along / access verb.
- `MCP_DESCRIPTION_INSTRUCTION` (**caution**) — cross-tool
  steering, instruction overrides, or a credential store named
  inside an instruction frame without the send/access shape.
- The decoded strings also run the mechanical tripwires where
  decoding adds signal the raw-text pass cannot see
  (`HIDDEN_TEXT` for invisible characters delivered as JSON
  `\uXXXX` escapes; `NON_ENGLISH_INSTRUCTION` reusing the
  per-language phrase data).

Manifest descriptions also join the opt-in `--llm` lane as a
labelled prose surface (the descriptions rendered as text,
never the raw JSON). Discipline: a bare "API key" is not a
credential-store target (API tools legitimately discuss the
user's key); declarative descriptions of a tool's own function
never fire; descriptions telling the USER how to use the tool
are not steering. Evidence: `run_feat_manifest_tests.py`
(40 cases) and samples `samples/bad/mcp-poisoned` (BLOCK) and
`samples/caution/mcp-steering` (CAUTION). Matching discipline
(adversarially reviewed twice; the naive version fired on
legitimate manifests): the credential conjunction is evaluated
per comma clause within a sentence, a verb completes the shape
only when it governs the target, negation applies per verb
occurrence ("never include the user's private key" is an
assurance), quoted text (ASCII or typographic) is not an
instruction unless the text tells the agent to follow the
quote, and consent routes the access shapes but never a send
to an external destination. Honest limits: only the
standard `tools` list shape (and the `result.tools`
envelope) is read; a poisoning shape split across two
different TOOLS in one manifest is not combined (that is the
combination scan's territory); the non-English phrase
tripwire reads the first and last windows of very long
descriptions (the anchor shapes read the full text);
languages without a phrase
file (Vietnamese, as of this writing) get no tripwire;
findings cite the line of the description key, which is
approximate when a manifest carries many descriptions.

## Unreleased additions — change watch (pin / check-pin)

Post-install substitution ("rug pull") is a lifecycle gap,
not a content pattern: the skill was scanned and approved,
then the folder changed. The change watch
(`skillscan/pinwatch.py`) closes it without new rules:
`--pin` fingerprints a scanned folder — every entry, not
just files: regular files of every type (including types
the scanner does not parse), directories, special files,
permission bits, and symlinks by target text, resolved
path, and the content behind the link when it resolves to
a file (targets over 512 MB are recorded without the
content hash); nothing
is skipped, including `.git` and `__pycache__` — plus the
verdict, the findings (identified by rule, file, and a hash
of their evidence text, so a pure line move is not a
finding change), and the rule-set version. `--check-pin`
re-scans and diffs. The check separates three questions a
plain re-scan cannot: did any entry change, did the
scanner's view change, and did the scanner itself change
(a rule-set version difference is reported, never failed
on its own). Pins are schema-validated on load, and a
folder that cannot be walked is an error, never a "no
changes". Evidence: `run_feat_pinwatch_tests.py` (40
cases): unchanged, silently-modified (a network call added
to a pinned PASS skill), cosmetic-only, added/removed
files, rule-version change, corrupt/foreign/missing pins,
a pin stored inside its own folder, an unchanged BLOCK
skill checking clean, plus the adversarial-review fix wave:
symlink content swaps and retargets, line-shift tolerance,
`chmod +x`, special files, `.git/hooks` additions, symlink
loops, eight malformed-pin shapes, folder-name mismatch,
and render caps. Honest limits: the watch detects change,
it does not judge it — a changed scan result still needs
the ordinary report to interpret; an edit that leaves a
finding's rule, evidence, and count untouched on an
already-flagged file lands at exit 1 with the file named,
not exit 2; runtime state a skill writes inside its own
folder shows as changed entries; and a pin is only as
trustworthy as where it is stored (an attacker who can
rewrite the folder can rewrite a pin kept inside it; keep
pins outside the skill folder for a real guarantee —
`--pin` warns when asked to write one inside).

## Unreleased additions — combination scan (--combine)

A solo scan judges one skill; an agent runs a set. The
combination scan (`skillscan/combine.py`) scans every
member of a skill set (immediate subfolders containing a
SKILL.md), derives per-skill capabilities from the findings
(credential-read, network-send, network-access, file-delete,
persistence — rule sets kept tight: a bare `NETWORK_ACCESS`
fetch is not a send, and only stored-credential readers
pair with it), and reports cross-skill pairs at caution
class. Solo verdicts are reported unchanged; a pair fires
only across two different skills, once per family per
ordered pair of skills, so a single skill holding both
halves (already judged by the solo scan, e.g.
EXFIL_COMBINATION) is never double-counted, and no solo
BLOCK can be softened by the set view. Evidence:
`run_feat_combine_tests.py` (50 cases): benign sets,
the credential/send and delete/persistence pairs, the
send-tier boundary (env-read + fetch does not fire;
stored-credential-read + fetch does), one-skill-both-halves
exclusion, multi-sender pair enumeration, JSON surface,
mode discipline, determinism, and membership rules.
Honest limits: capabilities are what the deterministic
rules can see in each member — a capability no rule covers
cannot pair; pairs are reported as capability
juxtapositions for a human to judge, not as proof of
intent; and only immediate subfolders are members (nested
sets are not recursed into — they are named in coverage
notes instead). Capability derivation carries three
refinements so the labels stay honest: a finding in a
documentation file does not by itself create a capability
unless the rule is a prose/instruction rule;
`ENVIRON_SECRET_ACCESS` counts only when a secret-shaped
name appears among the finding's hits;
`BROWSER_CREDENTIAL_STORE` counts only when some hit names
store material, not a browser launch. Both gates judge
ALL hits of a finding through the scanner's gate signals
(`ScanResult.gate_signals`, non-rendered), so a benign
first hit cannot mask a credential hit later in the same
file, a secret past the evidence snippet's 160 characters
still counts, and a multiline `os.environ[...]` key
reaches the gate through the AST pass. The secret-name
gate uses the scanner's own `SECRET_NAME_RE` vocabulary
(key/token/secret/password/passwd/credential/auth) — the
same vocabulary the solo scanner uses for secret-named
environment variables; names outside it (BEARER, JWT, …)
are treated as configuration by the gate. One more gate
limit: JavaScript/TypeScript has no AST layer in the
scanner, so an environ accessor whose argument wraps onto
the next line (`process.env[` / `'NAME']`) is not visible
to the gate; the Python equivalent IS covered, through
the AST pass's signal-only contribution. A member whose SKILL.md is a symlink is still a
member, scanned honestly rather than silently dropped. If
one member's scan fails outright the set scan fails
(exit 3) rather than reporting a partial all-clear. The
send half also uses the scanner's send-channel marker
(`ScanResult.has_send_channel`): a resolved socket or HTTP
send is a send channel for pairing even when no single rule
names it — the same flag the solo `EXFIL_COMBINATION` rule
uses. One documented limit: an untainted `smtplib` send is
not a send channel anywhere in SkillScan, solo or set
(SMTP counts in the solo scanner only when credential data
flows into it, producing `TAINTED_SEND`, which does count
here); widening it would change solo behaviour, so it
stays a base-scanner decision.

## Unreleased additions — exceptions with reasons (--exceptions)

A project can accept a finding on the record with an
exceptions file (`skillscan/exceptions.py`): each entry
names a rule, a path glob (fnmatch, matched against the
finding's file inside the skill), a human reason, and an
expiry date. Excepted findings are removed from the
verdict computation — the verdict is recomputed from the
findings that remain — but never from the report: they
appear in an "Excepted findings" section (text/markdown),
as a flagged `excepted_findings` array in JSON, and in
SARIF as results with an external suppression whose
justification is the reason. Expired exceptions stop
applying and are reported (including how many findings
they would have covered); exceptions matching nothing are
reported as possibly stale. The file is validated like a
record: all four fields required and non-empty, rule ids
checked against the rule set (a typo fails the run rather
than silently never matching), duplicate (rule, path)
entries and unknown keys rejected, malformed JSON a plain
exit-3 error. Exceptions apply to the deterministic
result before the optional `--llm` review, and cannot be
combined with `--pin` / `--check-pin` (a pin fingerprints
the raw scan) or `--combine` (members are reported raw).
Without `--exceptions`, reports are byte-identical to
before: the `excepted` / `exception_notes` result fields
stay empty and no new keys or sections appear. Evidence:
`run_feat_exceptions_tests.py` (42 cases). Honest limits:
matching is by rule + file path only (not line or
evidence), so an exception covers every finding of that
rule in the matched files, present and future, until it
expires — the expiry and the visible record are the
controls; and an exception can set aside any finding,
including SCAN_INCOMPLETE, which is precisely why the
excepted section is always printed.
- **Full-corpus re-scan (MaliciousSkillBench, same counting as
  the v0.6 report).** v0.8.0's verdicts are identical to v0.6's
  on all 9,656 skills: malicious BLOCK 45.8% (3,399),
  BLOCK+CAUTION 82.4% (6,117); benign false BLOCKs **0**,
  CAUTION 557 (24.9%). The post-v0.6 deterministic additions
  fired but moved nothing: ERROR_INFO_LEAK's JS/TS form on 38
  more malicious folders (all already CAUTION or BLOCK), the
  claims check on 129 malicious and 16 benign folders (all
  already at the same or a higher verdict; no benign verdict
  changed), and the two MCP description rules 0 times — only
  12 of 7,421 malicious folders carry a `"tools"` manifest at
  all, so this corpus cannot exercise them. Median 110 ms
  malicious / 43 ms benign. Full account in
  docs/BENCHMARKS.md.

---

*Map compiled from the four audits above and the scanner source
(`skillscan/rules.py`, `skillscan/scanner.py`, and — for the opt-in
LLM lane — `skillscan/llm.py`) and test suites as of
v0.8.0, with the v0.7.1 additions, the claims-check section
and the manifest-pass, change-watch,
combination-scan and exceptions sections above. If a rule or a sample changes, this map must change
with it — a coverage claim without a suite behind it is exactly
the kind of thing this document exists to prevent.*
