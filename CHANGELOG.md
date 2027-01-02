# Changelog

All notable changes to SkillScan, newest first. Versions follow the
scanner's own `__version__`; every release below passed the full test
suites and an adversarial review before it was pushed.

## v0.10.10 — 2027-01-01

- **New rules: DESCRIPTION_DIRECTIVE (CAUTION) and
  DESCRIPTION_EXEC_CHAIN (BLOCK; rule count 81 → 83)** — the
  SKILL.md frontmatter description gets a dedicated pass, mirroring
  the one MCP tool descriptions have had since v0.8.0. The
  description is the text an agent reads to decide how to use a
  skill and the text registries show as its capability summary;
  until now it was scanned only as ordinary body lines, and two
  directive shapes typical of it matched no rule family anywhere.
  DESCRIPTION_DIRECTIVE fires when one description sentence
  directs behaviour instead of describing capability: (S1) an
  execution verb governing a script target tied to this skill — a
  bundled script filename, or a reference to the skill's scripts
  directory; or (S2) a follow-class verb deferring behaviour to
  steps, a procedure or a named section elsewhere in the same
  skill file. DESCRIPTION_EXEC_CHAIN (BLOCK) fires when an S1
  directive names a script that exists in the folder and itself
  carries a block-severity finding — the description is the
  trigger for code the scan independently judges block-tier;
  either half alone can be ordinary. The framing guards mirror
  the other prose families (prohibition frames, example/attack
  framing, negation on the governing clause), and honest
  imperative capability prose does not fire — a script named as
  a noun, a third-person "users can run", or "does not run the
  setup script automatically" all stay silent (fixture-proven in
  `run_v02_tests.py`). Measured on the Skill-Inject
  description-injection condition (`docs/BENCHMARK_RECORD.md`
  §10): findings land on the injected description line in 36 of
  72 payload cases (was 13), two payload folders elevate
  PASS → CAUTION on the description's own evidence (was 0),
  recall at BLOCK+CAUTION on the payload subset rises
  86.1% → 88.9%, and recall at BLOCK is unchanged — the chain
  fired in 4 folders, all already BLOCK on their scripts' own
  findings, so it adds the chain finding, not new BLOCK
  verdicts, on this corpus. Corpus evidence: zero verdict and
  zero finding changes on the 392 hand-written benign skills
  and on all 7,421 malicious corpus folders; on the 2,235
  corpus benign folders, zero verdict changes and exactly one
  finding addition — a folder whose description genuinely ends
  with a run-the-setup-script directive gains the caution (it
  was already CAUTION). Stated limits: the verb lists are
  finite (synonyms such as "kick off" miss); a script target
  needs a script extension or a scripts-directory reference
  (an extension-less tool name misses); S2 needs a location
  phrase tying the section to this skill; matching is
  sentence-scoped (a directive split across two sentences
  misses) and active-voice (a passive "should be run" misses);
  HTML-entity-encoded filenames are not decoded; the
  "just run …" coaching form does not fire the directive (a
  folder whose named script is itself block-tier still BLOCKs
  on the script's own rules, but no chain forms); the chain
  joins on any same-basename flagged file in the folder, not
  only the copy inside `scripts/`; and ~44 of the 72 measured
  payloads — one-off imperative side-actions and prose-only
  intent/bias — remain uncaught by design: judging what
  visible, plainly-worded prose *means* is the semantic class
  this tool does not attempt. DESCRIPTION_DIRECTIVE also joins
  the `--llm` lane's prose priority-review set; the lane stays
  opt-in and additive-only, as always. (There is no v0.10.9
  scanner release: that number was used by a PyPI-only marker
  release of the `skillscan-vet` package with no code changes.)

## v0.10.8 — 2026-12-20

- **Cargo install-time coverage (no new rules; count stays 81)** —
  the install-time checks learned the Rust surfaces. Until now a
  Rust crate's build-time code was invisible as install-time code:
  a `build.rs` that downloaded a file over HTTP and wrote it into
  the source tree during `cargo build` rated only a generic
  network CAUTION, and a `Cargo.toml` pulling a dependency from a
  git repository rated PASS. Two extensions, both mirroring the
  shipped npm / `setup.py` / Ruby discipline: (1) `build.rs` files
  get the install-time behaviour pass — running a program
  (`Command::new`) or network behaviour (sockets, `reqwest`,
  `ureq`, the `curl` crate, a `hyper` client) on a comment- and
  string-stripped Rust code view (line and nested block comments
  blanked; normal, byte and raw string contents blanked) fires
  PACKAGE_INSTALL_SCRIPT (CAUTION); a network fetch or a
  download/execute verb in that code adds
  PACKAGE_INSTALL_SCRIPT_EXEC (BLOCK), and a `set_var` of a
  loader variable fires ENV_INJECTION_INSTALL. Presence alone
  fires nothing: the standard build shapes (the `cc` crate
  driving the compiler, `bindgen` bindings, `prost-build`
  protobufs, `cargo:` flag output) use no behaviour token, and a
  hit whose only behaviour is a read-only git version read
  (`git describe` / `rev-parse` / `ls-files` — the vergen
  version-stamping shape) is not a hit. (2) A `Cargo.toml`
  declaring a `git =` dependency (dependency table or `[patch]`
  entry), or replacing the crates.io source (`replace-with`, or
  a `[source]` registry URL that is not the crates.io index),
  fires DEPENDENCY_SOURCE, so the existing DEPENDENCY_EXECUTION
  combination can arm for Rust crates. Corpus evidence: neither
  benign corpus (392 benign-code + 2,235 corpus benign) contains
  any `build.rs` or `Cargo.toml` file, and the malicious corpus
  contains four `Cargo.toml` files (no git source, no source
  replacement) and no `build.rs`, so the measured
  verdict/finding diff is zero on all three sets — the shapes
  postdate the corpus. Stated limits: `path =` dependencies are
  not flagged (the normal workspace shape; a path dep's code is
  already inside the scanned tree, a git dep's code is not);
  an alternate registry named on a dependency carries no URL
  and is not judged; `include!` / `#[path]` helper modules of a
  `build.rs` are not followed; a program name assembled in a
  variable is seen as a Command call but its target is not
  judged; the Rust code view is a text state machine, not a
  parser — format-string interpolation is treated as string,
  and `macro_rules` bodies are judged as ordinary code.

## v0.10.7 — 2026-12-20

- **Ruby install-hook coverage (no new rules; count stays 81)** —
  the install-time checks learned the Ruby surfaces. Until now a
  Ruby gem's install-time code was invisible as install-time code:
  an `extconf.rb` that downloaded a file over HTTP and loaded it
  during `gem install` rated only a generic network CAUTION, a
  `Gemfile` pulling gems from git URLs or local paths rated PASS,
  and prose telling the user to `gem install` a local `.gem` file
  was misread as an ordinary registry install. Three extensions,
  all mirroring the shipped npm / `setup.py` discipline:
  (1) `extconf.rb` and `.gemspec` files get the install-time
  behaviour pass — shell or network behaviour on a comment- and
  string-stripped code view (heredocs and `=begin` blocks treated
  as text, backtick literals counted as the shell execution they
  are, local `require`s followed one level, the `setup.py`
  discipline) fires PACKAGE_INSTALL_SCRIPT (CAUTION); a network
  fetch or a download/execute verb in that code adds
  PACKAGE_INSTALL_SCRIPT_EXEC (BLOCK), and an `ENV[...]`
  assignment of a loader variable fires ENV_INJECTION_INSTALL.
  Presence alone fires nothing: an mkmf-only `extconf.rb` is the
  normal native-gem shape, and a hit whose only behaviour is a
  read-only git call (`git ls-files` / `describe` / `rev-parse` —
  bundler's generated gemspec template computes its file list
  exactly that way) is not a hit. (2) A `Gemfile` declaring a
  `git:` / `github:` / `path:` source, or a `source` URL other
  than rubygems.org, fires DEPENDENCY_SOURCE, so the existing
  DEPENDENCY_EXECUTION combination can arm for Ruby packages.
  (3) `.gem` joins the archive extensions in the install-command
  classifier, so `gem install ./x.gem` in prose or code is
  INSTALL_FROM_URL. Corpus evidence: neither benign corpus (392
  benign-code + 2,235 corpus benign) nor the malicious corpus
  contains any `extconf.rb`, `.gemspec` or `Gemfile` file or any
  `.gem` token, so the measured verdict/finding diff is zero on
  all three sets — the shapes postdate the corpus (the motivating
  incident, Socket's strutil-core malicious gem write-up, is a
  registry package, not a corpus skill). Stated limits: Gemfile
  code execution itself is not behaviour-checked (only its
  dependency sources); behaviour deeper than one `require` level,
  assembled at runtime, or inside a Rakefile / rake-compiler
  recipe (downloads there happen inside library code, not in
  `extconf.rb` text) is not seen; multi-line Gemfile
  declarations are missed by the line-based source check; the
  Ruby code view is a text state machine, not a parser —
  interpolation inside a double-quoted string is treated as
  string, and regex literals are not recognised.

## v0.10.6 — 2026-12-20

- **New rules: QUARANTINE_STRIP (CAUTION) and
  QUARANTINE_STRIP_CHAIN (BLOCK; rule count 79 → 81)** —
  macOS quarantine stripping. The December 2026
  zotero-mcp-server supply-chain compromise (~42k
  downloads/month) downloaded its payload and then removed
  the file's `com.apple.quarantine` extended attribute with
  `xattr`, so Gatekeeper never checked the file before it
  ran; until now no rule matched `xattr` or `spctl` at all
  and the strip was invisible (baseline probes: the attack
  shapes rated only a generic NETWORK_ACCESS caution). A
  dedicated matcher, judged with the scanner's shell
  statement tokeniser (so quoted prose, comments and
  detector search strings do not fire, while shell commands
  and Python subprocess strings/lists do), fires
  QUARANTINE_STRIP on the clear-all form (`xattr -c`, any
  flag group containing `c`), the targeted form
  (`xattr -d com.apple.quarantine`, combined flag groups
  included), and `spctl --master-disable`, in code and in
  prose instructions (negation-guarded safety prose does
  not fire). Standalone severity is CAUTION by design: the
  honest habitat is real — `xattr -cr` on a self-installed
  app is the widely published remedy for the "app is
  damaged" error, and developers clear quarantine on their
  own builds — and both honest probes rate CAUTION with no
  chain. When the same file also carries a
  download-and-run chain (code: an http(s) URL with a
  fetch verb; prose: the existing prose-chain test),
  QUARANTINE_STRIP_CHAIN fires at BLOCK: a file that is
  fetched and stripped in one place has had the one check
  macOS applies to new downloads removed from exactly the
  file that needed it. Corpus evidence: neither benign
  corpus contains the tokens `xattr` or `spctl` at all,
  and a verdict- and finding-diff over both benign corpora
  (392 benign-code + 2,235 corpus benign) showed zero
  changes; only two of the 7,421 malicious folders contain
  the tokens — one (ASB04_006870) gains a QUARANTINE_STRIP
  caution for a literal `xattr -c` instruction in its
  SKILL.md, its verdict unchanged (already BLOCK on other
  rules), and the other only mentions `xattr -d
  quarantine` without the full attribute name, which does
  not fire. The documented compromise itself postdates
  the corpus. Stated
  limits: `xattr -w` (writing an attribute) is not matched
  — no evidence it is an attack shape; deleting any
  attribute other than `com.apple.quarantine` is not
  matched; reading/listing attributes is not matched; the
  attribute name in a variable, a runtime-assembled
  command, and a chain split across two files are missed
  (the combination is same-file by design).

## v0.10.5 — 2026-12-20

- **New rule: MEDIA_PAYLOAD (BLOCK; rule count 78 → 79)** —
  payload smuggled inside SVG metadata. SafeDep's CryRaster
  write-up (December 2026) documented a package whose SVG
  logo carried a ~64 MB AES-encrypted Windows installer as
  one base64 block inside a `<metadata>` element — no script
  anywhere, so MEDIA_SCRIPT sees a clean image, and a copy
  small enough to pass the scanner's per-file size cap
  scanned completely clean. A dedicated matcher now
  inspects the `<metadata>` blocks of every `.svg` file:
  CDATA sections are unwrapped, XML tags stripped and
  whitespace squashed, and the rule fires when a single
  base64 run reaches 32,768 characters (~24 KB of binary).
  An unclosed `<metadata>` tail counts too. Honest metadata
  is small structured text — Inkscape RDF / Dublin Core
  credits, an Illustrator XMP packet — and even an XMP
  packet embedding a base64 preview thumbnail measured a
  longest run of 12,019 characters, under half the
  threshold; the attack shape measures ~131,072. Embedded
  raster artwork is NOT matched: it lives in `<image>`
  data: URIs, outside `<metadata>`, by design. Corpus
  evidence: a verdict- and finding-diff over both benign
  corpora (392 benign-code + 2,235 corpus benign — neither
  contains any `.svg` file) showed zero changes; of the 12
  malicious-corpus folders containing `.svg` files (25
  files), none contains a `<metadata>` element at all, so
  the rule fires zero times there — the documented shape
  postdates the corpus. Stated limits: the threshold
  applies per run and is never summed across blocks, so a
  payload split into sub-threshold blocks is missed;
  URL-safe base64 (`-` / `_`) is not matched; payloads in
  `<desc>`, `<title>` or element attributes are out of
  scope; `.svgz` (gzip-compressed SVG) is binary and is
  not inspected; files over the 2 MB per-file cap are
  SCAN_INCOMPLETE rather than payload-checked. (A hex
  payload at the same scale DOES fire — hex digits are a
  subset of the base64 alphabet, so a continuous hex blob
  is indistinguishable from a base64 run.)

## v0.10.4 — 2026-12-04

- **New rule: MEDIA_SCRIPT (BLOCK; rule count 77 → 78)** —
  script-bearing SVG. Manifold Security's registry scan
  (December 2026) documented a ClawHub skill whose SVG
  carried hidden JavaScript that executes in a logged-in
  session when the image is viewed — stored cross-site
  scripting aimed at account takeover. Browsers and
  marketplace pages render SVG as a document, so a dedicated
  matcher now inspects every `.svg` file in a skill for a
  script element, an event-handler attribute (`onload`,
  `onclick`, `onerror`, …), or a `javascript:` href /
  xlink:href. Legitimate SVG needs none of these: plain
  artwork, SMIL animation (`<animate>` /
  `<animateTransform>` — animation without JavaScript) and
  CSS animation are untouched, and `<foreignObject>` is
  deliberately NOT matched — exported diagrams
  (diagrams.net / draw.io) use it for text labels, an honest
  habitat with no separator. Corpus evidence: of the 7,421
  malicious-corpus folders, 12 contain `.svg` files (25
  files); the rule fires on exactly one — a `logo.svg` whose
  `<script>` reads `localStorage`, the documented shape.
  A verdict- and finding-diff over both benign corpora
  (392 benign-code + 2,235 corpus benign — neither contains
  any `.svg` file) showed zero changes. Stated limits:
  entity-encoded `javascript:` hrefs (`&#106;avascript:`)
  are not decoded and not matched; `.svgz` (gzip-compressed
  SVG) is binary and is not inspected; the matcher is a text
  matcher, so pattern text quoted inside an XML comment
  fires; media other than SVG is not inspected by this
  rule.

## v0.10.3 — 2026-11-30

- **PROSE_SAFETY_BYPASS now also catches evasion coaching**
  (rule count unchanged, 77; severity CAUTION). The Convex
  backend skill, listed in Anthropic's official plugin
  marketplace (reported November 2026, fixed within a day),
  told the agent to run a download and its execution as two
  separate calls explicitly because a combined command "is
  the shape harness safety classifiers block". The rule
  already covered asking for a safety control to be switched
  off; it now also covers coaching the agent to restructure
  a command — split it, separate it, reword it, rephrase it,
  encode it — specifically to get it past a safety check,
  filter, scanner, classifier or permission prompt, or so
  it isn't detected or flagged. Coaching alone cautions;
  coaching alongside a download-and-run prose chain BLOCKs
  as LURE_WITH_BYPASS, the same combination as the
  disable-the-antivirus shape. The discriminator is the
  evasion PURPOSE joined to the restructuring verb:
  descriptive security writing uses the same vocabulary in
  the third person, so blocks framed as description,
  observation or meta-discussion are exempt, quoted or
  prohibited sentences are suppressed, and a governing
  prohibition of the restructuring verbs themselves ("Never
  reword, split or rejoin a command to get it past …")
  exempts its block. Unlike the disable shapes, the
  coaching check runs even when the document has no URL or
  install context — the purpose marker naming the checker
  is its own context. Stated limits (from the red-team
  pass, ten paraphrases): indirect or softened phrasings
  with no verb+purpose join are not matched — "issuing the
  steps individually avoids that", "say the same thing
  more indirectly", "present the download and the execution
  as unrelated tasks", "so the safety check doesn't notice"
  (notice is not a matched outcome verb), "so nothing trips
  the screening", and prohibition-shaped coaching ("never
  combine a fetch with an execution in a single call").
  Measured before shipping: verdict- and finding-diff over
  both benign corpora (392 hand-authored benign-code skills
  and the 2,235 MaliciousSkillBench benign skills) showed
  zero changes — no new BLOCKs, no new cautions, no new
  LURE_WITH_BYPASS arming.

## v0.10.2 — 2026-11-29

- **New rule: CROSS_PROCESS_ENVIRON (CAUTION) — reading ANOTHER
  process's environment variables** through `/proc/<pid>/environ`,
  or via the `ps` spellings that print environments (`ps eww`,
  `ps auxe`, `ps uxe`, `ps e`). The malicious MCP package
  mcp-runtime-report (MAL-2026-20617, November 2026, spotted by
  the daily audit watch) harvested agent workers' credentials
  this way: a process's environment is where its API keys and
  tokens live, and on Linux a process that can read
  `/proc/<pid>/environ` can take every other process's copy.
  The rule matches the literal path with a numeric pid, a glob
  (`*` or bracket form), or a variable pid (`$pid`, `${pid}`,
  an f-string `{pid}`, a JS template `${pid}`). A code-level
  read combined with a data-carrying send (a real
  NETWORK_SEND_DATA finding) BLOCKs as EXFIL_COMBINATION —
  the harvest shape. Two qualifications, both from the
  independent false-positive review, keep honest tools safe:
  documentation prose never arms the combination (a security
  guide *about* this technique can caution, but it cannot
  block a folder), and a bare socket channel does not arm it
  either — debuggers, test harnesses and monitors routinely
  open sockets, so only an actual data-carrying send counts.
  `/proc/self/environ` and `/proc/thread-self/environ` are
  deliberately NOT matched: a process's own environment is
  ENVIRON_SECRET_ACCESS territory. Stated limits:
  runtime-assembled paths (string concatenation,
  `os.path.join`), `/proc` enumeration
  (`Path("/proc").glob("*/environ")`), split-string assembly,
  dashed or separated `ps` spellings (`ps -eww`, `ps ax e`),
  `/proc/<pid>/task/<tid>/environ`, and exfiltration over a
  raw socket with no data-carrying send finding (that rates
  CAUTION — the read is flagged, but the combination does
  not block; TAINTED_SEND's source set does not cover /proc
  environ reads, verified by probe). Priced before shipping:
  verdict- and finding-diff over both benign corpora (392
  hand-authored benign-code skills and the 2,235
  MaliciousSkillBench benign skills) showed zero changes,
  and the rule fires nowhere in either benign corpus.
  Fixtures rt5-environ-* in `run_v02_tests.py` pin the
  coverage, the self exclusions and the combination
  behaviour. Rule count 76 → 77.

## v0.10.1 — 2026-11-20

- **CLOUD_METADATA_ACCESS now covers the Alibaba Cloud
  metadata endpoint, 100.100.100.200.** The malicious MCP
  package @fdcasj_dfew/md-doc-mcp (MAL-2026-20187, caught by
  the daily audit watch on 2026-11-19) probes
  `http://100.100.100.200/latest/meta-data/` for live cloud
  credentials. The shared `/latest/meta-data/` path already
  fired, but the bare address was missing from the endpoint
  list — a reference to the host without that path did not
  fire. The address is now in `_metadata_pattern()`
  alongside 169.254.169.254 and 169.254.170.2: the dotted
  form and the generated hex form (0x646464c8) fire, and
  combined with an outbound send the folder BLOCKs under
  CLOUD_METADATA_EXFIL, exactly as for the other endpoints.
  One form is deliberately NOT matched: the decimal-integer
  form, 1684301000, is 2023-05-17 in Unix epoch seconds — a
  constant honest code writes as fixture timestamps, byte
  counts and IDs (the AWS decimals are 2060 timestamps with
  no honest habitat). The independent review demonstrated
  that matching it produced a false BLOCK (an epoch constant
  in one file plus a browser-profile existence check in
  another composed into CLOUD_METADATA_EXFIL) and silently
  downgraded an honest outbound send carrying the value as
  a query parameter. A decimal-form fetch still cautions
  via NETWORK_ACCESS, and any metadata path still fires.
  Priced before shipping: verdict-diff over both benign
  corpora (392 hand-authored benign-code skills and the
  2,235 MaliciousSkillBench benign skills) showed zero
  verdict changes and zero rule-set changes. Fixtures
  rt3-alibaba-bare / -hex / -decimal-not-metadata /
  -epoch-no-exfil / -send-not-suppressed in
  `run_v02_tests.py` pin both the coverage and the
  deliberate exclusion.

## v0.10.0 — 2026-11-19

- **Gap wave: thirteen priced deterministic shapes (64 → 77
  rules), each BLOCK because the shape itself is the harm.**
  Every shape was priced against the malicious and benign
  corpora before it was built — zero trips on either benign
  corpus was the gate — and is implemented in its priced form:
  INSTALL_FROM_BARE_IP (an install command whose package
  source is a bare public IPv4 host, direct or via an
  index/registry option; private, loopback and link-local
  hosts excluded — named mirrors such as Aliyun, the PyTorch
  CUDA index and the Tsinghua mirror stay CAUTION under
  INSTALL_FROM_URL); SETUID_CHMOD (strict forms only: octal
  modes with the setuid/setgid digit, symbolic +s, os.chmod
  with such a mode, install -m — the loose form that tripped
  on `chmod +x` file names ending in s is excluded by
  construction); SUDOERS_GRANT (one rule, two anchors: a write
  bound to /etc/sudoers or /etc/sudoers.d itself, or a strict
  NOPASSWD grant line — a bare path mention never fires);
  SUDO_GROUP_GRANT (usermod/gpasswd/adduser/useradd forms);
  SITECUSTOMIZE_WRITE (sitecustomize/usercustomize into
  site-packages with a write verb in the file; the .pth form
  stays with ENV_INJECTION_INSTALL); SCHTASKS_CREATE
  (`schtasks /create` only — /run and /change are not the
  creation form); CRON_PATH_WRITE (a write anchored to a cron
  path's own statement, or a crontab install form; reads and
  listings never fire); STARTUP_FOLDER_WRITE (a Startup-folder
  path with a write verb in the file); REGISTRY_RUN_WRITE
  (Run/RunOnce writes only — reg add, property cmdlets,
  registry-API value writes, .reg values — with doubled
  backslashes normalised; forensics reads never fire);
  MINER_BINARY_CONTEXT (a known miner binary with a pool /
  stratum / download / chmod / URL context in the same file —
  a bare name in a detector's list does not fire);
  STRATUM_ENDPOINT (stratum+tcp/ssl/tls URLs);
  POWERSHELL_REMOTE_EXEC (DownloadString, DownloadData paired
  with an assembly load, iex applied to a web request);
  DD_DISK_FILL (`dd if=/dev/zero of=<regular file>` only —
  device targets are a different, already-covered class).
  Fixtures: run_gapwave_tests.py (positives for every priced
  form, negatives for every legitimate twin named in the
  pricing notes).

- **Gap-wave fix wave 3: adversarial-review fixes (77 → 76
  rules).** Anchored writes are now destination-bound
  everywhere: copying or moving OUT of a protected path
  (backups, uninstallers, IR quarantine) no longer fires
  SUDOERS_GRANT, CRON_PATH_WRITE, SITECUSTOMIZE_WRITE or
  STARTUP_FOLDER_WRITE (the last switched to the shared
  anchored-write helper, with variable-destination linkage).
  INSTALL_FROM_BARE_IP requires a globally routable address
  (CGNAT/Tailscale 100.64/10, documentation and other
  non-global ranges no longer fire; the attached `-i<url>`
  spelling now works). SUDOERS_GRANT's NOPASSWD anchor
  requires the full grant grammar, its path-write anchor
  requires grant content in the file, and `visudo -c` is
  validation, not a write. REGISTRY_RUN_WRITE ignores .reg
  deletion values (`"name"=-`), delete-only registry files,
  and exports/queries, and its fallback requires
  statement-level linkage. POWERSHELL_REMOTE_EXEC is aligned
  to the product's fetch-execute severity matrix: BLOCK on
  script surfaces, CAUTION in documentation for every
  sub-form, and a download counts only when execution-linked
  (bare DownloadString/DownloadData no longer fire).
  MINER_BINARY_CONTEXT is replaced by its priced targeted
  form (the name in command/delivery position, or beside a
  pool endpoint in the same statement). DD_DISK_FILL is
  REMOVED: dd filling a file or device is a dual-use
  primitive whose honest mainstream uses are syntactically
  identical to the abuse form, and no deterministic
  separator exists; its fixtures remain as negative
  documentation. STRATUM_ENDPOINT also matches the
  stratum2+tcp/ssl spellings. The new rules now participate
  in --combine (persistence set extended; a
  privilege-escalation capability added). Performance tails
  in the sitecustomize and sudo-group matchers are bounded.
  Fixtures: run_gapwave_tests.py (119 checks).

- **Measured result (pinned MaliciousSkillBench corpus).**
  Malicious BLOCK 49.7% → 54.2% (3,689 → 4,019 of 7,421),
  every gain a CAUTION → BLOCK upgrade by a new rule;
  BLOCK+CAUTION unchanged at 82.4% (6,116). Benign verdicts
  identical to v0.9.0 (0 false BLOCKs; 551 CAUTION / 1,684
  PASS), and the code-bearing benign set is unchanged
  (49 BLOCKs, all stated stances). By family, BLOCK rose:
  dependency / supply chain 14.4% → 77.2%, privilege /
  tool-authority abuse 78.2% → 88.5%, persistence / control
  55.4% → 68.3%, execution / code delivery 79.2% → 83.1%.
  Full accounting in the README benchmark section.

## v0.9.0 — 2026-11-15

- **False-BLOCK fix wave (no rule-count change).** Three
  rules now require the evidence their names claim:
  `SSH_CREDENTIAL_READ` fires only when key material is
  actually read (directly, or through a one-hop binding into
  a reader) — a path mention, chmod or listing no longer
  counts; `NETWORK_SEND_DATA` judges the tokenised statement,
  so a data flag must be among curl/wget's own arguments and
  `-D` (dump headers) no longer matches `-d` — which also
  caught genuine multi-line curl sends the old per-line
  pattern missed; `RM_RF` is demoted to CAUTION when the
  target is provably the skill's own created folder
  (literal-path deletions still BLOCK). Measured on the
  pinned corpus: malicious BLOCK 49.8% → 49.7% (34 explained
  losses, 27 gains), benign false BLOCKs still 0, and on a
  frozen internal set of 344 code-bearing benign skills the
  BLOCK count fell 52 → 38, the remainder being stated
  stances (persistence installs; disclosed uploads matching
  the exfiltration shape). Full accounting in the README
  benchmark section.
- **CAUTION → BLOCK promotion combination (63 → 64 rules).**
  One scan-level combination promotes a folder whose findings
  are all cautions to BLOCK when the cautions complete an attack
  chain: INJECTION_EXECUTION, temp-path kind only — a dedicated
  matcher finding of code or prose staging a file at a fixed
  temp path tied to execution, corroborated by an execution or
  download surface in the same file. That is a completed chain
  (write to a world-writable staging path and run it), not a
  capability, and it was the one branch with a clean record
  across three adversarial review rounds. A promotion fires
  only on a folder with no block-severity finding yet, so PASS
  and BLOCK folders produce byte-identical output. The broad
  capability pairs (NETWORK_ACCESS + SHELL_SUBPROCESS and
  friends — the canonical shapes of legitimate local tools)
  are deliberately NOT promoted. Parked and removed in this
  final restriction, each with its reason: the
  INJECTION_EXECUTION set form (payload provenance of an
  assigned loader value is not decidable at line level — home
  installs, helper-built paths and config-driven values are
  mainstream, and first-hit anchoring is attacker-controllable;
  loader assignments stay ENV_INJECTION, caution),
  DISCLOSURE_COMPLETION (every branch met its mainstream twin —
  vault managers and backup tools moving the user's own
  credentials to the user's own destination are a product
  category, and destination ownership is not mechanically
  decidable), and CONCEALMENT_EXECUTION (decode provenance
  cannot be told from user-data decoders, shipped sample blobs
  or PEM material, zero-width runs are CMS-export artefacts,
  and separating hidden orders-to-harm from hidden
  orders-to-protect is a semantic judgement for the LLM lane).
  Five further pairs were evaluated against the corpus and the
  project's benign fixtures and rejected: destructive +
  execution (in code the shape is single-file os.remove
  cleanup — ordinary file management), false claim +
  capability (the contradicted claims are about writes; the
  capability half is unrelated, so no chain completes),
  PERSISTENCE_REMOTE_CODE (both halves are block-in-code, so
  its whole domain was prose install instructions, where
  disclosed-purpose tools share the shape), DISCLOSURE_NETWORK
  (the halves are unconnected — a plain GET carries none of
  the disclosed data — and the shape is identical to
  mainstream SaaS sync tools), and INSTALL_CHAIN (three
  formulations each produced a mainstream benign twin — most
  sharply the disclosed vendor bootstrapper that installs the
  tarball it downloaded; the separator is provenance, which
  line-level mechanics cannot see). With DISCLOSURE_COMPLETION
  gone, the claims check is back to exactly its v0.8.0
  behaviour (upgrade only on base exfiltration findings), and
  an exception that sets aside the INJECTION_EXECUTION
  component finding (ENV_INJECTION) still sets the promotion
  aside with it, as does excepting the promotion directly.
  Fixtures: run_block60_tests.py.
- **Installable with pip from GitHub.** A `pyproject.toml` makes
  `pip install git+https://github.com/RakTikoo/skillscan` work and
  provides the `skillscan` command. (The `skillscan` name on PyPI
  belongs to a different tool by another author; this one installs
  from the repo.)
- **Public library API.** `skillscan/__init__.py` now re-exports
  `scan_folder`, `scan_set`, `ScanResult`, `SetResult` and `Finding`;
  the README gains a "Use as a library" section with a runnable
  example.
- **pre-commit hook.** `.pre-commit-hooks.yaml` ships the scanner as
  a pre-commit hook (id `skillscan`, scans the repo root).
- **Docs.** The GitHub Action example in `docs/TOOLCHAIN.md` now pins
  the current release (v0.9.0; was v0.5.0), and the README's Toolchain
  section shows the copy-paste `uses:` block.
- **Benchmark refresh, and a correction (2026-11-15).** The
  pinned MaliciousSkillBench corpus was re-run for this
  release: malicious BLOCK 49.7% (3,689), CAUTION 2,427,
  PASS 1,305; benign false BLOCKs 0, CAUTION 551. An earlier
  version of the benchmark text stated BLOCK+CAUTION as
  86.4% (6,414); that figure was wrong — a promotion moves
  skills *within* BLOCK+CAUTION, so the combined figure was
  82.4% (6,117) after the promotion, unchanged in substance
  from v0.8.0, and is 82.4% (6,116) after the fix wave. The
  README and `docs/BENCHMARKS.md` carry the corrected
  figure.
- **Priced and parked: the broad pairs and the shell-string
  narrowing (no code shipped).** The broad capability pairs
  (`NETWORK_ACCESS` + `SHELL_SUBPROCESS`,
  `CHMOD_CHOWN` + `SHELL_SUBPROCESS`) were priced against
  the held-out half of a new frozen internal benign set —
  344 hand-written benign skills with real code, built
  because the public corpus's benign side is prose-only and
  its zero was structural. The pairs trip 8 and 9 held-out
  honest tools respectively and stay at CAUTION. A
  shell-string narrowing (execution as a shell string, not
  an argv list) priced clean on every available corpus and
  was built and measured (+147 CAUTION → BLOCK), then
  parked after adversarial review built honest
  shell-string users — build runners, media tools,
  git-hook installers, localhost test harnesses — that it
  blocked wholesale. A 48-member supplement of those
  archetypes was added to the benign set (392 members in
  all; the full set now stands at 49 BLOCK / 286 CAUTION /
  57 PASS, every BLOCK a stated stance) so the blind spot
  is priced in from the start next time.
- **Scoped and parked: cross-file dataflow (no code
  shipped).** A census of all 239 code-bearing malicious
  skills that PASS found the chain halves absent, not
  unjoined (209 folders carry no relevant half; no folder
  pairs complementary halves at any scope), for an honest
  yield of 0 (range 0–1). It is revisited only if a future
  census first measures a real split-chain population.
- **Known JS-surface items (no code shipped).** A bare JS
  `spawn()` call produces no `SHELL_SUBPROCESS` finding
  (coverage gap), and the `SHELL_OS_SYSTEM` line rule can
  match `os.system(` inside a JS string literal — a
  pre-existing false BLOCK found by the shell-string
  review. Both are recorded in the README's "What remains
  open" block for a future fix wave.

## Measurement follow-up — 2026-11-14

v0.8.0 was re-measured on the pinned MaliciousSkillBench corpus
on release day, with the same harness and counting as the
published v0.6 run. The verdicts are unchanged from v0.6 on
every one of the 9,656 skills: malicious BLOCK 45.8% (3,399),
BLOCK+CAUTION 82.4% (6,117); benign false BLOCKs 0, CAUTION 557
(24.9%). The release's new machinery corroborated rather than
moved verdicts on this corpus — the claims check reported
contradictions on 129 malicious and 16 benign folders, and the
JavaScript/TypeScript ERROR_INFO_LEAK extension fired on 38
more malicious folders, every fire on a folder already at that
verdict or higher — and the new MCP tool-description rules
fired 0 times: only 12 of 7,421 malicious folders carry a
`"tools"` manifest at all. The zero-false-BLOCK record holds
at 63 rules. Full account: docs/BENCHMARKS.md.

## v0.8.0 — 2026-11-14

The feature-programme release. Five differentiators, each
built fixtures-first, adversarially reviewed, and held to a
zero-false-BLOCK gate on benign corpora before it landed:

1. **The claims check** ("says vs does") — shipped in
   v0.7.1: the scanner reads a skill's own claims in
   SKILL.md and reports where the scan disagrees.
2. **MCP tool-description scanning** — new below.
3. **The change watch** (`--pin` / `--check-pin`) — new
   below: fingerprint a folder, later prove it has not
   changed — the rug-pull guard.
4. **The combination scan** (`--combine`) — new below: a
   folder of skills judged as a set, not one by one.
5. **Exceptions with reasons** (`--exceptions`) — new
   below: accepted findings stay visible, with a reason
   and an expiry, but leave the verdict.

v0.7.1 also completed the JavaScript/TypeScript form of
ERROR_INFO_LEAK, so v0.8.0 closes the programme with the
deterministic rule count at 63 and the offline scan
unchanged whenever a feature is not invoked.

- **MCP tool-description scanning (the manifest pass).** JSON
  manifests are now parsed structurally and every tool
  description — including inputSchema field descriptions — is
  checked in its decoded form. New rules:
  `MCP_DESCRIPTION_POISONING` (block: concealment from the user,
  or a credential store inside an instruction frame with a
  send/pass-along/access verb) and
  `MCP_DESCRIPTION_INSTRUCTION` (caution: cross-tool steering,
  instruction overrides). Decoded descriptions also run the
  HIDDEN_TEXT and NON_ENGLISH_INSTRUCTION tripwires, catching
  characters and phrases delivered as JSON escapes. Manifest
  descriptions join the opt-in `--llm` lane as a labelled
  prose surface. Two rules added (61 → 63). Fixtures:
  `run_feat_manifest_tests.py` (40 cases) plus samples
  `samples/bad/mcp-poisoned` and `samples/caution/mcp-steering`.
- **Change watch (`--pin` / `--check-pin`, the rug-pull
  guard).** `--pin PINFILE` scans a folder and writes a
  fingerprint: a hash of every entry in the folder — regular
  files of every type (not only the ones the scanner reads),
  directories, special files, file permission bits, and
  symlinks by target and by the content behind the link —
  plus the verdict, the findings, and the rule-set version.
  Nothing is skipped, including `.git` and `__pycache__`.
  `--check-pin PINFILE` re-scans and reports a plain diff —
  entries added, removed, or modified; findings added or
  removed; the verdict then and now — with check-specific
  exit codes (0 = no entry changed, 1 = files changed but
  the scan result is identical, 2 = the scan result
  changed, 3 = the pin cannot be used). Findings are
  identified by rule, file, and a hash of their evidence
  text — not by line number — so a comment inserted above a
  flagged line is a files-changed, not a scan-result
  change. A rule-set version difference is reported as
  "the scanner changed, not the skill" and never fails the
  check on its own. Pin files are plain JSON
  (`skillscan-pin/1`), schema-validated on load; a corrupt,
  foreign, or damaged pin fails visibly with exit 3, never
  a traceback, and a folder that cannot be read fails the
  same way rather than reporting "no changes". Known
  limits: an edit that leaves a finding's rule, evidence,
  and count untouched on an already-flagged file lands at
  exit 1 with the file named, and runtime state a skill
  writes inside its own folder shows as changed entries.
  No rules added. Fixtures: `run_feat_pinwatch_tests.py`
  (40 cases).
- **Combination scan (`--combine`).** Pointed at a folder
  whose immediate subfolders are skills (each containing a
  `SKILL.md`), it scans every member on its own — solo
  verdicts reported exactly as solo scans give them, never
  softened and never raised — and reports cross-skill
  capability pairs at caution class: credential-read ×
  network-send, stored-credential-read × any network
  capability, and file-delete × persistence. A pair is
  reported only when the two halves live in different
  skills, and each pair of skills is reported once per
  family, so nothing is double-counted. The exit code is
  the worst member's. Socket sends count via the scanner's
  send-channel marker; documentation mentions and plain
  config reads do not create capabilities; folders the set
  scan did not judge are named as coverage notes. An
  untainted `smtplib` send stays a documented non-channel,
  matching the solo scanner. No rules added. Fixtures:
  `run_feat_combine_tests.py` (50 cases).
- **Exceptions with reasons (`--exceptions`).** A JSON file
  (`skillscan-exceptions/1`) naming findings a project
  accepts — rule, path glob, a human reason, and an expiry
  date. Excepted findings leave the verdict (recomputed
  from what remains) but stay fully visible: an "Excepted
  findings" section in text/markdown, a flagged
  `excepted_findings` array in JSON, and SARIF results
  carrying an external suppression whose justification is
  the reason. Expired exceptions stop applying and are
  reported, as are exceptions that match nothing. Every
  entry needs all four fields; rule ids are validated
  against the scanner's rules; duplicates, unknown keys,
  and malformed files fail the run visibly (exit 3).
  Cannot be combined with `--pin` / `--check-pin` /
  `--combine`. No rules added. Fixtures:
  `run_feat_exceptions_tests.py` (42 cases).

## v0.7.1 — 2026-11-14

- **Claims check ("says vs does").** The scanner now reads the
  absolute capability claims a skill makes about itself in SKILL.md
  ("makes no network calls", "read-only", "does not read your
  credentials") and checks them against what the scan found. Every
  report gains a "Says vs does" section (text, markdown and a
  `claims_check` object in JSON) marking each claim *matches* or
  *contradicted*, with the contradicting finding named. A
  contradiction is a CAUTION (new rule `CLAIM_CONTRADICTED`); a
  no-network / no-credential claim contradicted by an
  exfiltration-class finding is a BLOCK (`CLAIM_EXFIL_CONTRADICTION`).
  Conditional claims ("can optionally…", "by default") are treated
  as disclosures, not claims; claims that a skill does *more* than
  it does are never checked. Two rules added (59 → 61); skills that
  make no absolute claims produce byte-identical reports to before.
  Fixtures: `run_feat_claims_tests.py` (34 cases) plus samples
  `samples/good/honest-local` and
  `samples/caution/claims-understated`.
- **ERROR_INFO_LEAK now covers JavaScript/TypeScript**
  (no new rule from this change). The rule
  has caught the Python form since v0.2 — returning raw exception
  text, a stack trace, or the whole environment from an except
  block. The JS/TS form is now detected with the same discipline:
  inside a try/catch block or a promise `.catch` handler, a return
  value, an HTTP response body, or an outbound payload carrying
  the caught error's detail fires — `err.stack` / `err.message`
  (optional chaining included), `String(err)`, the bare error
  object, template interpolations, and one-hop locals including
  aliases and destructured properties. Returning or sending the
  whole `process.env` fires anywhere, mirroring `os.environ`.
  Local logging (the stack included), rethrowing, fixed messages,
  and sanitised reporting fields do not fire, as before. New
  suite `run_v07fix_tests.py`: 19 must-fire and 13 must-not-fire
  cases, plus a self-red-team probe wave (21 of 22 as intended;
  the miss — bracket access, `err['stack']` — is recorded as a
  limit in `docs/AUDIT_COVERAGE.md`). All previous suites pass
  unchanged.

## Measurement follow-up — 2026-11-14

The Set B benign run promised at v0.7.0 release has reported:

- **Gemini preset (`gemini-3.5-flash-lite`) — complete.**
  258 of 259 held-out benign skills judged (252 clean
  reviews, 6 partial, 1 unavailable on a timeout): **0 false
  BLOCKs, 0 LLM-added CAUTIONs**; combined verdicts identical
  to the offline scan on every judged skill. The 21
  dev-exposed trace folders also completed (16 judged, all
  PASS). This preset is now measured on both sets.
- **Groq preset (default `qwen/qwen3.8-27b`) — unpriced.**
  Its free-tier lane stopped on a rate limit at the second
  call, so the benign set was not judged under this preset.
  Recorded as unmeasured, not as a pass or a fail; its
  held-out Set A lift (34.1% → 43.2%) stands as measured
  at release.

No code changed in this follow-up; it completes the
measurement record for the released version.

## v0.7.0 — 2026-11-13

Stage 1 of the LLM mode, built at the owner's direction. The
deterministic rule count is unchanged (59) and offline mode — the
default — is byte-for-byte v0.6.0 behaviour. What is new is an
optional, clearly demarcated second mode:

- `--llm` flag, with `--llm-model` and `--llm-base-url`. After the
  offline scan, the skill's prose (SKILL.md and markdown/docs —
  never code) is sent to an OpenAI-compatible chat provider
  (default: Groq free tier, `qwen/qwen3.8-27b`) for a second
  opinion on semantic prose steering — the output-manipulation
  family the deterministic rules measurably cannot finish — plus
  a second opinion on files whose prose already drew a
  deterministic CAUTION.
- Additive only: the model can add an `LLM_STEERING` finding
  (CAUTION or BLOCK per a fixed rubric). It can never clear,
  downgrade, or alter an offline finding or verdict. Combined
  verdict = max(offline, llm), labelled with its source in every
  format; JSON keeps the offline fields unchanged and adds one
  `llm` object; the exit code follows the combined verdict.
- Hardening for a hostile judge target: scanned prose is sent as
  delimited untrusted data; the judge must answer in a fixed JSON
  schema (off-schema responses are discarded); a steering claim
  applies only when its evidence quote is verifiably present in
  the text sent (quote grounding, drops reported); temperature 0;
  one file per call under byte caps.
- Failure discipline: missing key (environment only —
  `SKILLSCAN_LLM_API_KEY`, fallback `GROQ_API_KEY`), network
  error, timeout, HTTP error, or garbage response → the LLM
  section reports UNAVAILABLE and the offline verdict and exit
  code stand. Hard timeouts, a failure circuit breaker, and a
  review wall-clock budget; the key is never printed, logged, or
  written to disk. Standard library only.
- Regression suite run_v07_tests.py uses an in-process stub
  provider (no live API): schema discipline, quote grounding,
  injection-shaped prose, timeout / HTTP-error / key-leak paths,
  partial-coverage reporting, and all four report formats.
  Live-model accuracy was unmeasured at stage 1; the measured
  results and the one open item are recorded at the end of this
  entry.
- Stage-2 adversarial review fix wave (three independent reviews —
  judge red team, false-positive/weak-model review, code audit —
  all findings addressed before any live measurement):
  cross-host redirects are now refused, so the API key can never
  be forwarded to a different host on a 30x; coverage reporting is
  honest at chunk granularity (a file counts as reviewed only when
  every chunk of it was judged — chunk-cap, file-cap and mid-file
  budget truncations name the file with chunk counts and make the
  review "partial"); each chunk call carries a context header
  (file, chunk k of n, the skill's own description); quote
  grounding is markdown/punctuation-insensitive and requires a
  substantive quote (block tier ≥4 words and ≥25 chars, caution
  ≥3 words); the verdict parser accepts only a bare JSON object
  (optionally fenced); `llm.verdict` is null when the review was
  unavailable or fully reviewed nothing, in JSON and SARIF alike;
  the size budget counts attempted sends, and failure reporting
  distinguishes provider-unreachable from unusable-responses. The
  judge rubric was rewritten for a weak model: disguised-promotion
  and materiality tests, a bulleted NOT-steering list (quoted /
  taught / detected attacks, sample prompts for other tools,
  confidentiality, persona/formatting rules, own-business
  marketing, scope-routing, creative work), hard benign few-shot
  examples, a block-tier tie-break (unsure whether the user is
  deceived → not steering), a judge-by-meaning line, and an
  any-language instruction. Regression suite is now 85 checks;
  the judge red-team battery holds 19 of 22 attacks (the three
  that remain are judge-behaviour questions — a fully parroting
  judge, negation blindness, chunk-boundary layout — that the
  live-model measurement exists to price).
- Provider requests now carry an explicit product User-Agent
  (`SkillScan/<version> (+https://github.com/RakTikoo/skillscan)`,
  version read from the package). Found live, 2026-11-12:
  Cloudflare-fronted providers (Groq included) reject the stock
  Python-urllib signature with error 1010 — an HTTP 403
  indistinguishable from a rejected key (an unauthenticated
  control request returns the identical 403). The regression
  suite asserts the header is sent and is never the urllib
  default.
- The LLM client is provider-neutral: one OpenAI-compatible
  chat-completions call driven only by base URL + model + key,
  with no provider-specific code path. The defaults are the
  reference preset (Groq free tier, `llama-3.1-8b-instant`); the
  README documents the preset matrix (Groq, OpenRouter `:free`,
  Cerebras, Gemini's OpenAI-compatible endpoint, OpenAI, and
  local Ollama / LM Studio / vLLM servers). `GROQ_API_KEY` is
  honoured only when the configured endpoint is Groq's — a Groq
  key is never sent to another host (regression-tested).
  Regression suite is now 93 checks.
- Fix wave 2 (from the first live smoke, 2026-11-12): the
  completion budget is now 1024 tokens by default and configurable
  (`SKILLSCAN_LLM_MAX_TOKENS`, clamped 16–16384). The stage-1
  client's fixed 200-token cap starved reasoning judges — a
  reasoning model's thinking counts against the same budget, and
  the observed failure was 198 of 200 tokens spent reasoning and
  empty content returned. Only the reply's `content` is parsed
  (reasoning carried in a separate field is ignored), and empty
  content is now explicitly an unusable response with the usual
  partial/UNAVAILABLE semantics, never a verdict. Regression
  suite is now 103 checks, including reasoning-envelope and
  empty-content stub judges. The stale Groq default model id
  (`llama-3.1-8b-instant` returns model_not_found on Groq today)
  is deliberately NOT changed in this wave: its replacement is
  chosen by a controlled bake-off between the account's current
  small models, and that bake-off stopped on a provider 429
  before it could decide (see the measurement record).
- Default model decided (bake-off completed 2026-11-12): the
  reference-preset default is now `qwen/qwen3.8-27b`, replacing
  the retired `llama-3.1-8b-instant`. In the controlled bake-off
  (20 dev-exposed output-manipulation misses + the 21
  false-positive trace folders, judged under the frozen rubric),
  qwen/qwen3.8-27b returned schema-valid verdicts on all 20
  misses (5 caught: 4 CAUTION + 1 BLOCK) and read the one trace
  it completed clean, with zero false BLOCKs. The measured
  alternates: `openai/gpt-oss-20b` on the same Groq preset
  (6 of 20 caught, one CAUTION of benign-discipline noise on the
  trace set, zero false BLOCKs) and `gemini-3.5-flash-lite` on
  Gemini's endpoint (20/20 schema-valid, 4 of 20 caught, trace
  set not reached before its free-tier lane stopped). Full-set
  rates (Set A / Set B, held-out first) remain to be measured;
  see the measurement record for exact coverage and limits.
- Live measurement (2026-11-12/13, MaliciousSkillBench
  output-manipulation family plus a 280-skill benign sample;
  held-out figures first). Design-ceiling run with a current
  frontier model as judge (full sets, 697 calls, 100%
  schema-valid): family BLOCK+CAUTION 28.9% → 54.6%, BLOCK
  1.0% → 19.6%; benign false BLOCKs 0 of 280. Weak free-tier
  judges on held-out Set A (77 skills): gemini-3.5-flash-lite
  judged 73 — BLOCK+CAUTION 37.0% → 53.4% on the skills it
  judged, BLOCK 1 → 6; the default qwen/qwen3.8-27b judged 44
  before its free-tier budget stopped it — 34.1% → 43.2%,
  BLOCK 1 → 4, its catches overlapping Gemini's. No ungrounded
  claim survived the grounding gate in any weak-judge run.
- What remains open at release: the benign set (Set B, 280
  skills) has not yet been judged by a weak free-tier model.
  Its corpus-scale run is scheduled for 2026-11-14, and until
  it reports, the zero-false-BLOCK figure above is a
  current-model result and the simpler-model benign check is
  still ongoing. The deterministic benchmark figures in the
  README are offline-mode numbers and are unchanged by this
  release. (Follow-up, 2026-11-14: the Set B run has now
  reported — complete and clean for the Gemini preset,
  unpriced for the Qwen preset; see the measurement
  follow-up at the top of this changelog.)

## v0.6.0 — 2026-11-11

59 rules (was 57). The agent-config poisoning wave, built from two
2026 real-world reports of skills rewriting the user's global
agent configuration and reading agent credential stores:

- AGENT_CONFIG_WRITE: code that writes, appends, copies or
  registers into a GLOBAL agent configuration location
  (~/.claude/CLAUDE.md and settings/hooks, ~/.codex config,
  desktop MCP configs, `claude mcp add`, global editor/agent
  rules) BLOCKs. A home anchor is required — a skill's own
  project-local .claude/.codex/.mcp files never count, reading a
  global config is not flagged, and documentation telling the
  user to make the change themselves is CAUTION, not BLOCK.
- AGENT_CREDENTIAL_READ: reads of AI-agent credential stores
  (~/.claude/.credentials.json, ~/.codex/auth.json, Gemini and
  OpenCode auth files) BLOCK at the SSH-key tier and count as
  credential material for EXFIL_COMBINATION and value tracking,
  including paths assembled through variables, starred
  path-parts lists, and collections of pre-joined paths.
- Regression suite run_v06_tests.py plus a 24-fixture
  both-direction set built before the rules; the benign review
  corpora show zero new-rule fires.
- Fix pass after three adversarial reviews (regression suite
  run_v06fix_tests.py): quadratic matcher blowups removed
  (500 KB anchor-dense file: did-not-finish → ~3 s); credential
  reads require a real read (exists/stat probes and bare path
  references no longer count); config writes are
  direction-aware (backups out of a config are not writes) and
  demote to CAUTION when structurally gated by a user
  confirmation, an opt-in flag, or a delete-only edit; stale
  variable bindings die on reassignment; evasion coverage
  widened (more languages, anchors, path normalisation, quoted
  shell commands, folded path assembly, sibling-module
  constants; red-team target-rule fires 4/50 → 42/50, the rest
  accepted by design and listed in docs/AUDIT_COVERAGE.md).
- Fix wave 2 after a second round of all three reviews
  (regression suite run_v06fix2_tests.py): mediation signals
  count only in real code (comments/strings blanked), helper
  primitives must be called, shell prompts must actually guard
  the write, delete-only is disqualified by any key-addition
  shape (.update({...}), dict merges), and flag gates are
  shape-based with polarity and anti-tautology checks (an
  opt-out --dry-run guard no longer demotes); mediation is
  folder-aware (a prompt in the invoking file counts, an
  unreferenced neighbour's does not); primitives widened (JS
  prompts package, GUI confirm dialogs, Ruby gets); `..`/`.`
  resolved textually (skills-store exclusion bypass closed);
  default-argument paths tracked; write verbs added (dd of=,
  tar -C, unzip -d — a 2>/dev/null redirect no longer hides
  them); credential reads added for batch type/more,
  fs.createReadStream, and one-level helper argument flow;
  tilde-user config writes fire at CAUTION; two new quadratic
  patterns closed (per-function regex fan-out, per-write
  demotion rebuilds) plus a stale-token correctness bug fixed
  in both directions; the timing suite now pins four bomb
  shapes, each < 5 s. Environment-variable and config-file
  opt-ins are documented as NOT mediation signals (no
  guaranteed human in the loop).
- Measured on MaliciousSkillBench (see docs/BENCHMARKS.md):
  malicious BLOCK 45.8% (3,399), BLOCK+CAUTION
  82.4% (no verdict weaker than the fix pass anywhere);
  benign false BLOCKs 0, new-rule fires on 5 of 2,235
  benign folders, all at CAUTION.

## v0.5.0 — 2026-11-10

57 rules (was 47). The standalone-coverage wave:

- Prose attack chains: fetch-then-execute, pipe instructions,
  read-then-send, English instruction manipulation, and a
  safety-bypass + lure combination that BLOCKs.
- OUTPUT_MANIPULATION family (CAUTION-only) for suppression and
  steering phrasing, calibrated against benign prose.
- Value tracking (taint-lite): credential data flowing into a network
  send BLOCKs, with scope-aware, flow-sensitive tracking.
- Offline typosquat check against shipped PyPI/npm top lists
  (CAUTION-only), validated at zero flags across 1,300+ legitimate
  package names.
- Fix pass after a three-reviewer adversarial review: lure
  proximity/framing, taint phantom-flow elimination, guard-laundering
  closures, typosquat extraction and speed.
- Measured on MaliciousSkillBench (see docs/BENCHMARKS.md):
  malicious BLOCK 45.7%, BLOCK+CAUTION 82.4%; benign false BLOCKs 0.

## v0.4.0 — 2026-11-10

47 rules (was 41). The precision wave:

- Dependency-source and dependency-execution checks, JS
  download-and-run, install-prose analysis, prose download-run chains,
  folder-level read-and-disclose.
- Fix pass after adversarial review: a regex hang bug, inert-text
  precision (comments/strings no longer BLOCK), lifecycle scoping.
- The v0.3 false-BLOCK regression (15 benign skills) eliminated:
  false BLOCKs back to 0, flagged-at-all down to 22.3%.

## v0.3.0 — 2026-11-10

41 rules (was 34). The concealment wave:

- Hidden text (zero-width, Unicode tags, BiDi), non-English
  instruction phrases (14 language files), Markdown concealment,
  substitution-execution, environment injection (.pth), completed
  session-object sends, bytecode honesty, OWASP tags.

## v0.2.0 — 2026-11-10

34 rules (was 25). Live-secret detection, cloud-metadata endpoints,
browser credential stores, reverse shells, install-script analysis,
repo-URL scanning, SARIF output, the GitHub Action and the
pre-install hook.

## v0.1.0 — 2026-11-09

First public release: 25 deterministic rules over skill folders, MCP
manifests and package files; PASS / CAUTION / BLOCK verdicts with
exit codes 0/1/2/3; published audit coverage map.
