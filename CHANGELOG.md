# Changelog

Quarters follows [Semantic Versioning](https://semver.org/). Until 1.0, minor
versions may refine the space format and environment contract; migrations and
compatibility notes will be called out here.

## 0.1.0-alpha.4 (unreleased)

- Relicense from Apache-2.0 to AGPL-3.0-or-later from this release onward, with
  a commercial licence available from Agenxy. Releases through 0.1.0-alpha.2
  remain Apache-2.0.
- Move rmcp to 3.8.0 and conform to MCP 2026-07-28 on it: a discover-only stdio
  client now exits cleanly, a ping carrying modern `_meta` is refused as a
  removed method while a bare pre-initialize ping is answered, and the
  conformance audit is recorded in `docs/mcp/VERIFICATION.md`.
- Move the toolchain to Rust 1.99.1, Bun 1.4.4 and Node.js 26.13.0 (LTS), and
  refresh exact dependency, npm, GitHub Action, maturin and uv pins to current
  releases.
- Search the Quarter's own `~/.local/bin`, `~/.cargo/bin`, `~/go/bin` and
  `~/.bun/bin` before the host PATH, so a tool installed inside a Quarter is the
  one that runs (ADR 0013).
- Back off exponentially (1 to 128 ms, at most 255 ms) when a private file or
  agent registry is caught mid replacement, still failing closed after the
  bound, so a reader outlasts real writer churn on fast filesystems.
- Document mise inside a Quarter: its config and trust state follow the Quarter
  home, so host mise shims need tools configured in the Quarter or `quarters
  host`. The tool compatibility test now probes concrete executables, not
  multiplexing shims.
- Treat a private file or SSH-agent registry that APFS reports with no remaining
  link during an atomic replacement as a replacement in progress and re-read it,
  instead of failing a concurrent `agent start`, `list` or `status` as corrupt;
  a real extra hard link still fails closed, and the error now names which.
- Release a cancelled MCP request's ID and capacity at once when its handler
  never started, and let a request reusing a cancelled ID wait boundedly for its
  operation to finish instead of closing the session.
- Let `recover` read rollback state within the five-second management bound, so a
  concurrent recovery queues instead of failing at the 500 ms observer bound;
  read-only status keeps the short bound.
- Always give an exited private-agent launcher its single relaunch, with its own
  five-second window, even after lock waits spent the shared startup budget, and
  report an agent that exits on every attempt as such instead of implying one.
- Refuse, in CI and npm publication, any release binary that still contains a
  `QUARTERS_TEST_` hook, so a profile enabling debug assertions cannot ship.
- Move tokio to 1.54.1, past the `AsyncFd` I/O-safety advisory RUSTSEC-2026-0386.
- Treat a Linux private-agent process that exits between opening and reading
  its `/proc` stat (ESRCH) as gone instead of failing concurrent `agent start`.
- Report an empty unnamed `status` for a store that does not exist yet instead
  failing to create its observation lock; inspection still creates nothing.
- Move the pinned toolchain to Rust 1.99.0, Bun 1.4.2 and Node.js 26.10.0, and
  refresh exact dependency pins to current stable releases, including rmcp
  3.5.0 with its `ServerConfig`/`ClientConfig` names and jsonschema 0.58.5.
- Add opt-in `quarters discover` for one directly supervised command: bounded
  descriptor-relative metadata snapshots of selected Quarter home/runtime
  roots, path-free classified deltas, explicit observation limits, and stable
  JSON on a caller-supplied close-on-exec report descriptor.
- Preserve child stdout, stderr and native termination status; hold an
  exclusive cooperative lifecycle lease, prepare runtime launch state before
  the first scan, observe later child writes beneath the runtime launcher
  directory, and suppress the complete delta after any scan bound or
  observation gap.
- Make discovery previews non-mutating and non-locking; apply independent
  per-root entry/time budgets, a bounded pending-name budget, per-root
  completeness evidence and path-free unreadable-directory classes.
- Consume and validate caller-transferred report descriptors before opening any
  Quarter or store state, preventing an absent descriptor number from aliasing
  an internal activity lock. Keep the reopened sink close-on-exec, preserve
  regular-file append/position behavior, support blocking anonymous pipes, and
  reject Linux sockets, named FIFOs and nonblocking pipes explicitly. Preserve
  native `/dev/fd` duplication on macOS, document its broader writable
  descriptor contract, and test named-FIFO delivery. Test that Linux restores
  blocking mode on a reopened anonymous pipe.
- Conservatively extend host-fork sensitive-path refusal to nested credential
  shapes shared with discovery, including common agent-state roots and
  descendants of basename- or suffix-matched directories.
- Disclose ASCII case-insensitive credential-shape matching and publish one
  `complete` observation signal instead of two synonymous booleans.
- Keep discovery out of MCP, ordinary logs and persisted Quarter state. Report
  host access/writes and detached writers as unmeasured instead of inferring
  isolation from an unchanged Quarter tree.
- Remove the unreleased `.quarters-store-migration.json` refusal, its
  `migration_marker` doctor/MCP field and the `active-migration` diagnosis
  state before first publication. No released Quarters version emitted them,
  and no command ever created or cleared the file. Structured
  `quarters_doctor` success and failure output is now validated against its
  published MCP schema.
- Add experimental Linux `--confinement filesystem` for `env`, `enter` and
  `exec`: a fail-closed Landlock ABI-3 policy, Quarter-home working directory,
  reconstructed tool PATH, private runtime launcher and exact JSON plan.
- Require full Landlock enforcement with `no_new_privs`; deny ungranted content
  reads, directory enumeration and mutation without claiming metadata, process,
  network, IPC, device, same-UID or inherited-descriptor isolation.
- Keep macOS confinement unsupported, block store management inside the Linux
  domain, and require real Landlock enforcement in hosted Linux acceptance.
- Compose confinement with the default-store Linux home view by constructing
  one pre-mount policy; reject stores beneath executable grants, admit only the
  exact derived resolver file, and expose readable PATH entries and grant sources.
- Treat store inspection, including unnamed `doctor`, as unavailable inside an
  existing Linux home view because the authoritative host store is overmounted.
- Keep no-store current, prompt, shortcut-status and managed OpenSSH routes
  available in restricted contexts while shortcut mutation remains refused.
- Keep the private Linux runtime outside both environment and passwd homes so
  an alternate `HOME` cannot place the launcher beneath a later home-view mount.
- Add invocation-local Linux `--grant-path PATH:ro|rw` data grants and portable
  `--workdir`; reject executable authority, reserved-state overlap and changed
  rule-anchor identity, and report the host's legacy TIOCSTI policy.
- Add hosted Ubuntu evidence that the distribution-default unprivileged user
  namespace policy makes optional home-view fail closed without a sysctl override.
- Hold each confined executable by verified device and inode across Landlock
  enforcement, replace the process through `execveat(AT_EMPTY_PATH)`, report
  non-disabled or unreadable legacy TIOCSTI state as an explicit limitation,
  and reject explicit grants that overlap any built-in policy root.
- Disclose that descriptor-bound interpreter scripts can observe `/dev/fd` as
  their source path and inherit one readless `O_PATH` handle required by the
  kernel retry.
- Map a passwd-home `--workdir` through home view only when its Quarter
  counterpart exists; otherwise fail before mounting instead of silently
  changing its meaning.
- Stage and verify the Linux home view below the private runtime, revalidate the
  passwd-home target before its private-namespace attach, verify the mounted
  result, detach the staging mount, and require the composed home-view plus
  Landlock path to run rather than skip in hosted acceptance whenever either
  capability is mandatory.

- Add identity-bound cooperative freeze/unfreeze, immediate stationery capture
  from a current Quarter holding a cooperative lease, and explicit
  `frozen-active` source evidence without claiming filesystem immutability.
- Advance local artifact manifests to schema 3 for source-state provenance;
  earlier Quarters builds reject these new local artifacts, while schema-1
  local artifacts and schema-2 imported templates remain readable.
- Require omitted-name private-agent and adapter commands to match the current
  Quarter's validated name, root and home evidence rather than trusting a name
  marker alone.
- Add versioned keyed-BLAKE3 plaintext bundles for verified templates and
  snapshots, private no-clobber key creation, two-pass authenticated import as
  schema-2 external templates, plan-digest confirmation and atomic publication.
- Reject bundle keys inside the active store, preserve legal parent-relative
  links and deepest leaves, release hostile path metadata at directory close,
  validate authenticated provenance before extraction, and report post-commit
  durability or cleanup failures without implying that publication vanished.
- Pin Bun 1.4.2 as the typed npm launcher's development package manager and
  lockfile owner, rename its local gate to `make launcher-check`, and retain
  npm as the consumer installation, artifact packaging and publication surface.
- Add previewed, digest-confirmed host shell forking with descriptor-anchored
  no-follow source selection, strict credential exclusions, bounded explicit
  files, generation revalidation, private provenance and atomic publication.
- Require a distinct `--replace-generated` plan before replacing generated
  startup files; creation never evaluates copied content and MCP deliberately
  receives no host-fork authority.
- Give every newly created profile and workspace an opaque schema-3 identity;
  add an atomic legacy-profile upgrade and recoverable display-name rename
  without breaking existing snapshot binding.
- Add an explicit per-space OpenSSH agent lifecycle with bounded startup and
  shutdown, private ownership records, process and socket-identity checks,
  protocol liveness, fail-closed environment injection and narrow recovery.
- Publish the private-agent `starting` reservation under its lifecycle lock,
  retain a separate startup-owner lease during bounded protocol readiness, and
  revalidate the record and socket when concurrent starters converge on one
  active process or a failed owner terminates its child.
- Publish private-agent records atomically without replacement, advance new
  records to schema 2 with native process-generation binding, and retain
  schema-1 readability. Concurrent starters may re-reserve a proven-dead
  failed launch within one absolute wall-clock deadline; success is returned
  only for a protocol-verified active agent. Deterministic six-caller fault
  injection and partial-record reader stress pin convergence and publication.
- Apply process-generation checks to every private-agent status and recovery
  state, wait for an active startup owner to finish failed-launch cleanup, and
  keep observation, launch and retry under one absolute startup deadline.
- Cap public discovery recursion at 256 levels and extend required Linux
  launcher evidence to prove both home-root and runtime-root deltas through
  Landlock and the bind-mounted home view.
- Add the inspected link change timestamp to shortcut removal's target,
  device and inode checks, narrowing immediate matching-identity reuse without
  claiming a portable same-UID security boundary.
- Install collision-safe `ssh`, `scp`, `sftp` and `ssh-add` invocation adapters
  into new CLI and installed-server MCP spaces; force a protected per-space SSH
  configuration while preserving child output and exit status.
- Add installed-tool compatibility evidence for representative shells, CLIs
  and coding agents when present, with host sentinels proving the probes did
  not mutate host state.
- Preserve the original host environment across nested Quarters launches so
  adapters do not recurse and `quarters host` does not escape only one level.
- Keep agent status and MCP inspection read-only when no runtime exists; verify
  the kernel-reported socket peer PID before advertising or stopping an agent.
- Reject legacy agent start before runtime creation, boundedly reap failed
  launchers and retain failed ownership records when socket cleanup is unsafe.
- Validate every managed-command directory ancestor and adapter context, report
  exact links with a missing launcher as stale, and reverify created links
  before rollback cleanup.
- Override OpenSSH's passwd-home-derived user-known-hosts and default identity
  paths so ordinary adapted invocations do not silently select host SSH state.
- Prevent adapter self-resolution through overmounted Linux home paths by
  rejecting the running executable inode and direct parent-child recursion.
- Keep the complete managed OpenSSH route reachable inside Linux home-view by
  publishing a protected runtime launcher and four verified relative links
  before the host home is mounted over.
- Prevent that distinct runtime launcher from rediscovering a system-installed
  Quarters binary through an overmounted host-home PATH entry; remove staged
  runtime copies after failed publication.
- Canonicalize shortcut-spelled launchers before installing managed commands,
  preserve bounded MCP recovery hints and drain rename recovery in bounded
  batches beyond the inspection ceiling.
- Recognize and re-key the released pre-alpha.4 runtime-directory spelling,
  refusing multiple candidate trees rather than abandoning or merging state.
- Bind Linux home-view launch to descriptor-validated passwd and space homes,
  then verify the post-mount current directory before executing the child.
- Retain generation-safe process handles while stopping private agents: pidfd
  signalling and readiness polling on Linux, and start-time revalidation on
  macOS; removal proves agent absence even when a space home is damaged.
- Bind creation, copy, rollback, template and removal cleanup to retained
  filesystem generations; preserve replacement trees and shortcut links rather
  than deleting pathnames that changed during a transaction.
- Separate protocol result ceilings from 131,072-entry filesystem work budgets
  across space, artifact, rename and recovery scans; ordinary spaces no longer
  consume rollback-marker limits.
- Validate the complete SSH-agent identities response, every persisted launcher
  ancestor, and effective executable access; clean partial private registry
  temporaries without following replacements.

- Add named, verifiable templates and snapshots with create, list, show,
  verify, use, rename and removal lifecycles, stable JSON contracts and private
  content-addressed manifests.
- Add guarded whole-space rollback with mandatory automatic recovery snapshots,
  exact confirmations, durable three-state publication and idempotent
  interruption recovery.
- Extend doctor and confirmed recovery to bounded artifact staging, manifest
  temporaries and rollback state without removing unknown hidden entries.
- Add previewed, transaction-safe `clone` for inactive spaces, with explicit
  sensitive-state confirmation, descriptor-relative traversal, bounded resource
  limits, counted cache/runtime exclusions, fresh controls and atomic publish.
- Harden creation, removal and recovery cleanup for nested owner-read-only
  directories; retire large deletion targets under the management lock and
  delete them after releasing it.
- Add schema-gated expanded workspaces with stable opaque IDs, private common
  user directories, platform-specific macOS conventions, additive CLI/MCP
  reporting and creation support across both MCP revisions. Legacy schema-1
  profiles remain readable and can now be upgraded explicitly.
- Add composable zsh/bash `[q:NAME]` prompt context for new spaces through
  `shell-init`, without rewriting existing startup files.
- Add collision-safe `qts`/`q` shortcut inspection, installation and removal
  against the installed PATH launcher, with stable JSON and doctor reporting.
- Split storage creation/layout policy, reject unknown manifest fields after a
  schema-first probe, and sync parent directories after publication renames.
- Stop exporting a reserved but inactive `SSH_AUTH_SOCK`; the host agent stays
  blocked and the variable remains unset unless a managed private agent is
  fully verified.
- Add a stdio-only MCP server with separately tested `2026-07-28` stateless and
  `2025-11-25` initialized lifecycles.
- Expose typed, schema-validated status, doctor and create tools plus bounded
  help, security and private-status resources; deliberately omit process
  execution, environment inheritance, root selection and deletion.
- Bound MCP frames, response-lifetime concurrency, legacy request IDs, store
  listings and blocking filesystem workers; harden cancellation, duplicate IDs,
  output backpressure and untrusted stored-name presentation.
- Preserve every decoded MCP transport error across SDK receive cancellation,
  reject batches and invalid IDs correctly, and prove recovery after a
  200-request over-capacity burst.
- Bound ordinary MCP responses, transport errors and shutdown to the same
  two-second output-drain deadline.
- Add honest cooperative-lease inspection through `quarters status [NAME]`.
- Validate the `QUARTERS_SPACE` marker against the active store before `current`
  or status reports a process as being inside a space.
- Validate space roots, homes, manifests and activity locks before use,
  rejecting symlinked or non-private anchors.
- Keep healthy spaces inspectable when a sibling is damaged, and permit
  exact-name removal only when the damaged entry's root and lock remain safe.
- Make `doctor NAME` construct and validate the space's baseline environment.
- Add bounded reporting and confirmed cleanup for interrupted internal creation
  and retirement state.
- Serialize lease observation, launch acquisition and removal retirement to
  avoid false activity and deleted-home races.
- Give read-only observation, management and supervisor leases separate bounded
  contention deadlines with jittered retry.
- Classify same-name creation and removal races deterministically, and preserve
  the current-space report inside Linux home-view where the authoritative store
  is intentionally hidden.
- Validate stored names during deserialization and escape terminal control
  characters without damaging printable Unicode.
- Request npm provenance attestations for every native and launcher package.
- `quarters rm` and recovery remove a space of any size. They no longer stop at
  131,072 entries, a limit a Go module cache inside a Quarter could exceed;
  hitting it left the space stranded in trash. Cleanup now bounds only its own
  memory (256 levels, 131,072 queued directories), and `rm` checks those bounds
  before retiring a space, so a space outside them fails and stays in place.
- Recognize the runtime directory name the published alpha.1 and alpha.2
  releases used, so an upgraded space's runtime is re-keyed on launch and
  deleted by `quarters rm` instead of being left behind.
- `doctor` reports, and `recover --confirm stale-state` finishes, a removal
  that alpha.1 or alpha.2 left in trash (`<name>-<pid>-<millis>`) when its
  `rm` failed, including that space's alpha runtime directory. An entry whose
  lease is still held, and the runtime of a space recreated under the same
  name, are left alone.
- Enter `--workdir` by identity: the directory's device and inode are recorded
  when it is validated, and the launch changes into a descriptor with that
  identity, refusing a path replaced in between instead of following it.
- Record why `__CFBundleIdentifier` is inherited (terminal context naming the
  hosting app, like `TERM_PROGRAM`) and test that no other CoreFoundation
  private variable is.
- Bound every private-agent startup lock wait by the startup's remaining
  budget, so a contended lock can no longer stretch startup past ten seconds;
  recording a failure still waits the full lock timeout.
- Include the Linux boot identity in the private-agent process generation, so
  a PID and start time repeated after a reboot never match a stale record;
  records written before this change still match on start time.
- Refuse a non-blocking pipe or FIFO as the macOS `--report-fd`, which shares
  its status flags and could drop the report, and move descriptor reopening
  behind the platform module.
- Keep discovery off network and FUSE filesystems: a mount crossing onto one
  is not entered, is counted in `non_local_filesystems` and marks the root
  incomplete. The scan also runs on a worker thread whose caller stops waiting
  once the time budget passes, so a hung mount can no longer hold discovery.
- Answer `prompts/list` and `completion/complete` with method-not-found:
  Quarters advertises neither capability, and rmcp's defaults returned empty
  results.
- Run the release-binary test-hook guard on the binary each PyPI wheel
  installs, and state in the README that the PyPI workflow builds and tests
  wheels but nothing has been published there.
- Make the quality gate refuse em dashes in repository text and files that
  start with a shell shebang, alongside the existing `.sh` refusal.
- Move the CLI's remaining platform-specific code, the Linux descriptor exec
  and device-number normalization, behind the core platform module.
- Watch every pin for drift: `quarters-quality drift` compares the Rust,
  Bun, Node.js LTS, maturin, uv, npm and cargo-audit pins, every SHA-pinned
  Action, every exact Cargo pin and the launcher's npm dev dependencies with
  their upstream releases, and a daily workflow runs it beside a report-only
  RustSec audit. The gate also refuses a workflow or document that names a
  toolchain version other than the pin, and npm is now pinned (12.2.1) where
  it publishes.
- Audit Quarters against Agenxy's engineering standards
  (`docs/standards/ENGINEERING-AUDIT.md`) and enforce what the audit found:
  code lines at 120 characters, cyclomatic complexity 15, clippy cognitive
  complexity 20, a reason on every lint suppression, the standard's avoided
  vocabulary refused in Markdown, and weekly Dependabot updates for Cargo,
  GitHub Actions and Bun. Two departures are recorded with their reasons.
- Ship manual pages: `quarters.1` and one page per subcommand, generated from
  the command-line definition with `clap_mangen`, checked so they cannot drift
  from `--help`, and installed by the npm launcher and the Homebrew formula.

## 0.1.0-alpha.2 (2026-08-20)

- Stop carrying host credential and agent paths under backup variable names;
  the baseline now satisfies the documented deny-by-default environment policy.
- Refuse Linux home view when supplementary group authority cannot be
  preserved.
- Refuse non-private existing storage roots without changing their permissions.
- Add tested, prerelease-safe PyPI and multi-platform npm distributions with
  short-lived trusted-publishing workflows.
- Add distribution-version, target-build and npm runtime checks, plus package
  assembly preflights, to the release gate.

## 0.1.0-alpha.1 (2026-08-20)

First public alpha.

- Create, inspect, enter, execute within and remove persistent named spaces.
- Redirect `HOME`, XDG roots, shell history, runtime paths and representative
  developer-tool state while preserving the real host identity and authority.
- Start children from a strict environment allowlist with explicit inheritance.
- Restore host state paths through the named `host` escape on baseline spaces.
- Probe macOS and Linux capabilities without overstating confinement.
- Offer an opt-in Linux bind-mounted home view backed by user and mount
  namespaces, with unsupported configurations failing closed.
- Provide stable JSON output for management and inspection commands.
