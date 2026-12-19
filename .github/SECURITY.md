# Security Policy

## Supported versions

`rust-openbsd` is a pre-1.0 library with a single development branch (`main`).
The current crate version is `0.2.0`, as declared in
[`Cargo.toml`](../Cargo.toml). Security fixes target the latest crate version
and the current `main` branch. No parallel release branches or backports are
currently maintained; upgrade to the latest release.

The crate supports OpenBSD 7.9 and OpenBSD 8.0 as described in
[`README.md`](../README.md) and exposes the additional `openbsd-8-0` feature
surface. A vulnerability in an OpenBSD kernel or C library interface itself
should be reported to the OpenBSD project through its own security process;
report it here as well only if the crate's binding, validation, documentation,
or build configuration is affected.

## Scope

In scope:

- Rust code, public API contracts, and `unsafe` obligations in `src/` and
  `tests/`;
- C ABI declarations and `errno` mapping;
- feature gates and build configuration in `Cargo.toml`;
- repository automation, including GitHub Actions workflows, scripts, and
  dependency or supply-chain configuration in `.github/` and `scripts/`;
- documentation that makes incorrect security claims about the crate.

Out of scope:

- vulnerabilities in applications built with `rust-openbsd`;
- vulnerabilities in the OpenBSD kernel, libc, or system packages themselves,
  unless the crate exposes or maps them incorrectly;
- third-party GitHub Actions or services, except where this repository uses
  them insecurely or misconfigures them.

The crate currently has no runtime or development dependencies. External
dependency handling is described below.

## Reporting a vulnerability

**Do not report security vulnerabilities through public issues, pull requests,
discussions, or comments.**

Use [GitHub Private Vulnerability Reporting](https://github.com/daviduhden/rust-openbsd/security/advisories/new)
for this repository. This opens a private advisory thread visible only to the
maintainer and the reporter. GitHub Private Vulnerability Reporting is enabled
for this repository.

If the private reporting form is temporarily unavailable, open a public issue
that contains **no vulnerability details** and ask the maintainer to restore a
private reporting channel.

## What to include

Provide as much of the following as is available, without including real
secrets, credentials, or unrelated personal data:

- the affected crate version or commit, and whether `main` differs from it;
- the affected module, function, feature gate, or workflow;
- the OpenBSD release and architecture, Rust toolchain version, and Cargo
  feature set used;
- a description of the impact and the security property that is broken;
- minimal reproduction steps, a proof of concept, or a failing test when safe to
  share privately;
- any suggested fix or mitigation;
- whether the issue has already been shared elsewhere and any planned
  disclosure or credit preference.

## Disclosure process

1. The maintainer reviews the private report and uses the GitHub Security
   Advisory thread to ask for clarification and confirm the affected surface.
2. The fix is prepared and reviewed privately, using a temporary private fork
   from the security advisory when collaboration is needed.
3. The maintainer determines affected and fixed versions and whether a CVE
   identifier should be requested through the GitHub Security Advisory flow.
   No CVE is requested or published without the maintainer's explicit decision.
4. A patched release is prepared, and a GitHub Security Advisory is published
   with affected versions, fixed versions, and mitigation guidance.
5. The advisory is published before or together with the fixed release, and the
   reporter is credited if they wish.

No fixed acknowledgement, remediation, or disclosure deadlines are promised.
The maintainer will coordinate timing with the reporter through the private
advisory thread. Please avoid public disclosure, publishing exploit details, or
opening a public issue or pull request until a fix and advisory have been
published or a disclosure date has been agreed in the advisory thread.

## Security advisories

Published advisories are available at:

- <https://github.com/daviduhden/rust-openbsd/security/advisories>

GitHub may also include published advisories in the GitHub Advisory Database
for ecosystem tooling and Dependabot alerts. Maintainers must keep advisory
affected/fixed version ranges aligned with `Cargo.toml`, Git tags and releases
when they exist, and any release notes or changelog. Security-sensitive details
must stay in the private advisory or temporary private fork, never in public
issues, pull requests, comments, CI logs, or public documentation.

## Maintainer advisory workflow

Maintainers should:

1. Triage the private report through GitHub Private Vulnerability Reporting
   and keep discussion in the advisory.
2. Create a draft GitHub Security Advisory and, if needed, a temporary private
   fork for the fix and regression tests.
3. Classify affected and patched versions using the actual crate versions and
   the OpenBSD/feature support matrix.
4. Request a CVE through the advisory interface only when appropriate and
   approved by the maintainer.
5. Publish the fixed release and advisory together, with credit and mitigation
   details, then verify that the advisory's version ranges match the release.
6. Never copy secrets, exploit details, or embargoed information into public
   issues, pull requests, commit messages, workflow logs, or documentation.

## Dependencies and supply chain

The crate is intentionally dependency-free and relies on the OpenBSD C library
and kernel. Adding a dependency requires strong technical justification and
review; no third-party Rust crates, vendored code, or submodules are currently
present.

Repository automation uses:

- Dependabot alerts and Dependabot security updates, which are enabled on the
  GitHub repository;
- Dependabot version updates configured in
  [`.github/dependabot.yml`](dependabot.yml) for Cargo and GitHub Actions;
- GitHub Dependency Graph and the repository SBOM export;
- GitHub Dependency Review on pull requests;
- CodeQL default setup for Rust and GitHub Actions;
- GitHub Secret Scanning and Push Protection;
- GitHub Actions pinned to full commit SHAs, with minimal token permissions and
  no persisted credentials.

If a future dependency or pinned action has a vulnerability that affects this
repository, report it privately through the same GitHub Private Vulnerability
Reporting channel and also notify the upstream project as appropriate. Do not
include secrets or exploit details in a public issue.
