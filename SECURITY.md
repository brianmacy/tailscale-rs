# Security

This is Brian Macy's fork of [tailscale-rs](https://github.com/tailscale/tailscale-rs), with releases tagged
`0.8.0+brianmacy.N`. Report a vulnerability in the fork through GitHub's private vulnerability reporting:
[Report a vulnerability](https://github.com/brianmacy/tailscale-rs/security/advisories/new) on the repository's
**Security** tab. Please don't open a public issue for it.

Say which tag or commit you looked at, and how to reproduce the problem.

A problem that is also in upstream tailscale-rs belongs to Tailscale; see
[Tailscale's security policy](https://tailscale.com/security-policy).

## What every push is checked for

The [fork-checks](.github/workflows/fork-checks.yml) workflow runs on every push to `main` and every release tag:

- formatting, clippy with warnings as errors, and the tests, on Linux and macOS, with and without features
- `cargo deny` (licenses, banned and unknown sources, advisories) and `cargo audit`
- `cargo vet --locked`, with the audits of Mozilla, Google, the Bytecode Alliance, Zcash, ISRG and Embark
  imported, and the rest listed as exemptions in [`supply-chain/`](supply-chain)
- `zizmor` on the workflow itself

The advisories that are ignored, and why, are in [`deny.toml`](deny.toml) and [`.cargo/audit.toml`](.cargo/audit.toml).

## Keeping up with upstream and Go

The [upstream-watch](.github/workflows/upstream-watch.yml) workflow runs every Monday, and by hand. It keeps one
issue, "Upstream watch", up to date with upstream tailscale-rs commits that `main` lacks, the newest stable
[tailscale/tailscale](https://github.com/tailscale/tailscale) release and the newest
[Tailscale security bulletin](https://tailscale.com/security-bulletins/). It comments on the issue, and reopens it if
it was closed, only when one of these is new. A new bulletin or Go release is then checked for fixes to code the fork
has ported, and the fixes that apply are ported, each naming the Go commit it follows.
