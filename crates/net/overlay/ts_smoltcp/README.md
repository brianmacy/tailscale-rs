# ts_smoltcp

A copy of [smoltcp] 0.14.0 with changes to its TCP, for `ts_netstack_smoltcp`. It is in the workspace because
`[patch.crates-io]` doesn't reach the applications that depend on us.

- `src/` was copied whole, also what we don't use. It is left out of `rustfmt` and `clippy`, so everything that differs is
  a change of ours: `diff -r src ~/.cargo/registry/src/*/smoltcp-0.14.0/src`.
- The features are those that the netstack uses. The sizes that the original takes from features and environment
  variables are in `config` in `src/lib.rs`, which replaces its build script.
- Licensed as the original, under `LICENSE-0BSD.txt`, our changes included.

What the changes to TCP do (their tests are in `src/socket/tcp/test/changes.rs`):

- A connection begins with 10 segments under way (RFC 6928).

To take a newer smoltcp, apply that difference to its `src/`.

[smoltcp]: https://github.com/smoltcp-rs/smoltcp
