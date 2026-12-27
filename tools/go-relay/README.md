# go-relay

Tailscale's own peer relay server, from its Go client, for one test of tailscale-rs:
`peers_talk_through_a_go_relay_server_without_a_direct_path` in `crates/ts_runtime/src/relay_test.rs`, which checks
our client against the real server. See `main.go` for how the test talks to it.

The test needs it and fails without it:

- With Go installed, the test builds it itself, offline (`GOPROXY=off`, `-mod=readonly`), so a test run never
  downloads anything. Get the modules once:

  ```sh
  cd tools/go-relay && go mod download
  ```

- On a machine without Go, build it elsewhere and name it in `TS_GO_RELAY`:

  ```sh
  cd tools/go-relay && GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o go-relay .
  TS_GO_RELAY=/path/to/go-relay cargo test -p ts_runtime --all-features relay_test
  ```

## Licence

`main.go` is ours, under this repository's licence. It uses `tailscale.com` (BSD-3-Clause, Tailscale Inc. and
contributors) as a Go module, for this test only: none of that code is copied into this repository, and this folder is
left out of the published crates (`exclude` in the `tailscale` package), so nothing of it ships.
