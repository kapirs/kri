# kri

A CRI runtime written in Rust that runs OCI containers with **crun** and
targets **100% upstream `critest` conformance**. It is independent of any
Kubernetes distribution or controller: the only integration point is the
CRI gRPC socket that a kubelet (or `critest` directly) connects to.

## Design

- **crun is the only runtime.** There are no systemd units, no service
  manager and no OCI bundle indirection through a supervisor. `kri`
  creates the OCI bundle, forks `crun run`, and supervises the child process
  directly, exactly like CRI-O supervises a runtime.
- **Rust owns the CRI contract.** The RuntimeService and ImageService are
  served over a unix socket using the generated `k8s-cri` v1 types. Every
  CRI field is mapped to an OCI config field or an equivalent Rust-side
  behavior — there is intentionally no "systemd owns security" shortcut.
- **One owner per control.** A capability, syscall filter, UID/GID, mount,
  namespace or resource limit has exactly one owner. Where crun can express
  it, the OCI `config.json` carries it. Where a behavior is Rust-side
  (image consistency, container state/exit codes, logs, streaming), the Rust
  runtime implements and tests it directly.
- **Streaming is first-class.** Exec, Attach and PortForward speak the
  v5/v4 WebSocket protocols with byte-prefixed stream IDs, verified by
  upstream `critest`.
- **No bespoke client.** The `k8s-cri` crate already ships generated CRI
  clients; consumers talk to `kri` through those, so this crate contains
  only the runtime/server side.

## Conformance

The acceptance gate is upstream `critest` v1.37.0 run **directly against the
CRI socket, without a Kubernetes cluster**: no kubelet, no kind, no CNI.
The runtime under test must satisfy every applicable spec. Any spec that is
truly inapplicable to a direct-socket setup must be justified with source
evidence, not silently skipped.

CI runs:
1. `cargo test --all-targets` and `cargo clippy --all-targets -- -D warnings`.
2. Upstream `critest` against the built runtime, with exec/attach/port-forward
   exercised over WebSockets.

## Status

- Local gates and the CI unit job pass: `cargo test --all-targets`,
  `cargo clippy --all-targets -- -D warnings`, `cargo fmt --all --check`.
- First upstream `critest` signal (run directly against the CRI socket on a
  plain `ubuntu-24.04` runner, no Kubernetes): the `Runtime info` conformance
  specs (`runtime should return version info`, `runtime should return runtime
  conditions`) passed. Full-suite conformance work is ongoing.
