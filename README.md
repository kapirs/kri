# kri

A CRI runtime written in Rust that runs OCI containers with **crun** and
targets 100% upstream `critest` conformance, at a fraction of the resource
cost of a full runtime daemon. It works standalone behind its CRI gRPC
socket, or embedded in-process with no gRPC layer at all.

## Layout

| Crate | Purpose |
| --- | --- |
| `crates/kri-core` | The CRI state machine: every v1 semantic as a pure decision over the [`RuntimeIo`] trait. OCI bundle rendering, the CRI log format, IPAM, persisted records. No I/O. |
| `crates/kri-io` | The real `RuntimeIo` on Linux: crun processes, bridge/veth/NAT networking, overlayfs writable layers, cgroup v2 limits and stats. |
| `crates/kri-store` | The OCI image store: registry client with auth + transient-failure retry, platform-aware manifests, content-addressed snapshots. |
| `crates/kri-nri` | The NRI plugin support: the ttrpc wire, the plugin registry and the adjustment conversions. |
| `src/` | The standalone server: a thin tonic gRPC adapter, the WebSocket streaming endpoints (exec/attach/port-forward), and the `kri` binary. |

NRI plugin support lives in-tree, in the `crates/kri-nri` crate: the
ttrpc wire, the plugin registry and the adjustment conversions. Start
the server with `--nri-socket PATH` to serve the plugin API on any unix
socket (off by default); the failure policy is upstream's default — a
plugin that times out or disconnects is dropped and the request
proceeds without it.

## The state machine and the IO seam

`kri-core::CriRuntime` decides everything — which CRI call is legal in
which phase, which OCI bundle a request becomes, which address a pod gets,
which signal a stop sends. Everything that touches the outside world is
one method of `kri-core::io::RuntimeIo` ("run this container", "attach
this pod to the network"). The production implementation drives crun and
`iptables`; tests supply a scripted in-memory implementation and assert on
the exact sequence of calls, so the whole CRI contract is testable without
Linux. An embedding host that wants the runtime in-process implements
`RuntimeIo` (or reuses `kri-io`) and calls `CriRuntime` directly — no
socket, no serialization.

## Running standalone

```sh
kri server --socket unix:///run/kri/kri.sock --root /var/lib/kri
# or, when a client needs TCP (the kubelet rejects unix :authority):
kri server --socket http://127.0.0.1:2375
```

`critest` runs against the socket directly:

```sh
critest --runtime-endpoint unix:///run/kri/kri.sock \
        --image-endpoint unix:///run/kri/kri.sock
```

## Conformance

The acceptance gate is upstream `critest` v1.37.0 run directly against
the CRI socket, without a Kubernetes cluster. Baseline on qreta-dev
(2026-11-30, the pre-restructure runtime): 5 passed, 44 failed of 142
specs. The restructured runtime replaces that number.

Exec, attach and port-forward ride the CRI websocket streaming protocol
(`--websocket-exec --websocket-attach --websocket-portforward`); SPDY is
not implemented — upstream Kubernetes removes it in 1.38, and the two
portforward specs that need SPDY-over-websocket stay failing by design.

Environment gotcha (qreta-dev): the VM's systemd PID 1 itself runs under
seccomp filters, and seccomp filters are inherited across fork/exec —
any daemon spawned by systemd passes them into every container and exec
payload it spawns, so `/proc` always reports `Seccomp: 2` there and the
two "unconfined" seccomp specs cannot pass for ANY runtime on that VM.
Run the server from an unfiltered lineage (`sudo setsid kri server …`
from a shell) when validating those specs; the rendered OCI spec itself
is correct — nil and explicit-unconfined containers get no filter.

Resource footprint on qreta-dev, steady state: kri ~15 MB RSS vs
CRI-O ~51 MB and containerd ~27 MB.

Feature surface beyond the passing baseline: the CRI metrics endpoints
(descriptors + per-container pod metrics), recursive read-only mounts
(`rro`), image volumes with subPath and digest echo
(`Mount.image.image_ref`), user namespaces (POD/NODE modes with the
single-mapping contract), SupplementalGroupsPolicy (Merge/Strict), and
AppArmor/OCI seccomp profiles (OCI-pulled profiles are rejected — the
KEP-6061 pull model has no producer here). Streaming-only RPCs
(`stream_*`, checkpoint/restore without CRIU) answer `Unimplemented`,
which clients treat as "not supported" rather than an error.

qreta-dev boots a host-provided kernel (`init=/exe.dev/bin/exe-init`,
no grub), so enabling AppArmor there requires adding
`apparmor=1 security=apparmor` to the VM launcher's kernel arguments
and rebooting — it cannot be turned on from inside the guest.
