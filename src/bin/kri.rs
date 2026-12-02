//! The `kri` command: run the CRI server (gRPC runtime endpoint plus
//! streaming) against crun on Linux.

use std::path::PathBuf;

use kri::server::CriServer;
use kri_core::{Config, NetworkSettings};

const USAGE: &str = "usage: kri server [options]\n\nserver options:\n  --socket unix://PATH|http://HOST:PORT  (default unix:///run/kri/kri.sock)\n  --root DIR            state root (default /var/lib/kri)\n  --streaming ADDR      exec/attach/port-forward host:port (default 127.0.0.1:10100)\n  --bridge NAME         pod network bridge (default kapi0)\n  --subnet CIDR         pod subnet (default 10.88.0.0/24)\n  --cgroup-parent PATH  default cgroup parent (default /kri)
  --nri-socket PATH     serve the NRI plugin API on this unix socket (default: off)";

struct Args {
    socket: String,
    root: PathBuf,
    streaming: String,
    bridge: Option<String>,
    subnet: Option<String>,
    cgroup_parent: Option<String>,
    nri_socket: Option<PathBuf>,
}

fn parse_args(mut raw: impl Iterator<Item = String>) -> anyhow::Result<Args> {
    let mut socket = "unix:///run/kri/kri.sock".to_owned();
    let mut root = PathBuf::from("/var/lib/kri");
    let mut streaming = "127.0.0.1:10100".to_owned();
    let mut bridge = None;
    let mut subnet = None;
    let mut cgroup_parent = None;
    let mut nri_socket = None;
    while let Some(arg) = raw.next() {
        if arg == "--help" || arg == "-h" {
            println!("{USAGE}");
            std::process::exit(0);
        }
        let (key, value) = arg.split_once('=').map_or_else(
            || {
                let v = raw
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("missing value for {arg}"))?;
                Ok::<_, anyhow::Error>((arg.as_str(), v))
            },
            |(k, v)| Ok((k, v.to_owned())),
        )?;
        match key {
            "--socket" => socket = value,
            "--root" => root = PathBuf::from(value),
            "--streaming" => streaming = value,
            "--bridge" => bridge = Some(value),
            "--subnet" => subnet = Some(value),
            "--cgroup-parent" => cgroup_parent = Some(value),
            "--nri-socket" => nri_socket = Some(PathBuf::from(value)),
            other => anyhow::bail!("unknown option {other}"),
        }
    }
    Ok(Args {
        socket,
        root,
        streaming,
        bridge,
        subnet,
        cgroup_parent,
        nri_socket,
    })
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let mut raw = std::env::args().skip(1);
    let Some(command) = raw.next() else {
        eprintln!("{USAGE}");
        std::process::exit(2);
    };
    if command == "pause" {
        // The sandbox process: hold the pod's namespaces forever. Only
        // SIGKILL ends it, which is exactly the sandbox lifecycle.
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
        }
    }
    if command != "server" {
        eprintln!("unknown command {command}\n\n{USAGE}");
        std::process::exit(2);
    }
    let parsed = parse_args(raw)?;
    let mut network = NetworkSettings::default();
    if let Some(bridge) = parsed.bridge {
        network.bridge = bridge;
    }
    if let Some(subnet) = parsed.subnet {
        network.subnet = subnet;
    }
    let cfg = Config {
        root: parsed.root,
        network,
        cgroup_parent: parsed.cgroup_parent.unwrap_or_else(|| "/kri".to_owned()),
        streaming_addr: Some(parsed.streaming),
        ..Config::default()
    };
    let server = CriServer::new(cfg, parsed.nri_socket).await?;
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let shutdown = async move {
        tokio::select! {
            _ = sigterm.recv() => {},
            _ = sigint.recv() => {},
        }
        tracing::info!("shutdown signal received");
    };
    server.run(&parsed.socket, shutdown).await
}
