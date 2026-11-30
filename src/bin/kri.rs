//! The kri command-line tool.
//!
//! `kri server` runs the CRI gRPC runtime endpoint backed by crun
//! containers supervised directly by this process.

use std::path::PathBuf;

use anyhow::Context;
use kri::{CriGrpcService, CrunCriEngine, NetworkConfig, serve};
use tracing::info;

const USAGE: &str = "usage: kri <command> [options]\n\ncommands:\n  server   run the CRI gRPC runtime endpoint\n\nserver options:\n  [--socket unix://PATH] [--root DIR] [--config PATH]\n  [--bridge NAME] [--subnet CIDR] [--ip-fallback]";

/// Parsed server arguments.
struct ServerArgs {
    socket: String,
    root: PathBuf,
    ip_fallback: bool,
    bridge: Option<String>,
    subnet: Option<String>,
    config: PathBuf,
}

/// Parse the `server` subcommand's --key value / --key=value arguments.
fn parse_server_args(args: impl Iterator<Item = String>) -> anyhow::Result<ServerArgs> {
    let mut socket = "unix:///run/kri/kri.sock".to_owned();
    let mut root = PathBuf::from("/var/lib/kri");
    let mut ip_fallback = false;
    let mut bridge = None;
    let mut subnet = None;
    let mut config = PathBuf::from(kri::DEFAULT_CONFIG_PATH);
    let mut args = args;
    while let Some(arg) = args.next() {
        if arg == "--help" || arg == "-h" {
            println!("{USAGE}");
            std::process::exit(0);
        }
        if arg == "--ip-fallback" {
            ip_fallback = true;
            continue;
        }
        let (key, inline) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(k, v)| (k, Some(v.to_owned())));
        let value = if let Some(v) = inline {
            v
        } else {
            args.next()
                .with_context(|| format!("missing value for {key}"))?
        };
        match key {
            "--socket" => socket = value,
            "--root" => root = PathBuf::from(value),
            "--config" => config = PathBuf::from(value),
            "--bridge" => bridge = Some(value),
            "--subnet" => subnet = Some(value),
            other => anyhow::bail!("unknown option {other}"),
        }
    }
    Ok(ServerArgs {
        socket,
        root,
        ip_fallback,
        bridge,
        subnet,
        config,
    })
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();
    let mut argv = std::env::args().skip(1);
    let Some(command) = argv.next() else {
        eprintln!("{USAGE}");
        std::process::exit(2);
    };
    match command.as_str() {
        "server" => run_server(parse_server_args(argv)?).await,
        "--help" | "-h" | "help" => {
            println!("{USAGE}");
            Ok(())
        }
        other => {
            eprintln!("unknown command {other}\n\n{USAGE}");
            std::process::exit(2);
        }
    }
}

async fn run_server(args: ServerArgs) -> anyhow::Result<()> {
    let ServerArgs {
        socket,
        root,
        ip_fallback,
        bridge,
        subnet,
        config,
    } = args;
    tokio::fs::create_dir_all(&root).await?;
    let root = std::fs::canonicalize(&root)?;
    let network = NetworkConfig::load(&config).with_overrides(bridge.as_deref(), subnet.as_deref());
    let engine = CrunCriEngine::new("crun://local", &root)
        .with_network(network)
        .with_network_enabled(ip_fallback);
    let service = CriGrpcService::new(engine.clone());
    info!(%socket, ?root, "starting CRI gRPC server");

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let shutdown = async move {
        tokio::select! {
            _ = sigterm.recv() => {},
            _ = sigint.recv() => {},
        }
        info!("shutdown signal received");
    };
    let reaper = tokio::spawn(kri::reap_loop(engine));
    let result = serve(service, &socket, shutdown).await;
    reaper.abort();
    result
}
