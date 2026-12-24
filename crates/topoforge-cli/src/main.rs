//! `topoforge` 统一命令行入口

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use ipnet::Ipv4Net;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Instant;
use topoforge_core::{
    diff_topologies, discover, discover_default, export_diff, export_topology,
    generate_synthetic_campus, DiscoverOptions, ExportFormat, NetworkSnapshot, ScopeFilter,
};
use topoforge_parsers::{parse_bundle, RawDeviceInput};

#[derive(Debug, Parser)]
#[command(
    name = "topoforge",
    version,
    about = "Deterministic, multi-source, AI-native network topology discovery engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// 从标准 IR JSON 快照执行拓扑发现
    Discover {
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long, default_value = "json")]
        format: String,
        #[arg(long)]
        seed: Vec<String>,
        #[arg(long)]
        max_hops: Option<usize>,
        #[arg(long)]
        cidr: Vec<Ipv4Net>,
        #[arg(long)]
        min_confidence: Option<f32>,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// 解析 H3C/Huawei/Cisco 原始 CLI 文本并直接发现拓扑
    DiscoverRaw {
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long, default_value = "json")]
        format: String,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// 将原始厂商 CLI 文本解析为标准化 IR JSON + 解析报告
    Parse {
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// 计算两份拓扑快照之间的确定性差异
    Diff {
        #[arg(long)]
        before: PathBuf,
        #[arg(long)]
        after: PathBuf,
        #[arg(short, long, default_value = "llm-compact")]
        format: String,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// 启动纯无状态同步 REST API 服务（含 OpenAPI 3.1）
    Serve {
        #[arg(long, default_value = "127.0.0.1:8080")]
        bind: SocketAddr,
    },
    /// 启动面向 AI Agent 的 stdio MCP Server
    Mcp,
    /// 使用内置合成企业网运行性能压测
    Bench {
        #[arg(long, default_value_t = 1000)]
        devices: usize,
        #[arg(long, default_value_t = 42)]
        seed: u64,
        #[arg(long, default_value_t = 5)]
        runs: usize,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Discover {
            input,
            format,
            seed,
            max_hops,
            cidr,
            min_confidence,
            output,
        } => {
            let fmt: ExportFormat = format.parse().map_err(anyhow::Error::msg)?;
            let raw = fs::read_to_string(&input)
                .with_context(|| format!("读取输入文件失败: {}", input.display()))?;
            let snapshot: NetworkSnapshot = serde_json::from_str(&raw)
                .with_context(|| format!("解析快照 JSON 失败: {}", input.display()))?;
            let scope = if seed.is_empty()
                && max_hops.is_none()
                && cidr.is_empty()
                && min_confidence.is_none()
            {
                None
            } else {
                Some(ScopeFilter {
                    seeds: seed,
                    max_hops,
                    cidr_allowlist: cidr,
                    min_confidence,
                })
            };
            let started = Instant::now();
            let mut result = discover(&snapshot, &DiscoverOptions::default(), scope.as_ref());
            result.stats.elapsed_micros = started.elapsed().as_micros() as u64;
            let text = export_topology(&result, fmt).map_err(anyhow::Error::msg)?;
            write_output(output, &text)?;
        }
        Commands::DiscoverRaw {
            input,
            format,
            output,
        } => {
            let fmt: ExportFormat = format.parse().map_err(anyhow::Error::msg)?;
            let devices = load_raw_devices(&input)?;
            let started = Instant::now();
            let parsed = parse_bundle(&devices);
            let mut result = discover_default(&parsed.snapshot);
            result.stats.elapsed_micros = started.elapsed().as_micros() as u64;
            let text = if fmt == ExportFormat::Json {
                serde_json::to_string_pretty(&serde_json::json!({
                    "topology": result,
                    "parse_reports": parsed.reports
                }))?
            } else {
                export_topology(&result, fmt).map_err(anyhow::Error::msg)?
            };
            write_output(output, &text)?;
        }
        Commands::Parse { input, output } => {
            let devices = load_raw_devices(&input)?;
            let parsed = parse_bundle(&devices);
            let text = serde_json::to_string_pretty(&parsed)?;
            write_output(output, &text)?;
        }
        Commands::Diff {
            before,
            after,
            format,
            output,
        } => {
            let fmt: ExportFormat = format.parse().map_err(anyhow::Error::msg)?;
            let before_s: NetworkSnapshot = serde_json::from_str(&fs::read_to_string(&before)?)?;
            let after_s: NetworkSnapshot = serde_json::from_str(&fs::read_to_string(&after)?)?;
            let diff = diff_topologies(&discover_default(&before_s), &discover_default(&after_s));
            let text = export_diff(&diff, fmt).map_err(anyhow::Error::msg)?;
            write_output(output, &text)?;
        }
        Commands::Serve { bind } => {
            tracing_subscriber::fmt()
                .with_env_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| "topoforge_server=info,tower_http=info".into()),
                )
                .init();
            let cfg = topoforge_server::ServerConfig::default();
            if !bind.ip().is_loopback() && cfg.api_token.is_none() {
                eprintln!(
                    "WARNING: binding to non-loopback address {bind} without TOPOFORGE_API_TOKEN set; API endpoints are unauthenticated"
                );
            }
            let listener = tokio::net::TcpListener::bind(bind).await?;
            eprintln!("topoforge-server listening on http://{bind} (docs: http://{bind}/docs)");
            axum::serve(listener, topoforge_server::build_router_with_config(cfg))
                .with_graceful_shutdown(shutdown_signal())
                .await?;
        }
        Commands::Mcp => {
            // MCP stdout 专用于 JSON-RPC，启动提示只能写 stderr
            eprintln!("topoforge-mcp stdio server ready");
            topoforge_mcp::run_stdio_server()?;
        }
        Commands::Bench {
            devices,
            seed,
            runs,
        } => {
            let snapshot = generate_synthetic_campus(devices, seed);
            let iterations = runs.max(1);
            let mut times_ms = Vec::with_capacity(iterations);
            let mut last_result = None;
            for _ in 0..iterations {
                let t0 = Instant::now();
                let res = discover_default(&snapshot);
                times_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
                last_result = Some(res);
            }
            times_ms.sort_by(|a, b| a.total_cmp(b));
            let median = times_ms[times_ms.len() / 2];
            let min = times_ms[0];
            let max = *times_ms.last().unwrap();
            let r = last_result.unwrap();
            println!(
                "devices={} macs={} arps={} neighbors={} | links={} ap_uplinks={} ambiguities={} l2_iters={} health={}/100 | min={:.2}ms median={:.2}ms max={:.2}ms",
                snapshot.devices.len(),
                snapshot.mac_entries.len(),
                snapshot.arp_entries.len(),
                snapshot.neighbor_entries.len(),
                r.stats.link_count,
                r.stats.ap_uplink_count,
                r.stats.ambiguity_count,
                r.stats.l2_iterations,
                r.health.score,
                min,
                median,
                max
            );
        }
    }
    Ok(())
}

fn load_raw_devices(path: &PathBuf) -> Result<Vec<RawDeviceInput>> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("读取 CLI 文本包失败: {}", path.display()))?;
    let val: serde_json::Value = serde_json::from_str(&raw)?;
    if let Some(arr) = val.get("devices") {
        Ok(serde_json::from_value(arr.clone())?)
    } else {
        Ok(serde_json::from_value(val)?)
    }
}

fn write_output(output: Option<PathBuf>, text: &str) -> Result<()> {
    if let Some(path) = output {
        fs::write(&path, text).with_context(|| format!("写入输出文件失败: {}", path.display()))?;
    } else {
        println!("{text}");
    }
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
