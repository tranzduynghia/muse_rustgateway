use anyhow::{anyhow, Result};
use chrono::{DateTime, Utc};
use regex::Regex;
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::models::{TunnelConfig, TunnelStatus};

struct TunnelRuntime {
    child: Option<Child>,
    running: bool,
    mode: String,
    public_url: Option<String>,
    target_url: String,
    pid: Option<u32>,
    started_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
    recent_logs: Vec<String>,
    stop_requested: bool,
    generation: u64,
}

/// Cloudflare Tunnel Manager:
/// - Lắng nghe và khởi chạy tunnel ngay từ lúc khởi động server (auto-start).
/// - Cho phép nhập tự do token, public_url, target_url và extra_args không bị giới hạn cứng.
/// - Thực thi trực tiếp `cloudflared` qua mảng `argv` (`shell = false`), chống Command Injection.
pub struct TunnelManager {
    default_port: u16,
    state: Arc<Mutex<TunnelRuntime>>,
}

impl TunnelManager {
    pub fn new(default_port: u16) -> Self {
        Self {
            default_port,
            state: Arc::new(Mutex::new(TunnelRuntime {
                child: None,
                running: false,
                mode: "quick".to_string(),
                public_url: None,
                target_url: format!("http://127.0.0.1:{default_port}"),
                pid: None,
                started_at: None,
                last_error: None,
                recent_logs: Vec::new(),
                stop_requested: false,
                generation: 0,
            })),
        }
    }

    pub async fn status(&self) -> TunnelStatus {
        let g = self.state.lock().await;
        TunnelStatus {
            running: g.running,
            mode: g.mode.clone(),
            public_url: g.public_url.clone(),
            target_url: g.target_url.clone(),
            pid: g.pid,
            started_at: g.started_at,
            last_error: g.last_error.clone(),
            recent_logs: g.recent_logs.clone(),
        }
    }

    pub async fn stop(&self) -> Result<()> {
        let mut g = self.state.lock().await;
        g.stop_requested = true;
        g.generation = g.generation.wrapping_add(1);
        if let Some(mut child) = g.child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        g.running = false;
        g.pid = None;
        info!("Cloudflare Tunnel đã dừng.");
        Ok(())
    }

    /// Khởi chạy Cloudflare Tunnel theo cấu hình tự do (named / quick / custom args).
    pub async fn start(&self, cfg: TunnelConfig) -> Result<TunnelStatus> {
        self.stop().await?;

        let gen = {
            let mut g = self.state.lock().await;
            g.stop_requested = false;
            g.generation = g.generation.wrapping_add(1);
            g.generation
        };

        spawn_cloudflared_once(self.default_port, &self.state, &cfg).await?;

        // Giám sát tiến trình & tự động khởi động lại bằng vòng lặp không đệ quy (100% Send)
        if cfg.auto_restart {
            let monitor_state = Arc::clone(&self.state);
            let default_port = self.default_port;
            let restart_cfg = cfg.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                    let exited = {
                        let mut g = monitor_state.lock().await;
                        if g.stop_requested || g.generation != gen {
                            return;
                        }
                        match g.child.as_mut() {
                            Some(child) => match child.try_wait() {
                                Ok(Some(status)) => {
                                    g.running = false;
                                    g.pid = None;
                                    g.child = None;
                                    g.last_error =
                                        Some(format!("cloudflared đã thoát với mã: {status}"));
                                    true
                                }
                                Ok(None) => false,
                                Err(e) => {
                                    g.running = false;
                                    g.last_error = Some(format!("Lỗi kiểm tra tiến trình: {e}"));
                                    true
                                }
                            },
                            None => true,
                        }
                    };

                    if exited {
                        warn!("Cloudflare Tunnel ngắt bất ngờ — tự động khởi động lại sau 5 giây...");
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                        {
                            let g = monitor_state.lock().await;
                            if g.stop_requested || g.generation != gen {
                                return;
                            }
                        }
                        if let Err(e) =
                            spawn_cloudflared_once(default_port, &monitor_state, &restart_cfg).await
                        {
                            let mut g = monitor_state.lock().await;
                            g.last_error = Some(format!("Tự khởi động lại tunnel thất bại: {e}"));
                        }
                    }
                }
            });
        }

        Ok(self.status().await)
    }
}

async fn spawn_cloudflared_once(
    default_port: u16,
    state: &Arc<Mutex<TunnelRuntime>>,
    cfg: &TunnelConfig,
) -> Result<()> {
    let cf_bin = find_cloudflared_binary()
        .ok_or_else(|| anyhow!("Không tìm thấy binary `cloudflared` trong PATH."))?;

    let target_url = if cfg.target_url.trim().is_empty() {
        format!("http://127.0.0.1:{default_port}")
    } else {
        cfg.target_url.trim().to_string()
    };

    let token = cfg.token.trim().to_string();
    let mode = if !token.is_empty() && cfg.mode != "quick" {
        "named".to_string()
    } else if cfg.mode == "custom" {
        "custom".to_string()
    } else {
        "quick".to_string()
    };

    let mut args: Vec<String> = vec!["tunnel".to_string(), "--no-autoupdate".to_string()];

    // Cho phép nhập tự do tham số bổ sung (tách bằng shlex, truyền thẳng argv, không qua shell)
    if !cfg.extra_args.trim().is_empty() {
        if let Some(parsed) = shlex::split(cfg.extra_args.trim()) {
            args.extend(parsed);
        }
    }

    if mode == "named" {
        args.push("run".to_string());
    } else if mode == "quick" {
        args.push("--url".to_string());
        args.push(target_url.clone());
    }

    let mut cmd = Command::new(&cf_bin);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    // Truyền TUNNEL_TOKEN qua biến môi trường để không lộ token trên process argv/ps
    if mode == "named" && !token.is_empty() {
        cmd.env("TUNNEL_TOKEN", &token);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| anyhow!("Không thể khởi chạy cloudflared ({cf_bin}): {e}"))?;

    let pid = child.id();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    {
        let mut g = state.lock().await;
        g.running = true;
        g.mode = mode.clone();
        g.target_url = target_url.clone();
        g.pid = pid;
        g.started_at = Some(Utc::now());
        g.last_error = None;
        g.public_url = if !cfg.public_url.trim().is_empty() {
            Some(cfg.public_url.trim().to_string())
        } else {
            None
        };
        g.recent_logs.clear();
        g.child = Some(child);
    }

    info!(mode = %mode, target = %target_url, pid = ?pid, "Đã khởi chạy Cloudflare Tunnel");

    if let Some(out) = stdout {
        let st = Arc::clone(state);
        tokio::spawn(async move {
            pump_tunnel_logs(out, st).await;
        });
    }
    if let Some(err) = stderr {
        let st = Arc::clone(state);
        tokio::spawn(async move {
            pump_tunnel_logs(err, st).await;
        });
    }

    Ok(())
}

async fn pump_tunnel_logs<R: tokio::io::AsyncRead + Unpin>(
    reader: R,
    state: Arc<Mutex<TunnelRuntime>>,
) {
    let url_re = Regex::new(r"https://[a-zA-Z0-9-]+\.trycloudflare\.com").ok();
    let mut lines = BufReader::new(reader).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let mut g = state.lock().await;
        if let Some(ref re) = url_re {
            if let Some(m) = re.find(&line) {
                g.public_url = Some(m.as_str().to_string());
            }
        }
        g.recent_logs.push(line);
        if g.recent_logs.len() > 80 {
            let drain = g.recent_logs.len() - 80;
            g.recent_logs.drain(0..drain);
        }
    }
}

pub fn find_cloudflared_binary() -> Option<String> {
    if let Ok(p) = std::env::var("CLOUDFLARED_PATH") {
        let trimmed = p.trim();
        if !trimmed.is_empty() && std::path::Path::new(trimmed).exists() {
            return Some(trimmed.to_string());
        }
    }
    for candidate in [
        "/usr/local/bin/cloudflared",
        "/usr/bin/cloudflared",
        "cloudflared",
    ] {
        if candidate == "cloudflared" || std::path::Path::new(candidate).exists() {
            return Some(candidate.to_string());
        }
    }
    None
}
