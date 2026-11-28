mod browser;
mod config;
mod cookies;
mod license;
mod mcp;
mod media;
mod models;
mod pool;
mod prompt;
mod routes;
mod security;
mod storage;
mod tasks;
mod telegram;
mod tunnel;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info, warn};

use crate::browser::MuseBrowserDriver;
use crate::config::AppConfig;
use crate::cookies::test_session_online;
use crate::license::LicenseService;
use crate::media::MediaStore;
use crate::models::AccountStatus;
use crate::pool::MusePool;
use crate::storage::Storage;
use crate::tasks::TaskService;
use crate::telegram::TelegramService;
use crate::tunnel::TunnelManager;

pub struct AppState {
    pub cfg: AppConfig,
    pub storage: Arc<Storage>,
    pub license: Arc<LicenseService>,
    pub driver: Arc<MuseBrowserDriver>,
    pub pool: Arc<MusePool>,
    pub media: Arc<MediaStore>,
    pub tasks: Arc<TaskService>,
    pub tunnel: Arc<TunnelManager>,
    pub telegram: Arc<TelegramService>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "muse_gateway=info,tower_http=info".into()),
        )
        .init();

    let cfg = AppConfig::from_env();
    info!(
        host = %cfg.host,
        port = cfg.port,
        data_dir = ?cfg.data_dir,
        "Khởi động Muse Gateway (Rust / Render Edition)"
    );

    let storage = Arc::new(Storage::load_or_init(&cfg)?);
    let license = Arc::new(LicenseService::new(&cfg));
    let driver = Arc::new(MuseBrowserDriver::new(cfg.clone(), Arc::clone(&storage)));
    let pool = MusePool::new(
        Arc::clone(&storage),
        Arc::clone(&driver),
        cfg.lanes_per_account,
    );
    let media = Arc::new(MediaStore::new(&cfg));
    let tasks = TaskService::new(Arc::clone(&pool));
    let tunnel = Arc::new(TunnelManager::new(cfg.port));
    let telegram = Arc::new(TelegramService::new(Arc::clone(&storage), Arc::clone(&pool)));

    let state = Arc::new(AppState {
        cfg: cfg.clone(),
        storage: Arc::clone(&storage),
        license,
        driver: Arc::clone(&driver),
        pool,
        media: Arc::clone(&media),
        tasks,
        tunnel: Arc::clone(&tunnel),
        telegram: Arc::clone(&telegram),
    });

    // 1. Lắng nghe Cloudflare Tunnel ngay từ đầu nếu được bật hoặc có token
    let initial_settings = storage.get_settings().await;
    if initial_settings.tunnel.enabled {
        let t_mgr = Arc::clone(&tunnel);
        let t_cfg = initial_settings.tunnel.clone();
        tokio::spawn(async move {
            // Đợi 1 giây để TCP listener mở cổng xong trước khi tunnel trỏ vào
            tokio::time::sleep(Duration::from_secs(1)).await;
            if let Err(e) = t_mgr.start(t_cfg).await {
                warn!("Không thể tự khởi động Cloudflare Tunnel lúc boot: {e}");
            }
        });
    }

    // 2. Khởi chạy Telegram Bot nếu đã cấu hình
    telegram.start_if_enabled().await;

    // 3. Vòng lặp Automation tự kiểm tra & làm mới cookie định kỳ (chống hết hạn phiên)
    let refresh_storage = Arc::clone(&storage);
    let refresh_driver = Arc::clone(&driver);
    tokio::spawn(async move {
        loop {
            let mins = refresh_storage
                .get_settings()
                .await
                .cookie_auto_refresh_mins;
            let wait_secs = if mins == 0 { 600 } else { mins.saturating_mul(60) };
            tokio::time::sleep(Duration::from_secs(wait_secs)).await;
            if mins == 0 {
                continue;
            }

            let accounts = refresh_storage.list_sessions().await;
            for acc in accounts {
                if !acc.enabled || !acc.auto_refresh {
                    continue;
                }
                let check = test_session_online(&acc.cookies, acc.proxy.as_deref()).await;
                if !check.valid || acc.status == AccountStatus::Dead {
                    info!(account = %acc.name, "Cookie có dấu hiệu cũ/hết hạn — kích hoạt tự động làm mới qua CDP");
                    match refresh_driver.refresh_account_cookies(&acc).await {
                        Ok(n) => {
                            info!(account = %acc.name, count = n, "Đã tự động làm mới cookie thành công");
                        }
                        Err(e) => {
                            warn!(account = %acc.name, "Tự làm mới cookie thất bại: {e}");
                        }
                    }
                }
            }
        }
    });

    // 4. Vòng lặp dọn đĩa media định kỳ cho Render ephemeral disk
    let cleanup_media = Arc::clone(&media);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(1800)).await;
            if let Err(e) = cleanup_media.cleanup().await {
                warn!("Lỗi dọn thư mục media: {e}");
            }
        }
    });

    let app = routes::build_router(state);
    let bind_addr: SocketAddr = format!("{}:{}", cfg.host, cfg.port)
        .parse()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], cfg.port)));

    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    info!("Muse Gateway đang lắng nghe tại http://{bind_addr}");

    if let Err(e) = axum::serve(listener, app).await {
        error!("Lỗi máy chủ HTTP: {e}");
    }

    Ok(())
}
