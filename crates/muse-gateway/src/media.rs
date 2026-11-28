use anyhow::{anyhow, Result};
use axum::{
    body::Body,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio_util::io::ReaderStream;
use tracing::info;

use crate::config::AppConfig;

pub struct MediaStore {
    media_dir: PathBuf,
    max_bytes: u64,
    ttl: Duration,
    ephemeral: bool,
}

impl MediaStore {
    pub fn new(cfg: &AppConfig) -> Self {
        Self {
            media_dir: cfg.media_dir.clone(),
            max_bytes: cfg.media_max_mb.saturating_mul(1024 * 1024),
            ttl: Duration::from_secs(cfg.media_ttl_hours.saturating_mul(3600)),
            ephemeral: cfg.media_ephemeral,
        }
    }

    pub fn safe_path(&self, raw_name: &str) -> Result<PathBuf> {
        let base = Path::new(raw_name)
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| anyhow!("Tên tệp media không hợp lệ."))?;

        if base.is_empty()
            || !base
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err(anyhow!("Tên tệp media chứa ký tự không được phép."));
        }
        Ok(self.media_dir.join(base))
    }

    pub async fn save_bytes(&self, filename: &str, data: &[u8]) -> Result<PathBuf> {
        let path = self.safe_path(filename)?;
        tokio::fs::create_dir_all(&self.media_dir).await?;
        tokio::fs::write(&path, data).await?;
        let _ = self.cleanup().await;
        Ok(path)
    }

    /// Phục vụ tệp media với HTTP Range streaming thực sự bằng `tokio::fs::File` + `seek`
    /// (không đọc toàn bộ tệp vào RAM — khắc phục MG-SEC-12).
    pub async fn serve_media(&self, raw_name: &str, headers: &HeaderMap) -> Response {
        let path = match self.safe_path(raw_name) {
            Ok(p) => p,
            Err(_) => return (StatusCode::BAD_REQUEST, "Tên tệp không hợp lệ").into_response(),
        };

        let meta = match tokio::fs::metadata(&path).await {
            Ok(m) if m.is_file() => m,
            _ => return (StatusCode::NOT_FOUND, "Không tìm thấy media").into_response(),
        };
        let file_size = meta.len();
        let mime = mime_guess::from_path(&path)
            .first_or_octet_stream()
            .to_string();

        if let Some(range_val) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
            if let Some((start, end)) = parse_byte_range(range_val, file_size) {
                let len = end - start + 1;
                if let Ok(mut file) = tokio::fs::File::open(&path).await {
                    if file.seek(std::io::SeekFrom::Start(start)).await.is_ok() {
                        let limited = file.take(len);
                        let stream = ReaderStream::new(limited);
                        return Response::builder()
                            .status(StatusCode::PARTIAL_CONTENT)
                            .header(header::CONTENT_TYPE, mime)
                            .header(header::ACCEPT_RANGES, "bytes")
                            .header(
                                header::CONTENT_RANGE,
                                format!("bytes {start}-{end}/{file_size}"),
                            )
                            .header(header::CONTENT_LENGTH, len.to_string())
                            .header(header::CACHE_CONTROL, "public, max-age=3600")
                            .body(Body::from_stream(stream))
                            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
                    }
                }
            }
            return (StatusCode::RANGE_NOT_SATISFIABLE, "Range không hợp lệ").into_response();
        }

        match tokio::fs::File::open(&path).await {
            Ok(file) => {
                let stream = ReaderStream::new(file);
                if self.ephemeral {
                    let p = path.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(120)).await;
                        let _ = tokio::fs::remove_file(p).await;
                    });
                }
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, mime)
                    .header(header::ACCEPT_RANGES, "bytes")
                    .header(header::CONTENT_LENGTH, file_size.to_string())
                    .header(header::CACHE_CONTROL, "public, max-age=3600")
                    .body(Body::from_stream(stream))
                    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
            }
            Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "Không mở được tệp").into_response(),
        }
    }

    pub async fn list_files(&self) -> Vec<serde_json::Value> {
        let mut out = Vec::new();
        if let Ok(mut rd) = tokio::fs::read_dir(&self.media_dir).await {
            while let Ok(Some(entry)) = rd.next_entry().await {
                if let Ok(meta) = entry.metadata().await {
                    if meta.is_file() {
                        let name = entry.file_name().to_string_lossy().to_string();
                        out.push(serde_json::json!({
                            "name": name,
                            "size": meta.len(),
                            "url": format!("/api/media/{name}"),
                        }));
                    }
                }
            }
        }
        out
    }

    /// Đóng gói ZIP các tệp media theo danh sách tên (chống tràn bộ nhớ bằng giới hạn kích thước).
    pub fn build_zip_bytes(&self, filenames: &[String]) -> Result<Vec<u8>> {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut buf);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);

            let mut total: u64 = 0;
            for name in filenames {
                let path = self.safe_path(name)?;
                if !path.is_file() {
                    continue;
                }
                let data = std::fs::read(&path)?;
                total = total.saturating_add(data.len() as u64);
                if total > 128 * 1024 * 1024 {
                    return Err(anyhow!("Tổng dung lượng ZIP vượt giới hạn 128 MB."));
                }
                let entry_name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("file.bin");
                zip.start_file(entry_name, opts)?;
                zip.write_all(&data)?;
            }
            zip.finish()?;
        }
        Ok(buf.into_inner())
    }

    /// Dọn tệp media quá hạn TTL hoặc vượt ngưỡng `MUSE_MEDIA_MAX_MB` cho Render free-tier.
    pub async fn cleanup(&self) -> Result<()> {
        let mut entries: Vec<(PathBuf, u64, SystemTime)> = Vec::new();
        let mut total_bytes: u64 = 0;
        let now = SystemTime::now();

        let mut rd = match tokio::fs::read_dir(&self.media_dir).await {
            Ok(r) => r,
            Err(_) => return Ok(()),
        };

        while let Ok(Some(e)) = rd.next_entry().await {
            if let Ok(meta) = e.metadata().await {
                if meta.is_file() {
                    let modified = meta.modified().unwrap_or(now);
                    if now.duration_since(modified).unwrap_or_default() > self.ttl {
                        let _ = tokio::fs::remove_file(e.path()).await;
                        continue;
                    }
                    total_bytes = total_bytes.saturating_add(meta.len());
                    entries.push((e.path(), meta.len(), modified));
                }
            }
        }

        if total_bytes > self.max_bytes {
            entries.sort_by_key(|x| x.2);
            for (path, size, _) in entries {
                if total_bytes <= self.max_bytes {
                    break;
                }
                if tokio::fs::remove_file(&path).await.is_ok() {
                    total_bytes = total_bytes.saturating_sub(size);
                    info!(file = ?path, "Đã dọn tệp media cũ giữ hạn mức đĩa");
                }
            }
        }
        Ok(())
    }
}

fn parse_byte_range(header_val: &str, file_size: u64) -> Option<(u64, u64)> {
    if file_size == 0 {
        return None;
    }
    let spec = header_val.strip_prefix("bytes=")?;
    let first = spec.split(',').next()?.trim();
    let (s, e) = first.split_once('-')?;
    let start = s.parse::<u64>().ok()?;
    let end = if e.is_empty() {
        file_size - 1
    } else {
        e.parse::<u64>().ok()?.min(file_size - 1)
    };
    if start <= end && start < file_size {
        Some((start, end))
    } else {
        None
    }
}
