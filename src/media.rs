//! Local media file validation and base64 encoding into Decisions API content blocks.

use std::fs;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

use crate::secret::expand_tilde;

/// Maximum PDF document size (50 MiB).
pub const MAX_PDF_BYTES: u64 = 50 * 1024 * 1024;

/// Maximum image, audio, or video file size (100 MiB).
pub const MAX_MEDIA_BYTES: u64 = 100 * 1024 * 1024;

/// Multimodal content block serialized inside `input` / `state` arrays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ContentBlock {
    Text { text: String },
    Image { data: String, mime_type: String },
    Document { data: String, mime_type: String },
    Audio { data: String, mime_type: String },
    Video { data: String, mime_type: String },
}

/// Read and base64-encode a local image, PDF, audio, or video file into a `ContentBlock`.
pub fn build_media_block(media_path: &Path) -> Result<ContentBlock, String> {
    let path = expand_tilde(&media_path.to_string_lossy());
    if !path.is_file() {
        return Err(format!("media file not found: {}", path.display()));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown");
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let mime = extension_to_mime(&ext)
        .ok_or_else(|| format!("unsupported or unknown media type for {file_name}"))?;
    let limit = if mime == "application/pdf" {
        MAX_PDF_BYTES
    } else {
        MAX_MEDIA_BYTES
    };
    let meta = fs::metadata(&path)
        .map_err(|err| format!("failed to stat media file {}: {err}", path.display()))?;
    let size = meta.len();
    if size == 0 {
        return Err(format!("media file is empty: {}", path.display()));
    }
    if size > limit {
        return Err(format!(
            "media file {file_name} exceeds {} MB limit",
            limit / (1024 * 1024)
        ));
    }
    let bytes = fs::read(&path)
        .map_err(|err| format!("failed to read media file {}: {err}", path.display()))?;
    let data = STANDARD.encode(bytes);
    let mime_type = mime.to_owned();
    if mime.starts_with("image/") {
        Ok(ContentBlock::Image { data, mime_type })
    } else if mime == "application/pdf" {
        Ok(ContentBlock::Document { data, mime_type })
    } else if mime.starts_with("audio/") {
        Ok(ContentBlock::Audio { data, mime_type })
    } else if mime.starts_with("video/") {
        Ok(ContentBlock::Video { data, mime_type })
    } else {
        Err(format!("unsupported media MIME type: {mime}"))
    }
}

fn extension_to_mime(ext: &str) -> Option<&'static str> {
    match ext {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "webp" => Some("image/webp"),
        "gif" => Some("image/gif"),
        "bmp" => Some("image/bmp"),
        "tif" | "tiff" => Some("image/tiff"),
        "heic" => Some("image/heic"),
        "heif" => Some("image/heif"),
        "pdf" => Some("application/pdf"),
        "wav" => Some("audio/wav"),
        "mp3" => Some("audio/mp3"),
        "ogg" => Some("audio/ogg"),
        "flac" => Some("audio/flac"),
        "m4a" => Some("audio/m4a"),
        "mp4" => Some("video/mp4"),
        "webm" => Some("video/webm"),
        "mov" => Some("video/mov"),
        _ => None,
    }
}
