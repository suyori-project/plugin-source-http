//! Media container, codec, HDR, and resolution inference helpers.

use suyori_contracts::suyori::common::v1::HdrProfile;
use suyori_contracts::suyori::plugin::v1::ReleaseCandidate;
use url::Url;

/// Inferred media descriptor hints populated on resolved streams.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct MediaHints {
    pub(crate) container: String,
    pub(crate) video_codec: String,
    pub(crate) audio_codec: String,
    pub(crate) hdr_profile: HdrProfile,
    pub(crate) width: u32,
    pub(crate) height: u32,
}

/// Normalize container identifiers so Matroska variants consistently emit `"mkv"`
/// matching Suyori core's direct-play capability matrix.
pub fn normalize_container(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "matroska" | "mkv" | "mka" | "mks" => "mkv".to_owned(),
        "mp4" | "m4v" => "mp4".to_owned(),
        "webm" => "webm".to_owned(),
        "ts" | "m2ts" | "mts" | "mpegts" => "mpegts".to_owned(),
        "mov" | "quicktime" => "mov".to_owned(),
        "avi" => "avi".to_owned(),
        "m3u8" | "hls" => "hls".to_owned(),
        "mpd" | "dash" => "dash".to_owned(),
        other => other.to_owned(),
    }
}

pub(crate) fn parse_content_range_total(header: &str) -> Option<u64> {
    let trimmed_header = header.trim();
    let (_, total) = trimmed_header.rsplit_once('/')?;
    let trimmed = total.trim();
    if trimmed == "*" {
        return None;
    }
    trimmed.parse::<u64>().ok()
}

pub(crate) fn parse_content_disposition_filename(header: &str) -> Option<String> {
    for part in header.split(';') {
        let trimmed = part.trim();
        if let Some(raw) = trimmed
            .strip_prefix("filename=")
            .or_else(|| trimmed.strip_prefix("FILENAME="))
        {
            let cleaned = raw.trim().trim_matches('"').trim();
            if !cleaned.is_empty() {
                return Some(cleaned.to_owned());
            }
        }
    }
    None
}

pub(crate) fn extract_url_filename(url: &Url) -> Option<String> {
    url.path_segments()?
        .rev()
        .find(|seg| !seg.is_empty())
        .map(str::to_owned)
}

pub(crate) fn infer_media_hints(
    url: &Url,
    content_type: Option<&str>,
    filename: Option<&str>,
    candidate: &ReleaseCandidate,
) -> MediaHints {
    let mut hints = MediaHints::default();

    let name_for_ext = filename
        .map(str::to_owned)
        .or_else(|| extract_url_filename(url))
        .unwrap_or_default();

    hints.container = candidate
        .attributes
        .get("container")
        .map(|raw| normalize_container(raw))
        .filter(|c| !c.is_empty())
        .or_else(|| container_from_filename(&name_for_ext).map(str::to_owned))
        .or_else(|| {
            content_type
                .and_then(container_from_content_type)
                .map(str::to_owned)
        })
        .unwrap_or_default();

    let (ct_video, ct_audio) = content_type
        .map(codecs_from_content_type)
        .unwrap_or((None, None));

    let combined_text = format!("{} {}", candidate.title, name_for_ext).to_ascii_lowercase();

    hints.video_codec = candidate
        .attributes
        .get("video_codec")
        .cloned()
        .or(ct_video)
        .or_else(|| infer_video_codec(&combined_text).map(str::to_owned))
        .unwrap_or_default();

    hints.audio_codec = candidate
        .attributes
        .get("audio_codec")
        .cloned()
        .or(ct_audio)
        .or_else(|| infer_audio_codec(&combined_text).map(str::to_owned))
        .unwrap_or_default();

    hints.hdr_profile = candidate
        .attributes
        .get("hdr_profile")
        .and_then(|v| parse_hdr_profile(v))
        .unwrap_or_else(|| infer_hdr_profile(&combined_text));

    let (inferred_w, inferred_h) = infer_resolution(&combined_text);
    hints.width = candidate
        .attributes
        .get("width")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(inferred_w);
    hints.height = candidate
        .attributes
        .get("height")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(inferred_h);

    hints
}

fn container_from_filename(name: &str) -> Option<&'static str> {
    let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
    match ext.as_str() {
        "mkv" | "mka" | "mks" => Some("mkv"),
        "mp4" | "m4v" => Some("mp4"),
        "webm" => Some("webm"),
        "ts" | "m2ts" | "mts" => Some("mpegts"),
        "mov" => Some("mov"),
        "avi" => Some("avi"),
        "m3u8" => Some("hls"),
        "mpd" => Some("dash"),
        _ => None,
    }
}

fn container_from_content_type(content_type: &str) -> Option<&'static str> {
    let mime = content_type
        .split(';')
        .next()
        .map(str::trim)
        .unwrap_or_default()
        .to_ascii_lowercase();
    match mime.as_str() {
        "video/x-matroska" | "audio/x-matroska" => Some("mkv"),
        "video/mp4" | "application/mp4" => Some("mp4"),
        "video/webm" => Some("webm"),
        "video/mp2t" => Some("mpegts"),
        "video/quicktime" => Some("mov"),
        "video/x-msvideo" => Some("avi"),
        "application/vnd.apple.mpegurl" | "application/x-mpegurl" => Some("hls"),
        "application/dash+xml" => Some("dash"),
        _ => None,
    }
}

fn codecs_from_content_type(content_type: &str) -> (Option<String>, Option<String>) {
    let mut video = None;
    let mut audio = None;
    for part in content_type.split(';').skip(1) {
        let trimmed = part.trim();
        let Some(raw) = trimmed
            .strip_prefix("codecs=")
            .or_else(|| trimmed.strip_prefix("CODECS="))
        else {
            continue;
        };
        let list = raw.trim().trim_matches('"');
        for codec in list.split(',').map(|c| c.trim().to_ascii_lowercase()) {
            if video.is_none() {
                if codec.starts_with("hev1") || codec.starts_with("hvc1") || codec == "hevc" {
                    video = Some("hevc".to_owned());
                    continue;
                }
                if codec.starts_with("avc1") || codec == "h264" {
                    video = Some("h264".to_owned());
                    continue;
                }
                if codec.starts_with("av01") || codec == "av1" {
                    video = Some("av1".to_owned());
                    continue;
                }
                if codec.starts_with("vp09") || codec == "vp9" {
                    video = Some("vp9".to_owned());
                    continue;
                }
            }
            if audio.is_none() {
                if codec.starts_with("mp4a") || codec == "aac" {
                    audio = Some("aac".to_owned());
                } else if codec == "opus" {
                    audio = Some("opus".to_owned());
                } else if codec == "flac" {
                    audio = Some("flac".to_owned());
                } else if codec == "ec-3" || codec == "eac3" {
                    audio = Some("eac3".to_owned());
                } else if codec == "ac-3" || codec == "ac3" {
                    audio = Some("ac3".to_owned());
                }
            }
        }
    }
    (video, audio)
}

fn infer_video_codec(text: &str) -> Option<&'static str> {
    if text.contains("av1") {
        Some("av1")
    } else if text.contains("hevc")
        || text.contains("h265")
        || text.contains("h.265")
        || text.contains("x265")
    {
        Some("hevc")
    } else if text.contains("vp9") {
        Some("vp9")
    } else if text.contains("h264")
        || text.contains("h.264")
        || text.contains("x264")
        || text.contains("avc")
    {
        Some("h264")
    } else {
        None
    }
}

fn infer_audio_codec(text: &str) -> Option<&'static str> {
    if text.contains("flac") {
        Some("flac")
    } else if text.contains("opus") {
        Some("opus")
    } else if text.contains("eac3") || text.contains("ddp") || text.contains("dd+") {
        Some("eac3")
    } else if text.contains("ac3") || text.contains("dd5.1") {
        Some("ac3")
    } else if text.contains("dts") {
        Some("dts")
    } else if text.contains("aac") {
        Some("aac")
    } else {
        None
    }
}

fn parse_hdr_profile(raw: &str) -> Option<HdrProfile> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "sdr" => Some(HdrProfile::HDR_PROFILE_SDR),
        "hdr10" => Some(HdrProfile::HDR_PROFILE_HDR10),
        "hdr10+" | "hdr10_plus" | "hdr10plus" => Some(HdrProfile::HDR_PROFILE_HDR10_PLUS),
        "dv" | "dovi" | "dolby_vision" | "dolbyvision" => {
            Some(HdrProfile::HDR_PROFILE_DOLBY_VISION)
        }
        "hlg" => Some(HdrProfile::HDR_PROFILE_HLG),
        _ => None,
    }
}

fn infer_hdr_profile(text: &str) -> HdrProfile {
    if text.contains("dovi") || text.contains("dolby.vision") || text.contains("dolby vision") {
        HdrProfile::HDR_PROFILE_DOLBY_VISION
    } else if text.contains("hdr10+") || text.contains("hdr10plus") {
        HdrProfile::HDR_PROFILE_HDR10_PLUS
    } else if text.contains("hdr10") || text.contains("hdr") {
        HdrProfile::HDR_PROFILE_HDR10
    } else if text.contains("hlg") {
        HdrProfile::HDR_PROFILE_HLG
    } else {
        HdrProfile::HDR_PROFILE_UNSPECIFIED
    }
}

fn infer_resolution(text: &str) -> (u32, u32) {
    if text.contains("2160p") || text.contains("4k") || text.contains("uhd") {
        (3840, 2160)
    } else if text.contains("1080p") {
        (1920, 1080)
    } else if text.contains("720p") {
        (1280, 720)
    } else if text.contains("480p") {
        (854, 480)
    } else {
        (0, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_hints_normalize_mkv_and_infer_codecs() {
        let url = Url::parse("https://cdn.example.invalid/files/Show.S01E01.1080p.HEVC.FLAC.mkv")
            .expect("valid url");
        let candidate = ReleaseCandidate {
            candidate_id: "c1".into(),
            title: "Show S01E01 1080p HEVC FLAC".into(),
            ..Default::default()
        };
        let hints = infer_media_hints(&url, Some("video/x-matroska"), None, &candidate);
        assert_eq!(hints.container, "mkv");
        assert_eq!(hints.video_codec, "hevc");
        assert_eq!(hints.audio_codec, "flac");
        assert_eq!(hints.width, 1920);
        assert_eq!(hints.height, 1080);

        let mime_only_url = Url::parse("https://cdn.example.invalid/blob/12345").expect("url");
        let mime_hints = infer_media_hints(
            &mime_only_url,
            Some("video/x-matroska"),
            None,
            &ReleaseCandidate::default(),
        );
        assert_eq!(mime_hints.container, "mkv");

        let mp4_url = Url::parse("https://cdn.example.invalid/stream/video").expect("valid url");
        let mp4_hints = infer_media_hints(
            &mp4_url,
            Some("video/mp4; codecs=\"avc1.640028, mp4a.40.2\""),
            None,
            &ReleaseCandidate::default(),
        );
        assert_eq!(mp4_hints.container, "mp4");
        assert_eq!(mp4_hints.video_codec, "h264");
        assert_eq!(mp4_hints.audio_codec, "aac");
    }

    #[test]
    fn parse_content_range_extracts_total_size() {
        assert_eq!(parse_content_range_total("bytes 0-0/1024"), Some(1024));
        assert_eq!(parse_content_range_total("bytes 0-0/*"), None);
        assert_eq!(parse_content_range_total("invalid"), None);
    }
}
