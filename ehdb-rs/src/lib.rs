mod cover_sim;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bytes::BytesMut;
use fallible_iterator::FallibleIterator;
use hmac::{Hmac, Mac};
use postgres_protocol::authentication::md5_hash;
use postgres_protocol::message::{backend, frontend};
use regex::Regex;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as RustlsError, RootCertStore,
    SignatureScheme, StreamOwned,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::alloc::{alloc, dealloc, Layout};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{self, Read, Write};
use std::slice;
use std::str;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};
use time::macros::format_description;
use time::OffsetDateTime;
use url::Url;
use webpki_roots::TLS_SERVER_ROOTS;
use unicode_normalization::UnicodeNormalization;

#[cfg(all(target_arch = "wasm32", target_os = "wasi"))]
use wasmedge_wasi_socket::{nslookup as wasi_nslookup, TcpStream as WasiTcpStream};

#[cfg(not(target_arch = "wasm32"))]
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};

#[cfg(target_arch = "wasm32")]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "wasmedge_host")]
extern "C" {
    fn host_log(level: i32, ptr: i32, len: i32) -> i32;
    fn host_progress(percent: i32, ptr: i32, len: i32) -> i32;
    fn host_call(op: i32, req_ptr: i32, req_len: i32) -> i32;
    fn host_response_len() -> i32;
    fn host_response_read(dst_ptr: i32, dst_len: i32) -> i32;
    fn host_last_error_len() -> i32;
    fn host_last_error_read(dst_ptr: i32, dst_len: i32) -> i32;
}

#[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
#[link(wasm_import_module = "wasmedge_host")]
extern "C" {
    fn host_tcp_connect(host_ptr: i32, host_len: i32, port: i32, timeout_ms: i32) -> i32;
    fn host_tcp_read(handle: i32, dst_ptr: i32, dst_len: i32, timeout_ms: i32) -> i32;
    fn host_tcp_write(handle: i32, src_ptr: i32, src_len: i32, timeout_ms: i32) -> i32;
    fn host_tcp_close(handle: i32) -> i32;
}

#[cfg(not(target_arch = "wasm32"))]
unsafe fn host_log(_: i32, _: i32, _: i32) -> i32 { 0 }
#[cfg(not(target_arch = "wasm32"))]
unsafe fn host_progress(_: i32, _: i32, _: i32) -> i32 { 0 }
#[cfg(not(target_arch = "wasm32"))]
unsafe fn host_call(_: i32, _: i32, _: i32) -> i32 { 1 }
#[cfg(not(target_arch = "wasm32"))]
unsafe fn host_response_len() -> i32 { 0 }
#[cfg(not(target_arch = "wasm32"))]
unsafe fn host_response_read(_: i32, _: i32) -> i32 { 0 }
#[cfg(not(target_arch = "wasm32"))]
unsafe fn host_last_error_len() -> i32 { 0 }
#[cfg(not(target_arch = "wasm32"))]
unsafe fn host_last_error_read(_: i32, _: i32) -> i32 { 0 }

#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
#[allow(dead_code)]
unsafe fn host_tcp_connect(_: i32, _: i32, _: i32, _: i32) -> i32 { -1 }
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
#[allow(dead_code)]
unsafe fn host_tcp_read(_: i32, _: i32, _: i32, _: i32) -> i32 { -1 }
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
#[allow(dead_code)]
unsafe fn host_tcp_write(_: i32, _: i32, _: i32, _: i32) -> i32 { -1 }
#[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
#[allow(dead_code)]
unsafe fn host_tcp_close(_: i32) -> i32 { 0 }

thread_local! {
    static STATE: RefCell<PluginState> = RefCell::new(PluginState::default());
    static SCRAM_NONCE_SEQ: RefCell<u64> = const { RefCell::new(1) };
    static DB_LAST_POSTED: RefCell<(String, String)> = const { RefCell::new((String::new(), String::new())) };
}

#[cfg(target_arch = "wasm32")]
static GETRANDOM_FALLBACK_STATE: AtomicU64 = AtomicU64::new(0x4d59_5df4_d0f3_3173);

#[cfg(target_arch = "wasm32")]
#[no_mangle]
unsafe extern "Rust" fn __getrandom_v03_custom(
    dest: *mut u8,
    len: usize,
) -> Result<(), getrandom::Error> {
    if dest.is_null() || len == 0 {
        return Ok(());
    }
    let buf = unsafe { slice::from_raw_parts_mut(dest, len) };
    let mut state = GETRANDOM_FALLBACK_STATE.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed)
        ^ ((dest as usize) as u64)
        ^ ((len as u64) << 32);

    for byte in buf.iter_mut() {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        *byte = state as u8;
    }
    Ok(())
}

#[derive(Default)]
struct PluginState {
    info: Vec<u8>,
    result: Vec<u8>,
    error: Vec<u8>,
}

#[derive(Debug, Deserialize)]
struct PluginInput {
    #[serde(rename = "pluginType", default)]
    plugin_type: String,
    #[serde(rename = "targetType", default)]
    target_type: String,
    #[serde(rename = "targetId", default)]
    target_id: String,
    #[serde(rename = "oneshotParam", default)]
    oneshot_param: String,
    #[serde(default)]
    params: Value,
    #[serde(default)]
    metadata: Value,
}

#[derive(Debug, Deserialize)]
struct TankoubonArchivesResponse {
    #[serde(default)]
    archive_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ArchiveMetadataResponse {
    #[serde(default)]
    archive_id: String,
    #[serde(default)]
    metadata: Value,
}

#[derive(Debug, Deserialize)]
struct CoverExportResponse {
    #[serde(default)]
    archive_id: String,
    #[serde(default)]
    entry_name: String,
    #[serde(default)]
    original_path: String,
    #[serde(default)]
    original_sha1: String,
    #[serde(default)]
    upload_path: String,
    #[serde(default)]
    upload_sha1: String,
}

const DEFAULT_COVER_VERIFY_CANDIDATES: usize = 1;
const MIN_COVER_VERIFY_CANDIDATES: usize = 1;
const MAX_COVER_VERIFY_CANDIDATES_LIMIT: usize = 10;

#[derive(Clone, Debug)]
struct CoverVerifyConfig {
    enabled: bool,
    threshold_pct: f32,
    max_candidates: usize,
    lanlu_api_token: String,
}

impl Default for CoverVerifyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            threshold_pct: 60.0,
            max_candidates: DEFAULT_COVER_VERIFY_CANDIDATES,
            lanlu_api_token: String::new(),
        }
    }
}

fn parse_cover_verify_max_candidates(raw: Option<&str>) -> usize {
    raw.and_then(|s| s.trim().parse::<i64>().ok())
        .map(|v| {
            v.clamp(
                MIN_COVER_VERIFY_CANDIDATES as i64,
                MAX_COVER_VERIFY_CANDIDATES_LIMIT as i64,
            ) as usize
        })
        .unwrap_or(DEFAULT_COVER_VERIFY_CANDIDATES)
}

fn normalize_lanlu_api_token(raw: &str) -> String {
    let mut s = raw.trim();
    if let Some(rest) = s
        .strip_prefix("Bearer ")
        .or_else(|| s.strip_prefix("bearer "))
        .or_else(|| s.strip_prefix("BEARER "))
    {
        s = rest.trim();
    }
    if let Some(rest) = s.strip_prefix("auth_token=") {
        s = rest.split(';').next().unwrap_or("").trim();
    }
    s.to_string()
}

#[derive(Clone, Debug)]
struct EhdbCandidate {
    gid: String,
    token: String,
    title: String,
    title_alt: String,
    score: i64,
    posted: String,
    cover: String,
    tags: Vec<String>,
    category: String,
    uploader: String,
}

#[derive(Clone, Debug, Default)]
struct GalleryMatch {
    gid: String,
    token: String,
    title: String,
    title_jpn: String,
    tags: Vec<String>,
    category: String,
    uploader: String,
    posted: String,
    #[allow(dead_code)]
    thumb: String,
}

#[derive(Clone, Debug)]
struct SearchPayload {
    tags_csv: String,
    title: String,
    release_at: String,
    updated_at: String,
    description: String,
}

#[derive(Clone, Debug)]
struct QueryRow {
    values: HashMap<String, String>,
}

#[derive(Clone, Debug)]
struct PgConfig {
    host: String,
    port: u16,
    user: String,
    password: String,
    database: String,
    application_name: String,
    connect_timeout_ms: i32,
}

#[derive(Clone, Debug)]
struct TitleSearchContext {
    core: String,
    main_title: String,
    secondary_title: Option<String>,
    anchor_long_source: String,
    #[allow(dead_code)]
    keywords: Vec<String>,
    group: String,
    artist: String,
    post_title_parens: Vec<String>,
    raw_tags: Vec<String>,
    normalized_core: String,
    normalized_main_title: String,
    has_real_work: bool,
    platforms: Vec<String>,
    date_marker: Option<String>,
    is_platform_bracket_pack: bool,
    platform_bracket_name: String,
}

// --- 统一特征词库与辅助函数 ---

const COMMON_TAG_TOKENS: &[&str] = &[
    "dl版", "dl", "digital", "デジタル", "電子",
    "デジタル特装版", "特装版", "デジタル版", "電子版", "電子書籍版", "限定版", "通常版",
    "豪華版", "初回限定版", "完全版", "新装版", "改訂版", "増補版", "愛蔵版", "デジタル限定版", "dl限定版",
    "无修正", "無修正", "去码", "去碼", "步兵", "decensored", "uncensored", "uncenseored", "decensor",
    "无字", "無字", "textless", "speechless", "全裸", "白虎", "有口罩", "陰毛", "买动漫", "買動漫",
    "ai generated", "ai-generated", "aigenerated", "ai生成", "ai绘图", "ai繪圖", "aiイラスト",
    "全彩", "カラー化", "无毛", "有毛", "黑丝", "日原版",
    "中国翻訳", "中国翻译", "chinese", "中文", "汉化", "漢化", "机翻", "渣翻", "渣嵌", "重嵌", "中國", "中国",
    "汉化组", "漢化組", "个人汉化", "個人漢化", "出品", "制作", "製作", "暮想出版", "未來數位", "未来數位", "未来数位",
    "english", "英訳", "英翻", "英文",
    "korean", "韓国翻訳", "韩国翻译", "한국어", "韓国", "韩国",
    "spanish", "español", "french", "français", "russian", "русский",
    "german", "deutsch", "portuguese", "português", "italian", "italiano",
    "thai", "vietnamese", "indonesian", "polish", "ukrainian", "turkish", "arabic", "dutch", "czech", "hungarian",
    "ロシア翻訳", "フランス翻訳", "スペイン翻訳", "ドイツ翻訳", "イタリア翻訳",
    "ポルトガル翻訳", "タイ翻訳", "ベトナム翻訳", "インドネシア翻訳", "ポーランド翻訳",
    "sample", "見本", "未完", "进行中", "進行中", "ongoing", "incomplete", "ページ欠落", "欠落", "缺页", "缺頁", "落丁", "残缺",
    "同人誌", "同人cg集", "成年コミック",
    "patreon", "pixiv fanbox", "fanbox", "fantia", "booth",
    "pixiv", "skeb", "cien", "ci-en", "gumroad", "subscribestar", "cwt",
];

fn expand_variant_numeral_char(c: char) -> Option<&'static str> {
    match c {
        'Ⅰ' | 'ⅰ' => Some("i"),
        'Ⅱ' | 'ⅱ' => Some("ii"),
        'Ⅲ' | 'ⅲ' => Some("iii"),
        'Ⅳ' | 'ⅳ' => Some("iv"),
        'Ⅴ' | 'ⅴ' => Some("v"),
        'Ⅵ' | 'ⅵ' => Some("vi"),
        'Ⅶ' | 'ⅶ' => Some("vii"),
        'Ⅷ' | 'ⅷ' => Some("viii"),
        'Ⅸ' | 'ⅸ' => Some("ix"),
        'Ⅹ' | 'ⅹ' => Some("x"),
        'Ⅺ' | 'ⅺ' => Some("xi"),
        'Ⅻ' | 'ⅻ' => Some("xii"),
        '①' => Some("1"),
        '②' => Some("2"),
        '③' => Some("3"),
        '④' => Some("4"),
        '⑤' => Some("5"),
        '⑥' => Some("6"),
        '⑦' => Some("7"),
        '⑧' => Some("8"),
        '⑨' => Some("9"),
        '⑩' => Some("10"),
        '⑪' => Some("11"),
        '⑫' => Some("12"),
        '⑬' => Some("13"),
        '⑭' => Some("14"),
        '⑮' => Some("15"),
        '⑯' => Some("16"),
        '⑰' => Some("17"),
        '⑱' => Some("18"),
        '⑲' => Some("19"),
        '⑳' => Some("20"),
        _ => None,
    }
}

fn normalize_string(text: &str) -> String {
    let text_nfc: String = text.nfc().collect();
    let mut out = String::with_capacity(text_nfc.len());
    for c in text_nfc.chars() {
        if let Some(expanded) = expand_variant_numeral_char(c) {
            out.push_str(expanded);
            continue;
        }
        let code = c as u32;
        // 将全角 ASCII 字符 (！ 到 ～) 自动映射为半角 (! 到 ~)
        let mapped = if (0xFF01..=0xFF5E).contains(&code) {
            char::from_u32(code - 0xFEE0).unwrap_or(c)
        } else if code == 0x3000 {
            ' ' // 全角空格转半角空格
        } else {
            match c {
                'ō' | 'Ō' | 'ô' | 'Ô' => 'o',
                'ū' | 'Ū' | 'û' | 'Û' => 'u',
                'ā' | 'Ā' | 'â' | 'Â' => 'a',
                'ē' | 'Ē' | 'ê' | 'Ê' => 'e',
                'ī' | 'Ī' | 'î' | 'Î' => 'i',
                _ => c,
            }
        };
        if mapped.is_alphanumeric() {
            for lc in mapped.to_lowercase() {
                out.push(lc);
            }
        }
    }
    out
}

static NORM_COMMON_TAG_SET: LazyLock<HashSet<String>> = LazyLock::new(|| {
    COMMON_TAG_TOKENS.iter().map(|t| normalize_string(t)).collect()
});

static NORM_FLEXIBLE_MARKERS: LazyLock<Vec<(&'static str, usize)>> = LazyLock::new(|| {
    [
        "中国翻訳", "中国翻译", "中国語", "中国语", "中文", "漢化", "汉化",
        "漢化組", "汉化组", "個人漢化", "个人汉化", "买动漫", "買動漫",
        "重嵌", "渣嵌", "渣翻", "英訳", "英翻", "韓国翻訳", "韩国翻译", "한국어",
        "去碼", "去码",
    ]
    .into_iter()
    .map(|m| (m, normalize_string(m).chars().count()))
    .collect()
});

static NORM_STRICT_MARKERS: LazyLock<Vec<(&'static str, usize)>> = LazyLock::new(|| {
    [
        "無修正", "无修正", "步兵", "uncensored", "decensored", "decensor",
        "textless", "カラー化", "無字", "无字", "有口罩", "陰毛", "有毛",
        "无毛", "黑丝", "日原版", "未完", "進行中", "进行中", "ongoing",
        "sample", "見本",
    ]
    .into_iter()
    .map(|m| (m, normalize_string(m).chars().count()))
    .collect()
});

fn is_common_tag(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return false;
    }
    let normalized = normalize_string(trimmed);
    if NORM_COMMON_TAG_SET.contains(&normalized) {
        return true;
    }

    let lower = trimmed.to_ascii_lowercase();
    let text_norm_len = normalized.chars().count();

    for &(marker, marker_norm_len) in NORM_FLEXIBLE_MARKERS.iter() {
        if lower.contains(marker) && text_norm_len <= marker_norm_len + 8 {
            return true;
        }
    }

    for &(marker, marker_norm_len) in NORM_STRICT_MARKERS.iter() {
        if lower.contains(marker) && text_norm_len <= marker_norm_len + 1 {
            return true;
        }
    }

    false
}

fn is_standalone_version_prefix(s: &str) -> bool {
    let trimmed = s.trim().trim_end_matches('.').to_ascii_lowercase();
    matches!(
        trimmed.as_str(),
        "vol"
            | "volume"
            | "part"
            | "ch"
            | "chapter"
            | "ver"
            | "version"
            | "no"
            | "num"
            | "side"
            | "edition"
            | "sp"
            | "act"
            | "case"
            | "file"
            | "ep"
            | "episode"
            | "rev"
            | "disc"
            | "scan"
            | "page"
            | "v"
            | "r"
            | "s"
            | "t"
            | "#"
    )
}

fn is_version_number_tail(s: &str) -> bool {
    let s = s.trim();
    if s.is_empty() {
        return false;
    }
    // 纯数字（如 "2", "04"）
    if s.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    // 数字 + 单个子卷字母（如 "4c", "02b"）
    let chars: Vec<char> = s.chars().collect();
    if chars.len() >= 2
        && chars[..chars.len() - 1].iter().all(|c| c.is_ascii_digit())
        && chars[chars.len() - 1].is_ascii_alphabetic()
    {
        return true;
    }
    // 小数版本号（如 "1.5"）或区间卷号（如 "1-3", "1~3", "01～03"）
    let parts: Vec<&str> = s
        .split(|c| matches!(c, '.' | '-' | '~' | '～' | '〜'))
        .collect();
    if parts.len() == 2
        && !parts[0].is_empty()
        && !parts[1].is_empty()
        && parts.iter().all(|p| p.chars().all(|c| c.is_ascii_digit()))
    {
        return true;
    }
    false
}

fn is_single_version_token(lower: &str) -> bool {
    let lower = lower.trim();
    if lower.is_empty() {
        return false;
    }

    // 第一类：带有版本/分卷前缀，允许中间间隔 < 3 个分隔符（如 vol2 / vol.2 / vol. 2 / vol - 2）
    let prefixes_with_num = [
        "volume", "chapter", "episode", "version", "edition", "disc", "scan", "page", "part",
        "side", "case", "file", "vol", "ver", "rev", "act", "ch", "no", "sp", "ep", "v", "r",
        "s", "t", "#",
    ];

    for p in prefixes_with_num.iter() {
        if let Some(rest) = lower.strip_prefix(p) {
            let mut sep_count = 0usize;
            let mut rest_idx = 0usize;
            for (idx, c) in rest.char_indices() {
                if matches!(c, '.' | '_' | '-' | ' ' | ':' | '：' | '#') {
                    sep_count += 1;
                    rest_idx = idx + c.len_utf8();
                } else {
                    break;
                }
            }
            if sep_count < 3 {
                let tail = &rest[rest_idx..];
                if !tail.is_empty() && is_version_number_tail(tail) {
                    return true;
                }
            }
        }
    }

    // 第二类：独立词汇，后面可以跟着可选数字
    let prefixes2 = [
        "前編", "後編", "最終話", "番外編", "総集編", "再録", "完全版",
        "新装版", "修正版", "sample", "見本", "未完", "进行中", "進行中",
        "ongoing", "全彩", "カラー化", "无毛", "有毛", "黑丝", "日原版",
        "全裸", "白虎", "有口罩", "陰毛",
    ];

    for p in prefixes2.iter() {
        if let Some(rest) = lower.strip_prefix(p) {
            if rest.chars().all(|c| c.is_ascii_digit()) {
                return true;
            }
        }
    }

    // 第三类：中文/日文「第X話/巻/章/部/集」
    if let Some(rest) = lower.strip_prefix('第') {
        let trimmed = rest.trim_end_matches(|c| matches!(c, '話' | '话' | '巻' | '卷' | '章' | '部' | '集'));
        if trimmed.len() < rest.len() && is_version_number_tail(trimmed) {
            return true;
        }
    }

    false
}

fn is_version_only(s: &str) -> bool {
    let lower = s.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if is_single_version_token(&lower) {
        return true;
    }
    // 兼容复合版本串（如 "Vol.1_v2"、"Vol.1-ver2"）：按 _ / - 拆分后每段都是版本词
    let sub_parts: Vec<&str> = lower
        .split(|c| matches!(c, '_' | '-' | ' '))
        .filter(|p| !p.is_empty())
        .collect();
    if sub_parts.len() >= 2 {
        let mut idx = 0usize;
        let mut all_version = true;
        while idx < sub_parts.len() {
            if is_single_version_token(sub_parts[idx]) {
                idx += 1;
            } else if idx + 1 < sub_parts.len()
                && is_standalone_version_prefix(sub_parts[idx])
                && is_version_number_tail(sub_parts[idx + 1])
            {
                idx += 2;
            } else {
                all_version = false;
                break;
            }
        }
        if all_version {
            return true;
        }
    }
    false
}

fn has_real_work_tokens(title: &str) -> bool {
    let tokens: Vec<&str> = title
        .split_whitespace()
        .map(|token| {
            token.trim_matches(|c: char| {
                matches!(c, '-' | '_' | '～' | '~' | '—' | '·' | '・' | ',' | '"' | '\'')
            })
        })
        .filter(|t| !t.is_empty())
        .collect();

    let mut idx = 0usize;
    while idx < tokens.len() {
        let t = tokens[idx];
        // 成对跳过带空格的版本词（如 "Vol 2"、"Part 1"、"No. 3"、"Vol. 4c"）
        if idx + 1 < tokens.len()
            && is_standalone_version_prefix(t)
            && is_version_number_tail(tokens[idx + 1])
        {
            idx += 2;
            continue;
        }
        if !is_version_only(t)
            && !is_date_token(t)
            && !is_generic_platform_term(t)
            && !is_common_tag(t)
        {
            return true;
        }
        idx += 1;
    }
    false
}

fn split_group_artist(content: &str) -> Option<(String, String)> {
    let trimmed = content.trim();
    if !trimmed.ends_with(')') && !trimmed.ends_with('）') {
        return None;
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() < 3 {
        return None;
    }
    let close = *chars.last().unwrap();
    let open = if close == ')' { '(' } else { '（' };
    let mut depth = 0i32;
    for i in (0..chars.len()).rev() {
        if chars[i] == close {
            depth += 1;
        } else if chars[i] == open {
            depth -= 1;
            if depth == 0 {
                let group: String = chars[..i].iter().collect();
                let artist: String = chars[i + 1..chars.len() - 1].iter().collect();
                let group = group.trim().to_string();
                let artist = artist.trim().to_string();
                if !group.is_empty() && !artist.is_empty() {
                    return Some((group, artist));
                }
                return None;
            }
        }
    }
    None
}

// --- 日期与作品名清洗 ---

fn is_valid_year4(s: &str) -> bool {
    s.len() == 4
        && s.chars().all(|c| c.is_ascii_digit())
        && s.parse::<u32>().map_or(false, |y| (1970..=2099).contains(&y))
}

fn is_valid_month(s: &str) -> bool {
    (1..=2).contains(&s.len())
        && s.chars().all(|c| c.is_ascii_digit())
        && s.parse::<u32>().map_or(false, |m| (1..=12).contains(&m))
}

fn is_valid_day(s: &str) -> bool {
    (1..=2).contains(&s.len())
        && s.chars().all(|c| c.is_ascii_digit())
        && s.parse::<u32>().map_or(false, |d| (1..=31).contains(&d))
}

fn is_date_token(s: &str) -> bool {
    let trimmed = s.trim().trim_end_matches('年').trim_end_matches('日');
    if trimmed.is_empty() {
        return false;
    }
    let has_cjk_date_unit = s.contains('年') || s.contains('月') || s.contains('日');
    let parts: Vec<&str> = trimmed
        .split(|c| matches!(c, '-' | '.' | '_' | '/' | '年' | '月' | '日' | '~' | '～' | '〜'))
        .filter(|p| !p.is_empty())
        .collect();

    if parts.len() >= 2 && parts.iter().all(|p| p.chars().all(|c| c.is_ascii_digit())) {
        // 4 位年份领头：严格校验月日/跨年区间合法性
        if is_valid_year4(parts[0]) {
            match parts.len() {
                // YYYY-MM 或 YYYY-YYYY
                2 => return is_valid_month(parts[1]) || is_valid_year4(parts[1]),
                // YYYY-MM-DD
                3 => return is_valid_month(parts[1]) && is_valid_day(parts[2]),
                // YYYY.MM-YYYY.MM
                4 => {
                    return is_valid_month(parts[1])
                        && is_valid_year4(parts[2])
                        && is_valid_month(parts[3]);
                }
                // YYYY.MM.DD-YYYY.MM.DD
                6 => {
                    return is_valid_month(parts[1])
                        && is_valid_day(parts[2])
                        && is_valid_year4(parts[3])
                        && is_valid_month(parts[4])
                        && is_valid_day(parts[5]);
                }
                _ => {}
            }
        }
        // 2 位年份领头：不将裸 2 段数字区间（如 "01-05"、"12~24"）视为日期，
        // 仅允许 3 段 YY-MM-DD（年份 19..=29 或 90..=99）或带「年/月/日」单位的写法
        if parts[0].len() == 2 {
            let y2 = parts[0].parse::<u32>().unwrap_or(999);
            let plausible_yy = (19..=29).contains(&y2) || (90..=99).contains(&y2);
            if parts.len() == 3 && plausible_yy && is_valid_month(parts[1]) && is_valid_day(parts[2]) {
                return true;
            }
            if has_cjk_date_unit && parts.len() == 2 && is_valid_month(parts[1]) {
                return true;
            }
        }
    }
    if is_valid_year4(trimmed) {
        return true;
    }
    if trimmed.len() == 8 && trimmed.chars().all(|c| c.is_ascii_digit()) {
        let y = trimmed[0..4].parse::<u32>().unwrap_or(0);
        let m = trimmed[4..6].parse::<u32>().unwrap_or(0);
        let d = trimmed[6..8].parse::<u32>().unwrap_or(0);
        return (1970..=2099).contains(&y) && (1..=12).contains(&m) && (1..=31).contains(&d);
    }
    if trimmed.len() == 6 && trimmed.chars().all(|c| c.is_ascii_digit()) {
        let y4 = trimmed[0..4].parse::<u32>().unwrap_or(0);
        let m2 = trimmed[4..6].parse::<u32>().unwrap_or(0);
        if (1970..=2099).contains(&y4) && (1..=12).contains(&m2) {
            return true;
        }
        let y2 = trimmed[0..2].parse::<u32>().unwrap_or(0);
        let m_mid = trimmed[2..4].parse::<u32>().unwrap_or(0);
        let d2 = trimmed[4..6].parse::<u32>().unwrap_or(0);
        if (19..=29).contains(&y2) && (1..=12).contains(&m_mid) && (1..=31).contains(&d2) {
            return true;
        }
    }
    false
}

fn parse_date_tuple(text: &str) -> Vec<(u32, Option<u32>, Option<u32>)> {
    let mut results = Vec::new();
    for word in text.split(|c: char| {
        c.is_whitespace() || matches!(c, '[' | ']' | '【' | '】' | '(' | ')' | '（' | '）' | '~' | '～' | '〜' | ',' | '，')
    }) {
        let parts: Vec<&str> = word
            .split(|c| matches!(c, '-' | '.' | '_' | '/' | '年' | '月' | '日'))
            .filter(|p| !p.is_empty())
            .collect();
        if !parts.is_empty() && parts.iter().all(|p| p.chars().all(|c| c.is_ascii_digit())) {
            let mut idx = 0;
            while idx < parts.len() {
                let p = parts[idx];
                if p.len() == 8 {
                    let y = p[0..4].parse::<u32>().unwrap_or(0);
                    let m = p[4..6].parse::<u32>().unwrap_or(0);
                    let d = p[6..8].parse::<u32>().unwrap_or(0);
                    if (1970..=2099).contains(&y) && (1..=12).contains(&m) && (1..=31).contains(&d) {
                        results.push((y, Some(m), Some(d)));
                        idx += 1;
                        continue;
                    }
                } else if p.len() == 6 {
                    let y = p[0..4].parse::<u32>().unwrap_or(0);
                    let m = p[4..6].parse::<u32>().unwrap_or(0);
                    if (1970..=2099).contains(&y) && (1..=12).contains(&m) {
                        results.push((y, Some(m), None));
                        idx += 1;
                        continue;
                    }
                } else if p.len() == 4 {
                    if let Ok(y) = p.parse::<u32>() {
                        if (1970..=2099).contains(&y) {
                            let m = parts
                                .get(idx + 1)
                                .filter(|p| p.len() <= 2)
                                .and_then(|p| p.parse::<u32>().ok())
                                .filter(|&m| (1..=12).contains(&m));
                            let d = if m.is_some() {
                                parts
                                    .get(idx + 2)
                                    .filter(|p| p.len() <= 2)
                                    .and_then(|p| p.parse::<u32>().ok())
                                    .filter(|&d| (1..=31).contains(&d))
                            } else {
                                None
                            };
                            results.push((y, m, d));
                            idx += 1 + usize::from(m.is_some()) + usize::from(d.is_some());
                            continue;
                        }
                    }
                }
                idx += 1;
            }
        }
    }
    results
}

fn has_conflicting_date(input_date: Option<&str>, cand_text: &str) -> bool {
    let Some(date_str) = input_date else {
        return false;
    };
    let input_dates = parse_date_tuple(date_str);
    if input_dates.is_empty() {
        return false;
    }
    let cand_dates = parse_date_tuple(cand_text);
    if cand_dates.is_empty() {
        // 候选完全不包含任何年份/日期，不视为冲突，允许作为低优先级候选兜底
        return false;
    }

    // 核心判定 1：输入只指定了年份（或年份区间，如 2023 2024）
    let only_year = input_dates.iter().all(|d| d.1.is_none());
    if only_year {
        let in_min_y = input_dates.iter().map(|d| d.0).min().unwrap();
        let in_max_y = input_dates.iter().map(|d| d.0).max().unwrap();
        let cand_min_y = cand_dates.iter().map(|d| d.0).min().unwrap();
        let cand_max_y = cand_dates.iter().map(|d| d.0).max().unwrap();

        for &(iy, _, _) in &input_dates {
            if cand_dates.iter().any(|(cy, _, _)| *cy == iy) {
                return false;
            }
            if cand_dates.len() >= 2 && iy >= cand_min_y && iy <= cand_max_y {
                return false;
            }
        }
        if input_dates.len() >= 2 {
            for &(cy, _, _) in &cand_dates {
                if cy >= in_min_y && cy <= in_max_y {
                    return false;
                }
            }
        }
        return true;
    }

    // 核心判定 2：输入指定了具体月份或具体日期（如 2023-08-15 或 2024.12）
    for &(iy, im, id) in &input_dates {
        for &(cy, cm, cd) in &cand_dates {
            if cy == iy {
                match (im, cm) {
                    (Some(im_val), Some(cm_val)) => {
                        if im_val == cm_val {
                            match (id, cd) {
                                (Some(id_val), Some(cd_val)) => {
                                    if id_val == cd_val {
                                        return false;
                                    }
                                }
                                _ => return false,
                            }
                        }
                    }
                    _ => return false,
                }
            }
        }
    }

    true
}

fn strip_leading_date_prefix(s: &str) -> &str {
    let chars: Vec<char> = s.chars().collect();
    for &take_len in &[11usize, 10, 8, 7] {
        if chars.len() >= take_len {
            if take_len == 7 && chars.get(7).map_or(false, |c| c.is_ascii_digit()) {
                continue;
            }
            let prefix: String = chars[..take_len].iter().collect();
            if is_date_token(&prefix) {
                let rest = &s[prefix.len()..];
                return rest.trim_start_matches(|c: char| {
                    matches!(c, '-' | '_' | '.' | '/' | ' ' | '～' | '~' | '〜' | '日' | '月')
                });
            }
        }
    }
    if chars.len() >= 5 {
        let first4: String = chars[..4].iter().collect();
        if is_valid_year4(&first4) {
            let sep = chars[4];
            if matches!(sep, '-' | '_' | '.' | '/' | ' ' | '年') {
                let rest = &s[first4.len() + sep.len_utf8()..];
                return rest.trim_start_matches(|c: char| {
                    matches!(c, '-' | '_' | '.' | '/' | ' ' | '～' | '~' | '〜' | '日' | '月')
                });
            }
        }
    }
    s
}

static RE_DATE_MARKER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:(?:19[7-9]\d|20\d{2})[年._/-](?:0?[1-9]|1[0-2])[月._/-](?:0?[1-9]|[12]\d|3[01])(?:日|\b)|(?:19[7-9]\d|20\d{2})[年._/-](?:0?[1-9]|1[0-2])(?:月|\b)|(?:19[7-9]\d|20\d{2})年|\b(?:19[7-9]\d|20\d{2})(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\b|\b(?:19[7-9]\d|20\d{2})(?:0[1-9]|1[0-2])\b|\b(?:19[7-9]\d|20\d{2})\b)").unwrap()
});

fn extract_date_marker(text: &str) -> Option<String> {
    let mut found = Vec::new();
    for m in RE_DATE_MARKER.find_iter(text) {
        let s = m.as_str().trim().trim_end_matches('年').to_string();
        if !s.is_empty() && !found.contains(&s) {
            found.push(s);
        }
    }
    if found.is_empty() {
        None
    } else {
        Some(found.join(" "))
    }
}

fn extract_platforms(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let candidates = [
        ("patreon", "Patreon"),
        ("fanbox", "FANBOX"),
        ("fantia", "Fantia"),
        ("pixiv", "Pixiv"),
        ("skeb", "skeb"),
        ("ci-en", "Ci-en"),
        ("cien", "Ci-en"),
        ("gumroad", "Gumroad"),
        ("subscribestar", "SubscribeStar"),
        ("booth", "Booth"),
        ("cwt", "CWT"),
    ];
    let mut list = Vec::new();
    for (token, display) in candidates {
        if lower.contains(token) && !list.contains(&display.to_string()) {
            list.push(display.to_string());
        }
    }
    list
}

fn contains_japanese_or_cjk(s: &str) -> bool {
    s.chars().any(|c| {
        ('\u{3040}'..='\u{309F}').contains(&c)
            || ('\u{30A0}'..='\u{30FF}').contains(&c)
            || ('\u{4E00}'..='\u{9FFF}').contains(&c)
            || ('\u{AC00}'..='\u{D7AF}').contains(&c)
    })
}

fn is_generic_platform_term(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    let is_standalone = |token: &str| {
        let token_len = token.len();
        if token_len == 0 {
            return false;
        }

        let mut start = 0usize;
        while let Some(rel) = l[start..].find(token) {
            let pos = start + rel;
            let end = pos + token_len;

            let left_ok = pos == 0
                || !l[..pos]
                    .chars()
                    .next_back()
                    .map(|c| c.is_alphanumeric())
                    .unwrap_or(false);
            let right_ok = end == l.len()
                || !l[end..]
                    .chars()
                    .next()
                    .map(|c| c.is_alphanumeric())
                    .unwrap_or(false);

            if left_ok && right_ok {
                return true;
            }

            start = pos + token_len;
            if start >= l.len() {
                break;
            }
        }
        false
    };

    [
        "patreon", "fanbox", "fantia", "pixiv",
        "skeb", "booth", "cien", "ci-en",
        "gumroad", "subscribestar", "cwt",
    ]
    .iter()
    .any(|token| is_standalone(token))
}

fn extract_pure_work_title(text: &str) -> String {
    let mut words = Vec::new();
    for raw_word in text.split(|c: char| c.is_whitespace() || matches!(c, '[' | ']' | '【' | '】' | '(' | ')' | '（' | '）' | '「' | '」' | '『' | '』' | '︱' | '｜' | '|')) {
        let stripped = strip_leading_date_prefix(raw_word);
        let w = stripped.trim();
        if w.is_empty() {
            continue;
        }
        // version-only / attribute token 不得从实际搜索 query 删除；它们只在无作者锚点分析中排除。
        if !is_version_only(w) && (is_common_tag(w) || is_generic_platform_term(w) || is_date_token(w)) {
            continue;
        }
        words.push(w);
    }
    words.join(" ")
}

fn is_western_letter(c: char) -> bool {
    c.is_ascii_alphabetic()
        || (('\u{00C0}'..='\u{024F}').contains(&c) && c.is_alphabetic())
        || (('\u{1E00}'..='\u{1EFF}').contains(&c) && c.is_alphabetic())
        || (('\u{2C60}'..='\u{2C7F}').contains(&c) && c.is_alphabetic())
        || (('\u{A720}'..='\u{A7FF}').contains(&c) && c.is_alphabetic())
        || (('\u{AB30}'..='\u{AB6F}').contains(&c) && c.is_alphabetic())
}

fn anchor_token_contains_date(candidate: &str) -> bool {
    extract_date_marker(candidate).is_some()
}

fn anchor_long_token_passes(candidate: &str) -> bool {
    let candidate = candidate.trim();
    if candidate.is_empty() || is_version_only(candidate) {
        return false;
    }

    let chars_count = candidate.chars().count();
    if chars_count < 10 {
        return false;
    }

    if candidate.chars().all(|c| c.is_ascii_digit()) || anchor_token_contains_date(candidate) {
        return false;
    }

    let mut max_digit_group = 0usize;
    let mut current_digits = 0usize;
    let mut non_digits = 0usize;

    for c in candidate.chars() {
        if c.is_ascii_digit() {
            current_digits += 1;
            max_digit_group = max_digit_group.max(current_digits);
        } else {
            if current_digits > 0 {
                current_digits = 0;
            }
            non_digits += 1;
        }
    }

    if max_digit_group > 4 {
        return false;
    }

    max_digit_group == 0 || non_digits >= 6
}

fn build_anchor_long_source(core: &str) -> String {
    core.split_whitespace()
        .map(strip_leading_date_prefix)
        .map(|token| token.trim_matches(|c: char| matches!(
            c, '[' | ']' | '【' | '】' | '(' | ')' | '（' | '）'
        )))
        .filter(|trimmed| {
            !trimmed.is_empty()
                && !is_date_token(trimmed)
        })
        .collect::<Vec<_>>()
        .join(" ")
}

// --- 商业杂志与刊号识别 ---

static RE_MAG_ISSUE_END: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:(?:19[7-9]\d|20\d{2})\s*(?:年[ ]*\d{1,2}[ ]*月号|[.\-/]\s*\d{1,2})|(?:vol|no)\.?\s*\d+|#\s*\d+)$").unwrap()
});
static RE_MAG_ISSUE_ANY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:(?:19[7-9]\d|20\d{2})\s*年\s*\d{1,2}\s*月号|(?:vol|no)\.?\s*\d+|#\s*\d+)").unwrap()
});

fn looks_like_commercial_mag(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let known = [
        "快楽天", "異世快楽天", "bavel", "comic exe", "コミック エグゼ", "コミックエグゼ",
        "x-eros", "x eros", "アンリアル", "コミックアンリアル", "エウロパ", "メガストア",
        "アンスリウム", "コミックアンスリウム", "g-エッヂ", "g-エッジ", "二次元コミックマガジン", "ふたなりフレンズ"
    ];
    if known.iter().any(|&k| lower.contains(k)) {
        return true;
    }
    let has_mag = lower.contains("comic") || lower.contains("コミック") || lower.contains("weekly") || lower.contains("週刊") || lower.contains("月刊");
    let has_issue = lower.contains("月号")
        || lower.contains("vol")
        || lower.contains("no.")
        || lower.contains("#")
        || RE_MAG_ISSUE_END.is_match(lower.trim())
        || RE_MAG_ISSUE_ANY.is_match(lower.trim());
    has_mag && has_issue
}

fn looks_like_event(text: &str) -> bool {
    let lower: String = text
        .to_ascii_lowercase()
        .chars()
        .filter(|&c| !matches!(c, '★' | '☆'))
        .collect();
    let trimmed = lower.trim();
    let first_word = trimmed.split_whitespace().next().unwrap_or("");

    if first_word.starts_with('c') && first_word.len() > 1 && first_word.chars().skip(1).all(|c| c.is_ascii_digit()) {
        return true;
    }

    if (trimmed.starts_with("ff") && trimmed.len() >= 4 && trimmed.chars().skip(2).all(|c| c.is_ascii_digit()))
        || trimmed.contains("fancy frontier") {
        return true;
    }

    if (trimmed.starts_with("mbf") && trimmed.len() >= 4 && trimmed.chars().skip(3).all(|c| c.is_ascii_digit()))
        || trimmed.contains("mybestfriends")
        || trimmed.contains("my best friends") {
        return true;
    }

    if matches!(trimmed, "ac2" | "gw" | "gw同人祭") {
        return true;
    }

    lower.contains("comic1") || lower.contains("comiket") || lower.contains("comicマーケット") || lower.contains("コミックマーケット") || lower.contains("サンクリ")
        || lower.contains("例大祭") || lower.contains("コミケ") || lower.contains("にじそうさく")
        || lower.contains("comitia") || lower.contains("コミティア") || lower.contains("超同人祭")
        || lower.contains("こみトレ") || lower.contains("こみっくトレジャー") || lower.contains("コミックトレジャー") || lower.contains("comic treasure")
        || lower.contains("せんせいのアーカイ") || lower.contains("ねこケット")
        || lower.contains("けもケット") || lower.contains("関西けもケット")
        || lower.contains("ふたけっと") || lower.contains("エアコミケ") || lower.contains("トレ魂")
        || lower.contains("ファータグランデ騎空祭") || lower.contains("ブルーマーケット")
        || lower.contains("ボイスコネクト") || lower.contains("紅楼夢") || lower.contains("サマーフェスタ")
        || lower.contains("cc大阪") || lower.contains("僕ラブ") || lower.contains("神戸かわさき")
        || lower.contains("蒲田鎮守府")
        || lower.contains("同人誌") || lower.contains("同人cg集") || lower.contains("成年コミック")
        || lower.contains("会場限定") || lower.contains("学园スターフェスティバル") || lower.contains("オンリー") || lower.contains("査証はおもちですか")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExpectedLang {
    Chinese,
    Korean,
    English,
    Japanese,
}

#[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
#[derive(Clone, Debug)]
struct HostTcpStream {
    handle: i32,
    timeout_ms: i32,
    closed: bool,
}

#[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
impl HostTcpStream {
    fn connect(host: &str, port: u16, timeout_ms: i32) -> Result<Self, String> {
        let rc = unsafe {
            host_tcp_connect(
                host.as_ptr() as i32,
                host.len() as i32,
                i32::from(port),
                timeout_ms,
            )
        };
        if rc < 0 {
            return Err(HostBridge::read_error());
        }
        Ok(Self {
            handle: rc,
            timeout_ms,
            closed: false,
        })
    }

    fn close(&mut self) {
        if self.closed || self.handle < 0 {
            return;
        }
        let _ = unsafe { host_tcp_close(self.handle) };
        self.closed = true;
    }
}

#[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
impl Drop for HostTcpStream {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
impl Read for HostTcpStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.closed {
            return Ok(0);
        }
        let rc = unsafe {
            host_tcp_read(
                self.handle,
                buf.as_mut_ptr() as i32,
                buf.len() as i32,
                self.timeout_ms,
            )
        };
        if rc < 0 {
            return Err(io::Error::new(io::ErrorKind::Other, HostBridge::read_error()));
        }
        Ok(rc as usize)
    }
}

#[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
impl Write for HostTcpStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.closed {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "socket already closed"));
        }
        let rc = unsafe {
            host_tcp_write(
                self.handle,
                buf.as_ptr() as i32,
                buf.len() as i32,
                self.timeout_ms,
            )
        };
        if rc < 0 {
            return Err(io::Error::new(io::ErrorKind::Other, HostBridge::read_error()));
        }
        Ok(rc as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(all(target_arch = "wasm32", target_os = "wasi"))]
#[derive(Debug)]
struct HostTcpStream {
    stream: WasiTcpStream,
}

#[cfg(all(target_arch = "wasm32", target_os = "wasi"))]
impl HostTcpStream {
    fn connect(host: &str, port: u16, timeout_ms: i32) -> Result<Self, String> {
        let mut stream = match WasiTcpStream::connect((host, port)) {
            Ok(s) => s,
            Err(primary_err) => {
                // 精简容器/WasmEdge 环境下 sock_getaddrinfo(host, "5432") 可能报 EAI_SERVICE (os error 85)；
                // 仅在直连失败时回退用空 service / "http" / "0" 解析出 IP 后手动改写目标端口再直连
                let mut fallback_stream: Option<WasiTcpStream> = None;
                for svc in ["", "http", "0"] {
                    if let Ok(addrs) = wasi_nslookup(host, svc) {
                        for mut addr in addrs {
                            addr.set_port(port);
                            if let Ok(s) = WasiTcpStream::connect(addr) {
                                fallback_stream = Some(s);
                                break;
                            }
                        }
                        if fallback_stream.is_some() {
                            break;
                        }
                    }
                }
                match fallback_stream {
                    Some(s) => s,
                    None => return Err(primary_err.to_string()),
                }
            }
        };
        let timeout = std::time::Duration::from_millis(timeout_ms.max(1) as u64);
        let _ = stream.as_mut().set_recv_timeout(Some(timeout));
        let _ = stream.as_mut().set_send_timeout(Some(timeout));
        Ok(Self { stream })
    }

    fn close(&mut self) {}
}

#[cfg(all(target_arch = "wasm32", target_os = "wasi"))]
impl Read for HostTcpStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buf)
    }
}

#[cfg(all(target_arch = "wasm32", target_os = "wasi"))]
impl Write for HostTcpStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
struct HostTcpStream {
    stream: TcpStream,
}

#[cfg(not(target_arch = "wasm32"))]
impl HostTcpStream {
    fn connect(host: &str, port: u16, timeout_ms: i32) -> Result<Self, String> {
        let addr = resolve_socket_addr(host, port)?;
        let timeout = std::time::Duration::from_millis(timeout_ms.max(1) as u64);
        let stream = TcpStream::connect_timeout(&addr, timeout).map_err(io_err)?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let _ = stream.set_nodelay(true);
        Ok(Self { stream })
    }

    fn close(&mut self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Read for HostTcpStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buf)
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Write for HostTcpStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

struct PgClient {
    stream: HostTcpStream,
    read_buf: BytesMut,
}

impl PgClient {
    fn connect(config: &PgConfig) -> Result<Self, String> {
        let stream = HostTcpStream::connect(&config.host, config.port, config.connect_timeout_ms)
            .map_err(|e| {
                let dns_hint = if e.contains("os error 84") {
                    "（DNS 解析失败，请检查主机地址或连接串 / DNS resolution failed, check host or connection string）"
                } else if e.contains("os error 85") {
                    "（主机名/服务端口解析失败，可尝试改用数据库容器固定 IP / Host/service resolution failed, try using the database container IP directly）"
                } else {
                    ""
                };
                format!(
                    "连接 PostgreSQL ({}:{}) 失败{dns_hint} / Failed to connect to PostgreSQL ({}:{}): {e}",
                    config.host, config.port, config.host, config.port
                )
            })?;
        let mut client = Self {
            stream,
            read_buf: BytesMut::with_capacity(16 * 1024),
        };
        client.startup(config)?;
        Ok(client)
    }

    fn startup(&mut self, config: &PgConfig) -> Result<(), String> {
        let mut out = BytesMut::new();
        frontend::startup_message(
            [
                ("user", config.user.as_str()),
                ("database", config.database.as_str()),
                ("application_name", config.application_name.as_str()),
                ("client_encoding", "UTF8"),
            ],
            &mut out,
        )
        .map_err(io_err)?;
        self.write_all(&out)?;

        let mut scram: Option<ScramSession> = None;
        loop {
            match self.read_message()? {
                backend::Message::AuthenticationOk => {}
                backend::Message::AuthenticationCleartextPassword => {
                    let mut msg = BytesMut::new();
                    frontend::password_message(config.password.as_bytes(), &mut msg).map_err(io_err)?;
                    self.write_all(&msg)?;
                }
                backend::Message::AuthenticationMd5Password(body) => {
                    let password = md5_hash(
                        config.user.as_bytes(),
                        config.password.as_bytes(),
                        body.salt(),
                    );
                    let mut msg = BytesMut::new();
                    frontend::password_message(password.as_bytes(), &mut msg).map_err(io_err)?;
                    self.write_all(&msg)?;
                }
                backend::Message::AuthenticationSasl(body) => {
                    let mut found_scram = false;
                    let mut mechanisms = body.mechanisms();
                    while let Some(mechanism) = mechanisms.next().map_err(io_err)? {
                        if mechanism == "SCRAM-SHA-256" {
                            found_scram = true;
                            break;
                        }
                    }
                    if !found_scram {
                        return Err("数据库要求不受支持的 SASL 认证方式 / Database requires unsupported SASL mechanism".to_string());
                    }
                    let session = ScramSession::new(config.password.as_bytes());
                    let initial = session.initial_message();
                    let mut msg = BytesMut::new();
                    frontend::sasl_initial_response("SCRAM-SHA-256", &initial, &mut msg).map_err(io_err)?;
                    self.write_all(&msg)?;
                    scram = Some(session);
                }
                backend::Message::AuthenticationSaslContinue(body) => {
                    let session = scram.as_mut().ok_or_else(|| "SCRAM 认证续传异常 / Unexpected SCRAM continuation".to_string())?;
                    session.update(body.data())?;
                    let mut msg = BytesMut::new();
                    frontend::sasl_response(session.client_final_message(), &mut msg).map_err(io_err)?;
                    self.write_all(&msg)?;
                }
                backend::Message::AuthenticationSaslFinal(body) => {
                    let session = scram.as_mut().ok_or_else(|| "SCRAM 认证收尾异常 / Unexpected SCRAM final".to_string())?;
                    session.finish(body.data())?;
                }
                backend::Message::ParameterStatus(_) => {}
                backend::Message::BackendKeyData(_) => {}
                backend::Message::NoticeResponse(body) => {
                    if is_debug_mode_enabled() {
                        HostBridge::log(1, &format!("pg notice: {}", format_pg_fields(body.fields())));
                    }
                }
                backend::Message::ReadyForQuery(_) => return Ok(()),
                backend::Message::ErrorResponse(body) => {
                    return Err(format!("数据库连接握手失败 / Database startup failed: {}", format_pg_fields(body.fields())));
                }
                other => {
                    return Err(format!("数据库返回异常握手消息 / Unexpected database startup message: {}", backend_tag_name(&other)));
                }
            }
        }
    }

    fn query_rows(&mut self, sql: &str) -> Result<Vec<QueryRow>, String> {
        let mut out = BytesMut::new();
        frontend::query(sql, &mut out).map_err(io_err)?;
        self.write_all(&out)?;

        let mut columns = Vec::<String>::new();
        let mut rows = Vec::<QueryRow>::new();
        loop {
            match self.read_message()? {
                backend::Message::RowDescription(body) => {
                    columns.clear();
                    let mut fields = body.fields();
                    while let Some(field) = fields.next().map_err(io_err)? {
                        columns.push(field.name().to_string());
                    }
                }
                backend::Message::DataRow(body) => {
                    let mut values = HashMap::with_capacity(columns.len());
                    let data = body.buffer();
                    let mut ranges = body.ranges();
                    let mut idx = 0usize;
                    while let Some(range) = ranges.next().map_err(io_err)? {
                        let key = columns.get(idx).cloned().unwrap_or_else(|| format!("col_{idx}"));
                        let value = match range {
                            Some(range) => String::from_utf8_lossy(&data[range]).to_string(),
                            None => String::new(),
                        };
                        values.insert(key, value);
                        idx += 1;
                    }
                    rows.push(QueryRow { values });
                }
                backend::Message::CommandComplete(_) => {}
                backend::Message::EmptyQueryResponse => {}
                backend::Message::NoticeResponse(body) => {
                    if is_debug_mode_enabled() {
                        HostBridge::log(1, &format!("pg notice: {}", format_pg_fields(body.fields())));
                    }
                }
                backend::Message::ReadyForQuery(_) => return Ok(rows),
                backend::Message::ErrorResponse(body) => {
                    return Err(format!("数据库查询失败 / Database query failed: {}", format_pg_fields(body.fields())));
                }
                other => {
                    return Err(format!("数据库返回异常查询消息 / Unexpected query message: {}", backend_tag_name(&other)));
                }
            }
        }
    }

    fn terminate(&mut self) {
        let mut out = BytesMut::new();
        frontend::terminate(&mut out);
        let _ = self.write_all(&out);
        self.stream.close();
    }

    fn read_message(&mut self) -> Result<backend::Message, String> {
        loop {
            if let Some(message) = backend::Message::parse(&mut self.read_buf).map_err(io_err)? {
                return Ok(message);
            }
            let mut chunk = [0u8; 8192];
            let n = self.stream.read(&mut chunk).map_err(io_err)?;
            if n == 0 {
                return Err("数据库连接意外中断 / Unexpected EOF from database".to_string());
            }
            self.read_buf.extend_from_slice(&chunk[..n]);
        }
    }

    fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
        self.stream.write_all(data).map_err(io_err)
    }
}

impl Drop for PgClient {
    fn drop(&mut self) {
        self.terminate();
    }
}

struct ScramSession {
    password: Vec<u8>,
    client_nonce: String,
    client_first_bare: String,
    client_final_without_proof: String,
    auth_message: String,
    server_signature: Vec<u8>,
}

impl ScramSession {
    fn new(password: &[u8]) -> Self {
        let client_nonce = next_scram_nonce();
        let client_first_bare = format!("n=,r={client_nonce}");
        Self {
            password: normalize_password(password),
            client_nonce,
            client_first_bare,
            client_final_without_proof: String::new(),
            auth_message: String::new(),
            server_signature: Vec::new(),
        }
    }

    fn initial_message(&self) -> Vec<u8> {
        format!("y,,{}", self.client_first_bare).into_bytes()
    }

    fn client_final_message(&self) -> &[u8] {
        self.client_final_without_proof.as_bytes()
    }

    fn update(&mut self, server_first_message: &[u8]) -> Result<(), String> {
        let server_first = str::from_utf8(server_first_message)
            .map_err(|e| format!("invalid SCRAM message: {e}"))?;
        let parsed = parse_scram_fields(server_first)?;
        let server_nonce = parsed.get("r").ok_or_else(|| "SCRAM server nonce missing".to_string())?;
        if !server_nonce.starts_with(&self.client_nonce) {
            return Err("SCRAM server nonce mismatch".to_string());
        }
        let salt_b64 = parsed.get("s").ok_or_else(|| "SCRAM salt missing".to_string())?;
        let iterations = parsed
            .get("i")
            .ok_or_else(|| "SCRAM iteration count missing".to_string())?
            .parse::<u32>()
            .map_err(|e| format!("invalid SCRAM iteration count: {e}"))?;
        let salt = BASE64.decode(salt_b64.as_bytes()).map_err(|e| format!("invalid SCRAM salt: {e}"))?;
        let salted_password = hi(&self.password, &salt, iterations);

        let mut client_key_mac = Hmac::<Sha256>::new_from_slice(&salted_password).map_err(|e| e.to_string())?;
        client_key_mac.update(b"Client Key");
        let client_key = client_key_mac.finalize().into_bytes();

        let stored_key = Sha256::digest(client_key);
        let cbind_input = BASE64.encode(b"y,,");
        let client_final_without_proof = format!("c={cbind_input},r={server_nonce}");
        let auth_message = format!("{},{},{}", self.client_first_bare, server_first, client_final_without_proof);

        let mut client_signature_mac = Hmac::<Sha256>::new_from_slice(&stored_key).map_err(|e| e.to_string())?;
        client_signature_mac.update(auth_message.as_bytes());
        let client_signature = client_signature_mac.finalize().into_bytes();

        let mut client_proof = client_key.to_vec();
        for (proof, signature) in client_proof.iter_mut().zip(client_signature.iter()) {
            *proof ^= signature;
        }

        let mut server_key_mac = Hmac::<Sha256>::new_from_slice(&salted_password).map_err(|e| e.to_string())?;
        server_key_mac.update(b"Server Key");
        let server_key = server_key_mac.finalize().into_bytes();
        let mut server_signature_mac = Hmac::<Sha256>::new_from_slice(&server_key).map_err(|e| e.to_string())?;
        server_signature_mac.update(auth_message.as_bytes());

        self.server_signature = server_signature_mac.finalize().into_bytes().to_vec();
        self.auth_message = auth_message;
        self.client_final_without_proof = format!("{client_final_without_proof},p={}", BASE64.encode(client_proof));
        Ok(())
    }

    fn finish(&self, server_final_message: &[u8]) -> Result<(), String> {
        let server_final = str::from_utf8(server_final_message).map_err(|e| format!("invalid SCRAM final: {e}"))?;
        let parsed = parse_scram_fields(server_final)?;
        if let Some(error) = parsed.get("e") {
            return Err(format!("database SCRAM error: {error}"));
        }
        let signature_b64 = parsed.get("v").ok_or_else(|| "SCRAM final verifier missing".to_string())?;
        let signature = BASE64.decode(signature_b64.as_bytes()).map_err(|e| format!("invalid SCRAM verifier: {e}"))?;
        if signature != self.server_signature {
            return Err("SCRAM server signature mismatch".to_string());
        }
        Ok(())
    }
}

struct HostBridge;

impl HostBridge {
    fn log(level: i32, message: &str) {
        unsafe {
            let _ = host_log(level, message.as_ptr() as i32, message.len() as i32);
        }
    }

    fn progress(percent: i32, message: &str) {
        unsafe {
            let _ = host_progress(percent, message.as_ptr() as i32, message.len() as i32);
        }
    }

    fn call(method: &str, params: Value) -> Result<Value, String> {
        let req = json!({ "method": method, "params": params });
        let req_bytes = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
        let rc = unsafe { host_call(0, req_bytes.as_ptr() as i32, req_bytes.len() as i32) };
        if rc != 0 {
            return Err(Self::read_error());
        }
        Self::read_response()
    }

    fn call_typed<T: DeserializeOwned>(method: &str, params: Value) -> Result<T, String> {
        let value = Self::call(method, params)?;
        serde_json::from_value(value).map_err(|e| e.to_string())
    }

    fn read_response() -> Result<Value, String> {
        let len = unsafe { host_response_len() };
        if len < 0 {
            return Err("host_response_len returned negative length".to_string());
        }
        if len == 0 {
            return Ok(Value::Null);
        }
        let mut buf = vec![0u8; len as usize];
        let read = unsafe { host_response_read(buf.as_mut_ptr() as i32, len) };
        if read < 0 {
            return Err("host_response_read failed".to_string());
        }
        serde_json::from_slice(&buf[..read as usize]).map_err(|e| e.to_string())
    }

    fn read_error() -> String {
        let len = unsafe { host_last_error_len() };
        if len <= 0 {
            return "host call failed".to_string();
        }
        let mut buf = vec![0u8; len as usize];
        let read = unsafe { host_last_error_read(buf.as_mut_ptr() as i32, len) };
        if read <= 0 {
            return "host call failed".to_string();
        }
        String::from_utf8_lossy(&buf[..read as usize]).to_string()
    }

    fn list_tankoubon_archives(tankoubon_id: &str) -> Result<Vec<String>, String> {
        let response: TankoubonArchivesResponse =
            Self::call_typed("tankoubon.list_archives", json!({ "tankoubon_id": tankoubon_id }))?;
        Ok(response.archive_ids)
    }

    fn get_archive_metadata(archive_id: &str) -> Result<Value, String> {
        let response: ArchiveMetadataResponse =
            Self::call_typed("archive.get_metadata", json!({ "archive_id": archive_id }))?;
        let _ = response.archive_id;
        Ok(response.metadata)
    }

    fn export_cover_for_search(archive_id: &str) -> Result<CoverExportResponse, String> {
        // Lanlu host JsonReader reads bool/int fields via readValue<String>(), so pass string values.
        // Setting export_jpeg="false" skips external ffmpeg/ImageMagick transcoding completely (Rust decodes
        // JPEG/PNG/WebP/GIF/AVIF natively), and overwrite="false" reuses cached cover exports.
        Self::call_typed(
            "archive.export_cover_for_search",
            json!({
                "archive_id": archive_id,
                "overwrite": "false",
                "export_jpeg": "false",
            }),
        )
    }

    fn plugin_kv_get(key: &str) -> Result<Option<Value>, String> {
        let response = Self::call("plugin_kv.get", json!({ "key": key }))?;
        let found = response
            .get("found")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !found {
            return Ok(None);
        }
        Ok(response.get("value").cloned())
    }

    fn plugin_kv_set(key: &str, value: Value, ttl_seconds: u64) -> Result<bool, String> {
        let response = Self::call(
            "plugin_kv.set",
            json!({
                "key": key,
                "value": value,
                "ttl_seconds": ttl_seconds,
            }),
        )?;
        Ok(response
            .get("stored")
            .and_then(Value::as_bool)
            .unwrap_or(false))
    }

    fn plugin_kv_delete(key: &str) -> Result<bool, String> {
        let response = Self::call("plugin_kv.delete", json!({ "key": key }))?;
        Ok(response
            .get("deleted")
            .and_then(Value::as_bool)
            .unwrap_or(false))
    }

    fn select_index(
        title: &str,
        options: Vec<Value>,
        message: &str,
        default_index: i32,
        timeout_seconds: i32,
    ) -> Result<usize, String> {
        let response = Self::call(
            "ui.select",
            json!({
                "title": title,
                "message": message,
                "default_index": default_index,
                "timeout_seconds": timeout_seconds,
                "options": options,
            }),
        )
        .map_err(format_ui_select_error)?;
        let index = response
            .get("index")
            .and_then(Value::as_i64)
            .ok_or_else(|| "ui.select returned missing index（任务已停止）".to_string())?;
        usize::try_from(index)
            .map_err(|_| "ui.select returned invalid index（任务已停止）".to_string())
    }
}

fn format_ui_select_error(err: String) -> String {
    let trimmed = err.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("cancel") || lower.contains("abort") || trimmed.contains("取消") {
        return "用户已取消候选选择，任务已停止 / task cancelled by user".to_string();
    }
    if lower.contains("timeout") || lower.contains("timed out") || trimmed.contains("超时") {
        return "候选选择超时，任务已停止 / task cancelled by user (ui.select timeout)".to_string();
    }
    ensure_non_retryable_host_error(trimmed.to_string())
}

/// Lanlu 宿主的 TaskFailureClassifier 会将未匹配到已知非重试模式的错误归类为 "unknown"（可重试），
/// 并由 TaskRetryPolicy 触发最多 3 次退避自动重试（15s / 30s）。
/// EHDB 是本地离线数据库插件：用户取消候选卡、或本地检索首次失败时都不应再由宿主重跑整次搜索；
/// 仅在线拉取候选封面缩略图失败时在插件内部重试拉取封面。
/// 因此在返回给宿主的失败文案中附带 Lanlu 识别的非重试终止标记（"任务已停止"），立即终止本次搜索任务。
fn ensure_non_retryable_host_error(error: String) -> String {
    let trimmed = error.trim();
    if trimmed.is_empty() {
        return "本地数据库检索失败，任务已停止 / task cancelled by user".to_string();
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("task cancelled by user") || trimmed.contains("任务已停止") {
        return trimmed.to_string();
    }
    format!("{trimmed}（任务已停止）")
}

#[no_mangle]
pub extern "C" fn lanlu_plugin_alloc(size: i32) -> i32 {
    if size <= 0 { return 0; }
    let layout = Layout::from_size_align(size as usize, 8).unwrap();
    unsafe { alloc(layout) as i32 }
}

#[no_mangle]
pub extern "C" fn lanlu_plugin_free(ptr: i32, size: i32) {
    if ptr == 0 || size <= 0 { return; }
    let layout = Layout::from_size_align(size as usize, 8).unwrap();
    unsafe { dealloc(ptr as *mut u8, layout) }
}

#[no_mangle]
pub extern "C" fn lanlu_plugin_info() -> i32 {
    STATE.with(|state| {
        let mut state = state.borrow_mut();
        ensure_info_bytes(&mut state);
        state.info.as_ptr() as i32
    })
}

#[no_mangle]
pub extern "C" fn lanlu_plugin_info_len() -> i32 {
    STATE.with(|state| {
        let mut state = state.borrow_mut();
        ensure_info_bytes(&mut state);
        state.info.len() as i32
    })
}

#[no_mangle]
pub extern "C" fn lanlu_plugin_run(input_ptr: i32, input_len: i32) -> i32 {
    clear_runtime_buffers();
    let input_bytes = unsafe { read_guest_bytes(input_ptr, input_len) };
    let input = match serde_json::from_slice::<PluginInput>(input_bytes) {
        Ok(v) => v,
        Err(e) => return set_error_and_zero(format!("invalid plugin input: {e}")),
    };

    let payload = build_result_payload(input);
    let result = match serde_json::to_vec(&payload) {
        Ok(v) => v,
        Err(e) => return set_error_and_zero(format!("failed to encode result: {e}")),
    };

    STATE.with(|state| {
        let mut state = state.borrow_mut();
        state.result = result;
        state.result.as_ptr() as i32
    })
}

#[no_mangle]
pub extern "C" fn lanlu_plugin_result_len() -> i32 {
    STATE.with(|state| state.borrow().result.len() as i32)
}

#[no_mangle]
pub extern "C" fn lanlu_plugin_last_error() -> i32 {
    STATE.with(|state| state.borrow().error.as_ptr() as i32)
}

#[no_mangle]
pub extern "C" fn lanlu_plugin_last_error_len() -> i32 {
    STATE.with(|state| state.borrow().error.len() as i32)
}

fn plugin_info_json() -> Value {
    let runtime = if cfg!(all(target_arch = "wasm32", target_os = "wasi")) {
        "wasmedge"
    } else {
        "wamr"
    };
    let permissions = vec![
        "net=127.0.0.1",
        "net=localhost",
        "net=e-hentai.org",
        "net=exhentai.org",
        "net=ehgt.org",
        "net=s.exhentai.org",
        "metadata.read_input",
        "archive.get_metadata",
        "archive.export_cover_for_search",
        "tankoubon.list_archives",
        "ui.select",
        "log.write",
        "progress.report",
        "task_kv.read",
        "task_kv.write",
        "tcp.connect",
    ];

    json!({
        "name": "EHDB (Rust/WASM)",
        "type": "metadata",
        "namespace": "ehdb",
        "pre": ["ehlogin"],
        "author": "codex, Gemini, 沐沐沐白",
        "version": "0.1.3",
        "description": "基于离线 PostgreSQL 数据库的 EHDB 元数据插件（支持语言偏好匹配、本地更新时间感知与封面视觉相似度校验） / Rust/WASM port of EHDB with smart language targeting and cover visual similarity verification.",
        "parameters": [
            {
                "name": "connection_string",
                "type": "string",
                "desc": "【数据库连接串 / Connection string】PostgreSQL 数据库连接串，格式：postgresql://user:password@host:5432/ehdb?sslmode=disable"
            },
            {
                "name": "verify_cover_similarity",
                "type": "bool",
                "default_value": false,
                "desc": "【封面相似度识图拦截 / cover similarity check】按顺序对比前 N 个候选的缩略图与本地封面（仅标注分数与拦截误搜，不改变原标题权重排序）；若前 N 项全部低于阈值：手动刮削停留候选池界面供排查，批量刮削自动视为未搜到高置信结果"
            },
            {
                "name": "cover_similarity_threshold",
                "type": "string",
                "default_value": "60",
                "desc": "【封面相似度阈值(%) / Similarity threshold (%)】范围 10~95，仅判定相似度大于该阈值的候选为匹配"
            },
            {
                "name": "cover_similarity_max_candidates",
                "type": "string",
                "default_value": "1",
                "desc": "【封面相似度对比数量 / Max candidates to verify】范围 1~10，最多对比前 N 个候选；识别到相似度大于阈值的候选即停止对比"
            },
            {
                "name": "lanlu_api_token",
                "type": "string",
                "default_value": "",
                "desc": "【Lanlu API Token（可选，免解压直读缩略图）/ Lanlu API Token (optional)】Lanlu 的 /api/assets/{id} 接口受登录鉴权保护；填入 Lanlu 账户生成的 API Token 即可免解压直读封面缩略图，留空则自动回退提取压缩包封面"
            },
            {
                "name": "keep_local_title",
                "type": "bool",
                "default_value": false,
                "desc": "【保留本地压缩包原名 / Keep archive filename】保留本地原有标题，仅拉取标签、画师、发行时间等元数据"
            },
            {
                "name": "jpntitle",
                "type": "bool",
                "default_value": false,
                "desc": "【优先使用日文原名 / Japanese Title】开启：候选列表与覆盖标题使用日文原名；关闭：使用英文/罗马音标题"
            },
            {
                "name": "fetch_uploader_comment",
                "type": "bool",
                "default_value": false,
                "desc": "【拉取上传者评论摘要 / Fetch uploader comment as summary】选定画廊后再联网抓取上传者说明评论写入档案摘要"
            },
            {
                "name": "enablepanda",
                "type": "bool",
                "default_value": false,
                "desc": "【启用里站 ExHentai 评论回退 / Use ExHentai fallback】开启后，若表站无法获取上传者评论，将复用 ehlogin 登录凭据回退拉取里站画廊评论"
            },
            {
                "name": "enable_tls_cache",
                "type": "bool",
                "default_value": true,
                "desc": "【启用 TLS 证书校验缓存 / Enable TLS cert cache】默认开启；缓存已通过校验的站点证书指纹 6 小时，跳过重复证书链验签以加快连接速度，异常时自动回退完整校验"
            },
            {
                "name": "debug",
                "type": "bool",
                "default_value": false,
                "desc": "【调试日志 / Debug mode】开启后打印本子原名、检索解析摘要、封面逐项比对画廊与加载耗时等详细参数；关闭时仅输出是否有高置信结果等简要信息"
            }
        ],
        "permissions": permissions,
        "oneshot_arg": "画廊链接或 GID/Token (精准匹配使用 / Gallery URL or GID/Token)",
        "cooldown": 0,
        "runtime": runtime,
        "abi_version": 1
    })
}

#[cfg(not(target_arch = "wasm32"))]
fn resolve_socket_addr(host: &str, port: u16) -> Result<SocketAddr, String> {
    let mut addrs = format!("{host}:{port}").to_socket_addrs().map_err(io_err)?;
    addrs.next().ok_or_else(|| format!("failed to resolve host: {host}:{port}"))
}

fn build_result_payload(input: PluginInput) -> Value {
    match execute_plugin(input) {
        Ok(data) => json!({ "success": true, "data": data }),
        Err(error) => json!({ "success": false, "error": ensure_non_retryable_host_error(error) }),
    }
}

fn execute_plugin(input: PluginInput) -> Result<Value, String> {
    if !input.plugin_type.trim().eq_ignore_ascii_case("metadata") {
        return Err("ehdb-rs 仅支持元数据插件类型 / ehdb-rs only supports Metadata plugins".to_string());
    }

    let target_id = input.target_id.trim();
    if target_id.is_empty() {
        return Err("缺少目标档案 ID / Missing targetId".to_string());
    }

    set_debug_mode_enabled(read_bool_param_or(&input.params, "debug", false));
    let connection_string = read_string_param(&input.params, "connection_string")
        .ok_or_else(|| "请先在插件设置中填写数据库连接串 / Connection string is required".to_string())?;
    let config = parse_connection_string(&connection_string)?;
    let mut client = PgClient::connect(&config)?;
    DB_LAST_POSTED.with(|cell| {
        let mut cached = cell.borrow_mut();
        if cached.0 != connection_string {
            *cached = (connection_string.clone(), String::new());
        }
    });

    let keep_local_title = read_bool_param(&input.params, "keep_local_title");
    let jpntitle = read_bool_param_or(&input.params, "jpntitle", false);
    let fetch_uploader_comment = read_bool_param_or(&input.params, "fetch_uploader_comment", false);
    let enablepanda = read_bool_param_or(&input.params, "enablepanda", false);
    set_tls_cert_cache_enabled(read_bool_param_or(&input.params, "enable_tls_cache", true));
    let cover_verify = CoverVerifyConfig {
        enabled: read_bool_param_or(&input.params, "verify_cover_similarity", false),
        threshold_pct: read_string_param(&input.params, "cover_similarity_threshold")
            .and_then(|s| s.parse::<f32>().ok())
            .map(|v| v.clamp(10.0, 95.0))
            .unwrap_or(60.0),
        max_candidates: parse_cover_verify_max_candidates(
            read_string_param(&input.params, "cover_similarity_max_candidates").as_deref(),
        ),
        lanlu_api_token: read_string_param(&input.params, "lanlu_api_token")
            .map(|s| normalize_lanlu_api_token(&s))
            .unwrap_or_default(),
    };

    HostBridge::progress(10, "初始化数据库连接...");

    let target_type = normalized_target_type(&input.target_type, &input.params);
    let metadata = ensure_metadata_object(input.metadata);
    let result = if target_type == "tankoubon" || target_type == "tank" {
        HostBridge::progress(35, "处理合集成员...");
        run_collection_mode(&mut client, target_id, metadata, keep_local_title, jpntitle, fetch_uploader_comment, enablepanda, &cover_verify)?
    } else {
        HostBridge::progress(35, "开始搜索画廊...");
        run_archive_mode(
            &mut client,
            target_id,
            input.oneshot_param.trim(),
            metadata,
            keep_local_title,
            jpntitle,
            fetch_uploader_comment,
            enablepanda,
            &cover_verify,
        )?
    };
    HostBridge::progress(100, "元数据获取完成");
    Ok(result)
}

fn run_archive_mode(
    client: &mut PgClient,
    archive_id: &str,
    oneshot_param: &str,
    mut metadata: Map<String, Value>,
    keep_local_title: bool,
    jpntitle: bool,
    fetch_uploader_comment: bool,
    enablepanda: bool,
    cover_verify: &CoverVerifyConfig,
) -> Result<Value, String> {
    let orig_title = metadata_string(&metadata, "title");
    let cover_asset_id = extract_cover_asset_id(&metadata);
    let search_payload = build_search_payload(
        client,
        archive_id,
        cover_asset_id,
        orig_title.clone(),
        metadata_tags_to_csv(metadata.get("tags")),
        oneshot_param,
        jpntitle,
        fetch_uploader_comment,
        enablepanda,
        cover_verify,
    )?;

    if keep_local_title {
        metadata.remove("title");
    } else {
        let title_to_use = if !search_payload.title.is_empty() {
            search_payload.title
        } else {
            orig_title
        };
        if !title_to_use.is_empty() {
            metadata.insert("title".to_string(), Value::String(title_to_use));
        }
    }

    metadata.insert(
        "tags".to_string(),
        Value::Array(
            metadata_tags_from_csv(&search_payload.tags_csv)
                .into_iter()
                .map(Value::String)
                .collect(),
        ),
    );
    if !search_payload.release_at.is_empty() {
        metadata.insert(
            "release_at".to_string(),
            Value::String(search_payload.release_at),
        );
    }
    if !search_payload.updated_at.is_empty() {
        metadata.insert(
            "updated_at".to_string(),
            Value::String(search_payload.updated_at),
        );
    }
    if !search_payload.description.trim().is_empty() {
        metadata.insert(
            "description".to_string(),
            Value::String(search_payload.description),
        );
    }
    metadata.insert("children".to_string(), Value::Array(vec![]));
    metadata.remove("archive");
    metadata.remove("archive_id");
    Ok(Value::Object(metadata))
}

fn run_collection_mode(
    client: &mut PgClient,
    tankoubon_id: &str,
    mut root_metadata: Map<String, Value>,
    keep_local_title: bool,
    jpntitle: bool,
    fetch_uploader_comment: bool,
    enablepanda: bool,
    cover_verify: &CoverVerifyConfig,
) -> Result<Value, String> {
    let archive_ids = HostBridge::list_tankoubon_archives(tankoubon_id)?
        .into_iter()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .collect::<Vec<_>>();
    if archive_ids.is_empty() {
        return Err(format!("合集 {tankoubon_id} 中未找到成员档案 / No member archives found in collection {tankoubon_id}"));
    }

    let mut children = Vec::<Value>::with_capacity(archive_ids.len());
    for (index, archive_id) in archive_ids.iter().enumerate() {
        let percent = 10 + (((index + 1) * 80) / archive_ids.len()) as i32;
        HostBridge::progress(
            percent.min(95),
            &format!("处理合集成员 {}/{}", index + 1, archive_ids.len()),
        );

        let archive_metadata = ensure_metadata_object(HostBridge::get_archive_metadata(archive_id)?);
        let orig_title = metadata_string(&archive_metadata, "title");
        let cover_asset_id = extract_cover_asset_id(&archive_metadata);
        let search_payload = build_search_payload(
            client,
            archive_id,
            cover_asset_id,
            orig_title.clone(),
            metadata_tags_to_csv(archive_metadata.get("tags")),
            "",
            jpntitle,
            fetch_uploader_comment,
            enablepanda,
            cover_verify,
        )?;

        let mut patch = Map::<String, Value>::new();
        if !keep_local_title {
            let final_title = if !search_payload.title.is_empty() {
                search_payload.title
            } else {
                orig_title
            };
            if !final_title.is_empty() {
                patch.insert("title".to_string(), Value::String(final_title));
            }
        }

        patch.insert("type".to_string(), Value::from(0));
        let desc = if !search_payload.description.trim().is_empty() {
            search_payload.description.clone()
        } else {
            metadata_string(&archive_metadata, "description")
        };
        patch.insert("description".to_string(), Value::String(desc));
        patch.insert(
            "tags".to_string(),
            Value::Array(
                metadata_tags_from_csv(&search_payload.tags_csv)
                    .into_iter()
                    .map(Value::String)
                    .collect(),
            ),
        );
        if !search_payload.release_at.is_empty() {
            patch.insert("release_at".to_string(), Value::String(search_payload.release_at));
        }
        if !search_payload.updated_at.is_empty() {
            patch.insert("updated_at".to_string(), Value::String(search_payload.updated_at));
        }
        patch.insert(
            "assets".to_string(),
            archive_metadata.get("assets").cloned().unwrap_or_else(|| Value::Array(vec![])),
        );
        patch.insert("volume_no".to_string(), Value::from((index + 1) as i64));
        patch.insert("entity_id".to_string(), Value::String(archive_id.clone()));
        patch.insert(
            "locator".to_string(),
            json!({
                "entity_type": "archive",
                "entity_id": archive_id,
                "volume_no": (index + 1) as i64,
            }),
        );
        children.push(Value::Object(patch));
    }

    root_metadata.insert("children".to_string(), Value::Array(children));
    root_metadata.remove("archive");
    root_metadata.remove("archive_id");
    Ok(Value::Object(root_metadata))
}

static RE_HTML_ENTITY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"&(#[xX][0-9a-fA-F]+|#\d+|[a-zA-Z]+);").unwrap()
});

const TLS_CERT_CACHE_TTL_SECS: u64 = 6 * 3600;
const TLS_CERT_CACHE_KEY_PREFIX: &str = "tls_cert_cache:";

static TLS_CERT_CACHE_ENABLED: AtomicBool = AtomicBool::new(true);
static DEBUG_MODE_ENABLED: AtomicBool = AtomicBool::new(false);
static LAST_TLS_CERT_CACHE_STATUS: LazyLock<Mutex<&'static str>> =
    LazyLock::new(|| Mutex::new("off"));
static TLS_CERT_MEM_CACHE: LazyLock<Mutex<HashMap<String, (String, u64)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn set_tls_cert_cache_enabled(enabled: bool) {
    TLS_CERT_CACHE_ENABLED.store(enabled, AtomicOrdering::Relaxed);
}

fn is_tls_cert_cache_enabled() -> bool {
    TLS_CERT_CACHE_ENABLED.load(AtomicOrdering::Relaxed)
}

fn set_debug_mode_enabled(enabled: bool) {
    DEBUG_MODE_ENABLED.store(enabled, AtomicOrdering::Relaxed);
}

fn is_debug_mode_enabled() -> bool {
    DEBUG_MODE_ENABLED.load(AtomicOrdering::Relaxed)
}

fn set_last_tls_cert_cache_status(status: &'static str) {
    if let Ok(mut guard) = LAST_TLS_CERT_CACHE_STATUS.lock() {
        *guard = status;
    }
}

fn take_last_tls_cert_cache_status() -> &'static str {
    if let Ok(mut guard) = LAST_TLS_CERT_CACHE_STATUS.lock() {
        let val = *guard;
        *guard = "off";
        return val;
    }
    "off"
}

fn tls_cert_cache_key(host: &str) -> String {
    format!("{}{}", TLS_CERT_CACHE_KEY_PREFIX, host.trim().to_ascii_lowercase())
}

fn evict_tls_cert_cache_host(host: &str) {
    let norm = host.trim().to_ascii_lowercase();
    if let Ok(mut mem) = TLS_CERT_MEM_CACHE.lock() {
        mem.remove(&norm);
    }
    let _ = HostBridge::plugin_kv_delete(&tls_cert_cache_key(&norm));
}

fn compute_cert_chain_fingerprint(
    host: &str,
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(host.as_bytes());
    hasher.update(b"\0");
    hasher.update((end_entity.as_ref().len() as u32).to_be_bytes());
    hasher.update(end_entity.as_ref());
    for cert in intermediates {
        hasher.update((cert.as_ref().len() as u32).to_be_bytes());
        hasher.update(cert.as_ref());
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn lookup_cached_cert_fingerprint(host: &str, now_secs: u64) -> Option<String> {
    if let Ok(mem) = TLS_CERT_MEM_CACHE.lock() {
        if let Some((fp, exp)) = mem.get(host) {
            if now_secs <= *exp {
                return Some(fp.clone());
            }
        }
    }
    let kv_val = HostBridge::plugin_kv_get(&tls_cert_cache_key(host)).ok().flatten()?;
    let fp = kv_val.get("chain_sha256")?.as_str()?.trim().to_string();
    let exp = kv_val.get("expires_at")?.as_u64()?;
    if fp.len() != 64 || now_secs > exp {
        return None;
    }
    if let Ok(mut mem) = TLS_CERT_MEM_CACHE.lock() {
        mem.insert(host.to_string(), (fp.clone(), exp));
    }
    Some(fp)
}

fn store_cached_cert_fingerprint(host: &str, fingerprint: &str, now_secs: u64) {
    let expires_at = now_secs.saturating_add(TLS_CERT_CACHE_TTL_SECS);
    if let Ok(mut mem) = TLS_CERT_MEM_CACHE.lock() {
        mem.insert(host.to_string(), (fingerprint.to_string(), expires_at));
    }
    let _ = HostBridge::plugin_kv_set(
        &tls_cert_cache_key(host),
        json!({
            "chain_sha256": fingerprint,
            "verified_at": now_secs,
            "expires_at": expires_at,
        }),
        TLS_CERT_CACHE_TTL_SECS,
    );
}

#[derive(Debug)]
struct CachedWebPkiCertVerifier {
    algs: WebPkiSupportedAlgorithms,
    inner: OnceLock<Arc<WebPkiServerVerifier>>,
}

impl CachedWebPkiCertVerifier {
    fn new() -> Self {
        let provider = rustls::crypto::ring::default_provider();
        Self {
            algs: provider.signature_verification_algorithms,
            inner: OnceLock::new(),
        }
    }

    fn get_or_init_inner(&self) -> Result<&Arc<WebPkiServerVerifier>, RustlsError> {
        if let Some(v) = self.inner.get() {
            return Ok(v);
        }
        let mut roots = RootCertStore::empty();
        roots.extend(TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|e| RustlsError::General(format!("failed to build WebPkiServerVerifier: {e}")))?;
        let _ = self.inner.set(verifier);
        self.inner
            .get()
            .ok_or_else(|| RustlsError::General("WebPkiServerVerifier unavailable".to_string()))
    }
}

impl ServerCertVerifier for CachedWebPkiCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let host = server_name.to_str().to_ascii_lowercase();
        let enabled = is_tls_cert_cache_enabled();
        let now_secs = now.as_secs();
        let fingerprint = if enabled {
            let fp = compute_cert_chain_fingerprint(&host, end_entity, intermediates);
            if let Some(cached_fp) = lookup_cached_cert_fingerprint(&host, now_secs) {
                if cached_fp == fp {
                    set_last_tls_cert_cache_status("hit");
                    return Ok(ServerCertVerified::assertion());
                }
            }
            Some(fp)
        } else {
            None
        };

        let inner = self.get_or_init_inner()?;
        let verified =
            inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?;
        if let Some(fp) = fingerprint {
            store_cached_cert_fingerprint(&host, &fp, now_secs);
            set_last_tls_cert_cache_status("miss");
        } else {
            set_last_tls_cert_cache_status("off");
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

static TLS_CLIENT_CONFIG: LazyLock<Arc<ClientConfig>> = LazyLock::new(|| {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("default TLS protocol versions should be valid")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CachedWebPkiCertVerifier::new()))
        .with_no_client_auth();
    // 禁用跨连接 TLS 会话票据复用（Session Ticket），避免部分代理节点在连续握手时触发 UnexpectedEof；
    // 跨任务加速通过上方 CachedWebPkiCertVerifier 持久化已验签的证书链指纹实现。
    config.resumption = rustls::client::Resumption::disabled();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
});

fn html_unescape(text: &str) -> String {
    if !text.contains('&') {
        return text.to_string();
    }
    RE_HTML_ENTITY.replace_all(text, |caps: &regex::Captures| {
        let ent = &caps[1];
        if let Some(hex) = ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X")) {
            if let Ok(cp) = u32::from_str_radix(hex, 16) {
                if let Some(ch) = char::from_u32(cp) {
                    return ch.to_string();
                }
            }
        } else if let Some(dec) = ent.strip_prefix('#') {
            if let Ok(cp) = dec.parse::<u32>() {
                if let Some(ch) = char::from_u32(cp) {
                    return ch.to_string();
                }
            }
        } else {
            match ent.to_ascii_lowercase().as_str() {
                "amp" => return "&".to_string(),
                "lt" => return "<".to_string(),
                "gt" => return ">".to_string(),
                "quot" => return "\"".to_string(),
                "apos" => return "'".to_string(),
                "nbsp" => return " ".to_string(),
                "hellip" => return "…".to_string(),
                "ndash" => return "–".to_string(),
                "mdash" => return "—".to_string(),
                "laquo" => return "«".to_string(),
                "raquo" => return "»".to_string(),
                "ldquo" => return "“".to_string(),
                "rdquo" => return "”".to_string(),
                "lsquo" => return "‘".to_string(),
                "rsquo" => return "’".to_string(),
                "copy" => return "©".to_string(),
                "reg" => return "®".to_string(),
                "deg" => return "°".to_string(),
                "times" => return "×".to_string(),
                "divide" => return "÷".to_string(),
                _ => {}
            }
        }
        caps[0].to_string()
    })
    .to_string()
}

const USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36";
const DEFAULT_TIMEOUT_MS: i32 = 12_000;
const COMMENT_TIMEOUT_MS: i32 = 8_000;
const MAX_REDIRECTS: usize = 5;
const MAX_HTTP_HEADER_BYTES: usize = 256 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 64 * 1024 * 1024;
const COMMENT_RETRY_DELAYS: &[Duration] = &[Duration::from_secs(2)];

#[derive(Clone, Debug, Deserialize, Serialize)]
struct LoginCookie {
    name: String,
    value: String,
    domain: String,
    path: String,
}

#[derive(Clone, Copy, Debug, Default)]
struct HttpTiming {
    tcp_proxy_ms: u64,
    tls_ms: u64,
    io_ms: u64,
    cert_cache: &'static str,
}

#[derive(Debug)]
struct RawHttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    final_url: String,
    reused_conn: bool,
    timing: HttpTiming,
}

#[derive(Default)]
struct HttpKeepAlivePool {
    connections: HashMap<(String, String, u16), HttpStream>,
}

impl HttpKeepAlivePool {
    fn take(&mut self, scheme: &str, host: &str, port: u16) -> Option<HttpStream> {
        self.connections
            .remove(&(scheme.to_string(), host.to_string(), port))
    }

    fn put(&mut self, scheme: &str, host: &str, port: u16, stream: HttpStream) {
        self.connections
            .insert((scheme.to_string(), host.to_string(), port), stream);
    }
}

enum HttpStream {
    Plain(HostTcpStream),
    Tls(Box<StreamOwned<ClientConnection, HostTcpStream>>),
}

impl Read for HttpStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            HttpStream::Plain(s) => s.read(buf),
            HttpStream::Tls(s) => s.read(buf),
        }
    }
}

impl Write for HttpStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            HttpStream::Plain(s) => s.write(buf),
            HttpStream::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            HttpStream::Plain(s) => s.flush(),
            HttpStream::Tls(s) => s.flush(),
        }
    }
}

fn connect_http_stream_with_timeout(
    scheme: &str,
    host: &str,
    port: u16,
    timeout_ms: i32,
) -> Result<(HttpStream, u64, u64, &'static str), String> {
    let _ = DEFAULT_TIMEOUT_MS;
    let t_tcp = Instant::now();
    let tcp = if scheme.eq_ignore_ascii_case("https") {
        if let Some(proxy) = resolve_proxy_for_scheme(scheme) {
            let mut proxy_stream =
                HostTcpStream::connect(&proxy.host, proxy.port, timeout_ms)?;
            let auth = proxy
                .username
                .as_deref()
                .zip(proxy.password.as_deref());
            establish_proxy_connect_tunnel(&mut proxy_stream, host, port, auth)?;
            proxy_stream
        } else {
            HostTcpStream::connect(host, port, timeout_ms)?
        }
    } else {
        HostTcpStream::connect(host, port, timeout_ms)?
    };
    let tcp_proxy_ms = t_tcp.elapsed().as_millis() as u64;
    if scheme.eq_ignore_ascii_case("https") {
        set_last_tls_cert_cache_status("off");
        let t_tls = Instant::now();
        let server_name =
            ServerName::try_from(host.to_string()).map_err(|_| format!("invalid dns name: {host}"))?;
        let conn = ClientConnection::new(Arc::clone(&TLS_CLIENT_CONFIG), server_name)
            .map_err(|e| e.to_string())?;
        let mut tls_stream = Box::new(StreamOwned::new(conn, tcp));
        while tls_stream.conn.is_handshaking() {
            match tls_stream.conn.complete_io(&mut tls_stream.sock) {
                Ok((rd, wr)) => {
                    if rd == 0 && wr == 0 && tls_stream.conn.is_handshaking() {
                        if take_last_tls_cert_cache_status() == "hit" {
                            evict_tls_cert_cache_host(host);
                        }
                        return Err(format!(
                            "TLS handshake with {host}:{port} failed: unexpected EOF"
                        ));
                    }
                }
                Err(e) => {
                    if take_last_tls_cert_cache_status() == "hit" {
                        evict_tls_cert_cache_host(host);
                    }
                    return Err(format!("TLS handshake with {host}:{port} failed: {e}"));
                }
            }
        }
        let tls_ms = t_tls.elapsed().as_millis() as u64;
        let cert_cache = take_last_tls_cert_cache_status();
        Ok((HttpStream::Tls(tls_stream), tcp_proxy_ms, tls_ms, cert_cache))
    } else if scheme.eq_ignore_ascii_case("http") {
        Ok((HttpStream::Plain(tcp), tcp_proxy_ms, 0, ""))
    } else {
        Err(format!("unsupported URL scheme: {scheme}"))
    }
}

fn resolve_proxy_for_scheme(scheme: &str) -> Option<ProxyEndpoint> {
    let keys: &[&str] = if scheme.eq_ignore_ascii_case("https") {
        &["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
    } else {
        &["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]
    };
    for key in keys {
        if let Ok(raw) = std::env::var(key) {
            if let Some(parsed) = parse_proxy_endpoint(&raw) {
                return Some(parsed);
            }
        }
    }
    None
}

struct ProxyEndpoint {
    host: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
}

fn parse_proxy_endpoint(raw: &str) -> Option<ProxyEndpoint> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };
    let parsed = Url::parse(&normalized).ok()?;
    let host = parsed.host_str()?.to_string();
    let port = parsed.port_or_known_default().unwrap_or(8080);
    let username = if parsed.username().is_empty() {
        None
    } else {
        Some(parsed.username().to_string())
    };
    let password = parsed.password().map(|s| s.to_string());
    Some(ProxyEndpoint {
        host,
        port,
        username,
        password,
    })
}

fn establish_proxy_connect_tunnel(
    stream: &mut HostTcpStream,
    target_host: &str,
    target_port: u16,
    proxy_auth: Option<(&str, &str)>,
) -> Result<(), String> {
    let auth_header = if let Some((user, pass)) = proxy_auth {
        let creds = format!("{user}:{pass}");
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(creds.as_bytes());
        format!("Proxy-Authorization: Basic {encoded}\r\n")
    } else {
        String::new()
    };
    let req = format!(
        "CONNECT {target_host}:{target_port} HTTP/1.1\r\n\
         Host: {target_host}:{target_port}\r\n\
         {auth_header}Proxy-Connection: Keep-Alive\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|e| e.to_string())?;

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("proxy closed before CONNECT response".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 64 * 1024 {
            return Err("proxy CONNECT response too large".to_string());
        }
    };
    let (status, _) = parse_response_headers(&buf[..header_end])?;
    if !(200..300).contains(&status) {
        return Err(format!("proxy CONNECT failed: HTTP {status}"));
    }
    Ok(())
}

fn request_path(url: &Url) -> String {
    let mut path = url.path().to_string();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(q) = url.query() {
        path.push('?');
        path.push_str(q);
    }
    path
}

fn header_indicates_connection_close(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("Connection")
            && v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
    })
}

fn response_framing_allows_keep_alive(
    http_ver: &str,
    status: u16,
    headers: &[(String, String)],
    exact_content_length_read: bool,
) -> bool {
    if !http_ver.eq_ignore_ascii_case("HTTP/1.1") {
        return false;
    }
    if header_indicates_connection_close(headers) {
        return false;
    }
    if is_chunked(headers) {
        return false;
    }
    if status == 204 || status == 304 {
        return true;
    }
    exact_content_length_read
}

fn read_http_response_with_keep_alive(
    stream: &mut HttpStream,
) -> Result<(RawHttpResponse, bool), String> {
    let mut buf = Vec::with_capacity(16 * 1024);
    let mut chunk = [0u8; 16 * 1024];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        let n = read_stream_chunk(stream, &mut chunk, false)?;
        if n == 0 {
            return Err("connection closed before response headers".to_string());
        }
        if buf.len() + n > MAX_HTTP_HEADER_BYTES {
            return Err("HTTP response headers too large".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let header_bytes = &buf[..header_end];
    let pending = buf[header_end + 4..].to_vec();
    let (http_ver, status, headers) = parse_response_headers_with_version(header_bytes)?;
    let (body, exact_content_length_read) = if status == 204 || status == 304 {
        (Vec::new(), pending.is_empty())
    } else {
        read_response_body_with_framing(stream, &headers, pending)?
    };
    let can_keep_alive =
        response_framing_allows_keep_alive(&http_ver, status, &headers, exact_content_length_read);
    Ok((
        RawHttpResponse {
            status,
            headers,
            body,
            final_url: String::new(),
            reused_conn: false,
            timing: HttpTiming::default(),
        },
        can_keep_alive,
    ))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|v| v == b"\r\n\r\n")
}

fn parse_response_headers(raw: &[u8]) -> Result<(u16, Vec<(String, String)>), String> {
    let (_http_ver, status, headers) = parse_response_headers_with_version(raw)?;
    Ok((status, headers))
}

fn parse_response_headers_with_version(
    raw: &[u8],
) -> Result<(String, u16, Vec<(String, String)>), String> {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "missing response status line".to_string())?;
    let mut parts = status_line.split_whitespace();
    let http_ver = parts
        .next()
        .ok_or_else(|| "invalid response status line".to_string())?
        .to_string();
    let status = parts
        .next()
        .and_then(|v| v.parse::<u16>().ok())
        .ok_or_else(|| format!("invalid HTTP status: {status_line}"))?;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Ok((http_ver, status, headers))
}

fn read_response_body_with_framing(
    stream: &mut HttpStream,
    headers: &[(String, String)],
    pending: Vec<u8>,
) -> Result<(Vec<u8>, bool), String> {
    if is_chunked(headers) {
        return Ok((read_chunked_response_body(stream, pending)?, false));
    }

    if let Some(v) = header_value(headers, "Content-Length") {
        if let Ok(total) = v.parse::<usize>() {
            if total > MAX_HTTP_BODY_BYTES {
                return Err(format!("HTTP body too large: {} bytes", total));
            }
            let exact_prefix = pending.len() <= total;
            let mut out = Vec::with_capacity(total);
            let take = pending.len().min(total);
            out.extend_from_slice(&pending[..take]);
            let mut remaining = total - take;
            while remaining > 0 {
                let mut buf = vec![0u8; remaining.min(16 * 1024)];
                let n = read_stream_chunk(stream, &mut buf, true)?;
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
                remaining -= n;
            }
            let exact_read = exact_prefix && remaining == 0 && out.len() == total;
            return Ok((out, exact_read));
        }
    }

    let mut out = Vec::with_capacity(pending.len().max(1024));
    if pending.len() > MAX_HTTP_BODY_BYTES {
        return Err("HTTP body too large".to_string());
    }
    out.extend_from_slice(&pending);
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = read_stream_chunk(stream, &mut buf, true)?;
        if n == 0 {
            break;
        }
        if out.len() + n > MAX_HTTP_BODY_BYTES {
            return Err("HTTP body too large".to_string());
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok((out, false))
}

fn read_stream_chunk(stream: &mut HttpStream, buf: &mut [u8], allow_tls_eof: bool) -> Result<usize, String> {
    match stream.read(buf) {
        Ok(n) => Ok(n),
        Err(e) => {
            if allow_tls_eof && is_tls_close_notify_eof(&e) {
                return Ok(0);
            }
            Err(e.to_string())
        }
    }
}

fn is_tls_close_notify_eof(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::UnexpectedEof {
        return true;
    }
    err.to_string()
        .to_ascii_lowercase()
        .contains("peer closed connection without sending tls close_notify")
}

fn read_chunked_response_body(stream: &mut HttpStream, mut pending: Vec<u8>) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 16 * 1024];

    loop {
        let line = loop {
            if let Some(line) = extract_line_crlf(&mut pending) {
                break line;
            }
            let n = read_stream_chunk(stream, &mut buf, true)?;
            if n == 0 {
                if pending.is_empty() {
                    return Ok(out);
                }
                let tail = String::from_utf8_lossy(&pending).to_string();
                pending.clear();
                break tail;
            }
            if pending.len() + n > MAX_HTTP_BODY_BYTES {
                return Err("chunked HTTP body too large".to_string());
            }
            pending.extend_from_slice(&buf[..n]);
        };

        let size_hex = line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() {
            continue;
        }
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("invalid chunk size: {size_hex}"))?;
        if size == 0 {
            // Stop immediately upon receiving terminating 0-length chunk so keep-alive servers do not stall.
            return Ok(out);
        }
        if out.len() + size > MAX_HTTP_BODY_BYTES {
            return Err("chunked HTTP body too large".to_string());
        }

        // Ensure we have `size` bytes + trailing CRLF (2 bytes)
        let needed = size + 2;
        while pending.len() < needed {
            let n = read_stream_chunk(stream, &mut buf, true)?;
            if n == 0 {
                break;
            }
            if out.len() + pending.len() + n > MAX_HTTP_BODY_BYTES {
                return Err("chunked HTTP body too large".to_string());
            }
            pending.extend_from_slice(&buf[..n]);
        }

        if pending.len() < size {
            return Err("invalid chunked body: truncated chunk".to_string());
        }
        out.extend_from_slice(&pending[..size]);
        pending.drain(..size);
        if pending.len() >= 2 && &pending[..2] == b"\r\n" {
            pending.drain(..2);
        }
    }
}

fn extract_line_crlf(pending: &mut Vec<u8>) -> Option<String> {
    if let Some(pos) = pending.windows(2).position(|v| v == b"\r\n") {
        let line = String::from_utf8_lossy(&pending[..pos]).to_string();
        pending.drain(..pos + 2);
        Some(line)
    } else {
        None
    }
}

fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn is_chunked(headers: &[(String, String)]) -> bool {
    header_value(headers, "Transfer-Encoding")
        .map(|v| {
            v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("chunked"))
        })
        .unwrap_or(false)
}

fn build_cookie_header(url: &str, cookies: &[LoginCookie]) -> String {
    let host = Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|v| v.to_ascii_lowercase()))
        .unwrap_or_default();
    let mut pairs = Vec::new();
    for c in cookies {
        let name = c.name.trim();
        let value = c.value.trim();
        if name.is_empty() {
            continue;
        }
        let domain = c.domain.trim().trim_start_matches('.').to_ascii_lowercase();
        if !domain.is_empty() && !host.is_empty() && host != domain && !host.ends_with(&format!(".{domain}")) {
            continue;
        }
        pairs.push(format!("{name}={value}"));
    }
    pairs.join("; ")
}

fn load_eh_login_cookies() -> Vec<LoginCookie> {
    let mut cookies = vec![
        LoginCookie { name: "nw".to_string(), value: "1".to_string(), domain: "e-hentai.org".to_string(), path: "/".to_string() },
        LoginCookie { name: "nw".to_string(), value: "1".to_string(), domain: "exhentai.org".to_string(), path: "/".to_string() },
    ];
    if let Ok(resp) = HostBridge::call("task_kv.get", json!({ "key": "__lanlu.phase.ehlogin.data" })) {
        if resp.get("found").and_then(Value::as_bool).unwrap_or(false) {
            if let Some(val) = resp.get("value") {
                for key in ["ipb_member_id", "ipb_pass_hash", "igneous", "star", "hath_perks", "sk"] {
                    if let Some(s) = val.get(key).and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
                        for domain in ["e-hentai.org", "exhentai.org"] {
                            cookies.push(LoginCookie {
                                name: key.to_string(),
                                value: s.trim().to_string(),
                                domain: domain.to_string(),
                                path: "/".to_string(),
                            });
                        }
                    }
                }
            }
        }
    }
    cookies
}

fn build_http_request_bytes(
    method: &str,
    parsed: &Url,
    url: &str,
    scheme: &str,
    host: &str,
    port: u16,
    body: Option<&[u8]>,
    referer: Option<&str>,
    cookies: &[LoginCookie],
    extra_headers: &[(String, String)],
    keep_alive: bool,
) -> Vec<u8> {
    let mut req = Vec::with_capacity(1024 + body.map(|v| v.len()).unwrap_or(0));
    let path = request_path(parsed);

    req.extend_from_slice(format!("{method} {path} HTTP/1.1\r\n").as_bytes());
    if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
        req.extend_from_slice(format!("Host: {host}\r\n").as_bytes());
    } else {
        req.extend_from_slice(format!("Host: {host}:{port}\r\n").as_bytes());
    }
    req.extend_from_slice(format!("User-Agent: {USER_AGENT}\r\n").as_bytes());
    let has_accept = extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("Accept"));
    if !has_accept {
        req.extend_from_slice(
            b"Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n",
        );
    }
    req.extend_from_slice(b"Accept-Encoding: identity\r\n");
    if keep_alive {
        req.extend_from_slice(b"Connection: keep-alive\r\n");
    } else {
        req.extend_from_slice(b"Connection: close\r\n");
    }
    if let Some(v) = referer {
        req.extend_from_slice(format!("Referer: {v}\r\n").as_bytes());
    }

    let has_content_type = extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("Content-Type"));
    for (k, v) in extra_headers {
        req.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }

    let cookie_header = build_cookie_header(url, cookies);
    if !cookie_header.is_empty() {
        req.extend_from_slice(format!("Cookie: {cookie_header}\r\n").as_bytes());
    }
    if method.eq_ignore_ascii_case("POST") && !has_content_type {
        req.extend_from_slice(b"Content-Type: application/x-www-form-urlencoded\r\n");
    }
    if let Some(v) = body {
        req.extend_from_slice(format!("Content-Length: {}\r\n", v.len()).as_bytes());
    } else if method.eq_ignore_ascii_case("POST") {
        req.extend_from_slice(b"Content-Length: 0\r\n");
    }
    req.extend_from_slice(b"\r\n");
    req
}

fn send_http_request_on_stream(
    stream: &mut HttpStream,
    host: &str,
    port: u16,
    req: &[u8],
    body: Option<&[u8]>,
) -> Result<(RawHttpResponse, bool), String> {
    stream
        .write_all(req)
        .map_err(|e| format!("TLS/write to {host}:{port} failed: {e}"))?;
    if let Some(v) = body {
        if !v.is_empty() {
            stream
                .write_all(v)
                .map_err(|e| format!("body write to {host}:{port} failed: {e}"))?;
        }
    }
    stream
        .flush()
        .map_err(|e| format!("flush to {host}:{port} failed: {e}"))?;
    read_http_response_with_keep_alive(stream)
        .map_err(|e| format!("read response from {host}:{port} failed: {e}"))
}

fn http_request_once_with_pool(
    method: &str,
    url: &str,
    body: Option<&[u8]>,
    referer: Option<&str>,
    cookies: &[LoginCookie],
    extra_headers: &[(String, String)],
    timeout_ms: i32,
    mut pool: Option<&mut HttpKeepAlivePool>,
) -> Result<RawHttpResponse, String> {
    let parsed = Url::parse(url).map_err(|e| e.to_string())?;
    let host = parsed
        .host_str()
        .ok_or_else(|| format!("missing host in URL: {url}"))?
        .to_string();
    let scheme = parsed.scheme().to_ascii_lowercase();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| format!("missing port for URL: {url}"))?;
    let want_keep_alive = pool.is_some();
    let req = build_http_request_bytes(
        method,
        &parsed,
        url,
        &scheme,
        &host,
        port,
        body,
        referer,
        cookies,
        extra_headers,
        want_keep_alive,
    );

    if let Some(p) = pool.as_deref_mut() {
        if let Some(mut pooled_stream) = p.take(&scheme, &host, port) {
            let t_io = Instant::now();
            if let Ok((mut resp, can_keep_alive)) =
                send_http_request_on_stream(&mut pooled_stream, &host, port, &req, body)
            {
                let io_ms = t_io.elapsed().as_millis() as u64;
                if can_keep_alive {
                    p.put(&scheme, &host, port, pooled_stream);
                }
                resp.final_url = url.to_string();
                resp.reused_conn = true;
                resp.timing = HttpTiming {
                    tcp_proxy_ms: 0,
                    tls_ms: 0,
                    io_ms,
                    cert_cache: "",
                };
                return Ok(resp);
            }
            // Stale keep-alive socket closed by peer; fall through and open a fresh connection.
        }
    }

    let (mut stream, tcp_proxy_ms, tls_ms, cert_cache) =
        connect_http_stream_with_timeout(&scheme, &host, port, timeout_ms)?;
    let t_io = Instant::now();
    let (mut resp, can_keep_alive) =
        send_http_request_on_stream(&mut stream, &host, port, &req, body)?;
    let io_ms = t_io.elapsed().as_millis() as u64;
    if can_keep_alive {
        if let Some(p) = pool {
            p.put(&scheme, &host, port, stream);
        }
    }
    resp.final_url = url.to_string();
    resp.reused_conn = false;
    resp.timing = HttpTiming {
        tcp_proxy_ms,
        tls_ms,
        io_ms,
        cert_cache,
    };
    Ok(resp)
}

fn http_request_bytes_follow_redirects_internal(
    method: &str,
    url: &str,
    body: Option<&[u8]>,
    referer: Option<&str>,
    cookies: &[LoginCookie],
    extra_headers: &[(String, String)],
    timeout_ms: i32,
    mut pool: Option<&mut HttpKeepAlivePool>,
) -> Result<RawHttpResponse, String> {
    let mut current_method = method.to_ascii_uppercase();
    let mut current_url = url.to_string();
    let mut current_body = body.map(|v| v.to_vec());

    for _ in 0..=MAX_REDIRECTS {
        let resp = http_request_once_with_pool(
            &current_method,
            &current_url,
            current_body.as_deref(),
            referer,
            cookies,
            extra_headers,
            timeout_ms,
            pool.as_deref_mut(),
        )?;
        if !is_redirect_status(resp.status) {
            return Ok(resp);
        }
        let Some(location) = header_value(&resp.headers, "Location") else {
            return Ok(resp);
        };
        let base = Url::parse(&current_url).map_err(|e| e.to_string())?;
        let resolved = base.join(location).map_err(|e| e.to_string())?;
        if resp.status == 303 || ((resp.status == 301 || resp.status == 302) && current_method == "POST")
        {
            current_method = "GET".to_string();
            current_body = None;
        }
        current_url = resolved.to_string();
    }
    Err(format!("too many redirects while requesting {url}"))
}

fn is_transient_network_error(status: u16, body: &[u8]) -> bool {
    if status == 429 || status == 500 || status == 502 || status == 504 {
        return true;
    }
    if status == 503 {
        let lower = String::from_utf8_lossy(body).to_ascii_lowercase();
        let is_ip_ban = lower.contains("ip address has been temporarily banned")
            || lower.contains("ip address has been permanently banned")
            || lower.contains("your ip address has been")
            || lower.contains("this ip address has been")
            || lower.contains("banned due to an excessive");
        if !is_ip_ban {
            return true;
        }
    }
    false
}

fn is_non_retryable_network_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("invalid peer certificate")
        || lower.contains("unknownissuer")
        || lower.contains("certificate")
        || lower.contains("invalid dns name")
        || lower.contains("unsupported url scheme")
        || lower.contains("missing host")
        || lower.contains("too many redirects")
        || lower.contains("failed to resolve")
}

fn http_request_with_policy(
    method: &str,
    url: &str,
    body: Option<&[u8]>,
    referer: Option<&str>,
    cookies: &[LoginCookie],
    extra_headers: &[(String, String)],
    timeout_ms: i32,
    retry_delays: &[Duration],
) -> Result<RawHttpResponse, String> {
    http_request_with_policy_pooled(
        method,
        url,
        body,
        referer,
        cookies,
        extra_headers,
        timeout_ms,
        retry_delays,
        None,
    )
}

fn format_retry_delay_cn(delay: Duration) -> String {
    let ms = delay.as_millis();
    if ms >= 1000 && ms % 1000 == 0 {
        format!("{} 秒", ms / 1000)
    } else if ms >= 1000 {
        format!("{:.1} 秒", delay.as_secs_f32())
    } else {
        format!("{ms}ms")
    }
}

fn http_request_with_policy_pooled(
    method: &str,
    url: &str,
    body: Option<&[u8]>,
    referer: Option<&str>,
    cookies: &[LoginCookie],
    extra_headers: &[(String, String)],
    timeout_ms: i32,
    retry_delays: &[Duration],
    mut pool: Option<&mut HttpKeepAlivePool>,
) -> Result<RawHttpResponse, String> {
    let mut attempt = 0usize;
    loop {
        match http_request_bytes_follow_redirects_internal(
            method,
            url,
            body,
            referer,
            cookies,
            extra_headers,
            timeout_ms,
            pool.as_deref_mut(),
        ) {
            Ok(resp) => {
                if is_transient_network_error(resp.status, &resp.body) && attempt < retry_delays.len() {
                    let delay = retry_delays[attempt];
                    attempt += 1;
                    HostBridge::log(
                        2,
                        &format!(
                            "E-Hentai 响应异常 (HTTP {})，将在 {} 后进行第 {}/{} 次重试...",
                            resp.status,
                            format_retry_delay_cn(delay),
                            attempt,
                            retry_delays.len()
                        ),
                    );
                    std::thread::sleep(delay);
                    continue;
                }
                return Ok(resp);
            }
            Err(e) => {
                if !is_non_retryable_network_error(&e) && attempt < retry_delays.len() {
                    let delay = retry_delays[attempt];
                    attempt += 1;
                    HostBridge::log(
                        2,
                        &format!(
                            "E-Hentai 连接失败 ({e})，将在 {} 后进行第 {}/{} 次重试...",
                            format_retry_delay_cn(delay),
                            attempt,
                            retry_delays.len()
                        ),
                    );
                    std::thread::sleep(delay);
                    continue;
                }
                return Err(e);
            }
        }
    }
}

fn fetch_eh_gallery_html_with_retry(url: &str, cookies: &[LoginCookie]) -> Result<String, String> {
    let resp = http_request_with_policy(
        "GET",
        url,
        None,
        None,
        cookies,
        &[],
        COMMENT_TIMEOUT_MS,
        COMMENT_RETRY_DELAYS,
    )?;
    if (200..300).contains(&resp.status) {
        Ok(String::from_utf8_lossy(&resp.body).to_string())
    } else {
        Err(format!("HTTP {}", resp.status))
    }
}

static RE_COMMENT_C1: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)<div[^>]*class="[^"]*\bc1\b"#).unwrap());
static RE_COMMENT_UL_FLAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)Uploader Comment|name="ulcomment""#).unwrap());
static RE_COMMENT_C3: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?is)<div[^>]*class="[^"]*\bc3\b[^"]*"[^>]*>(.*?)</div>"#).unwrap());
static RE_COMMENT_AUTHOR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?is)by:\s*(?:&nbsp;|\s)*<a[^>]*>([^<]+)</a>"#).unwrap());
static RE_COMMENT_C6: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)<div[^>]*class="[^"]*\bc6\b[^"]*"[^>]*>"#).unwrap());
static RE_COMMENT_C7: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)<div[^>]*class="[^"]*\bc7\b|<div[^>]*id="cvotes"#).unwrap());
static RE_COMMENT_C8: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?is)<div[^>]*class="[^"]*\bc8\b[^"]*"[^>]*>.*?</div>"#).unwrap());
static RE_COMMENT_BR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)<br\s*/?>|<p[^>]*>"#).unwrap());
static RE_HTML_TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"<[^>]+>"#).unwrap());

fn extract_uploader_comment(html: &str, uploader: &str) -> Option<String> {
    let starts: Vec<usize> = RE_COMMENT_C1.find_iter(html).map(|m| m.start()).collect();
    if starts.is_empty() {
        return None;
    }

    let uploader_flag_re = &*RE_COMMENT_UL_FLAG;
    let c3_re = &*RE_COMMENT_C3;
    let author_link_re = &*RE_COMMENT_AUTHOR;
    let c6_start_re = &*RE_COMMENT_C6;
    let c7_start_re = &*RE_COMMENT_C7;
    let edit_tag_re = &*RE_COMMENT_C8;
    let br_tag_re = &*RE_COMMENT_BR;
    let tag_re = &*RE_HTML_TAG;

    let norm_uploader = uploader.trim().to_ascii_lowercase();

    for (i, &start_pos) in starts.iter().enumerate() {
        let end_pos = if i + 1 < starts.len() { starts[i + 1] } else { html.len() };
        let block = &html[start_pos..end_pos];

        let mut is_uploader = uploader_flag_re.is_match(block);

        if !is_uploader && !norm_uploader.is_empty() {
            if let Some(c3_caps) = c3_re.captures(block) {
                let c3_text = c3_caps.get(1).map(|m| m.as_str()).unwrap_or_default();
                if let Some(auth_caps) = author_link_re.captures(c3_text) {
                    if let Some(auth_name) = auth_caps.get(1) {
                        if auth_name.as_str().trim().to_ascii_lowercase() == norm_uploader {
                            is_uploader = true;
                        }
                    }
                }
                if !is_uploader {
                    let uploader_url_part = format!("/uploader/{}", norm_uploader);
                    if c3_text.to_ascii_lowercase().contains(&uploader_url_part) {
                        is_uploader = true;
                    }
                }
            }
        }

        if is_uploader {
            if let Some(c6_m) = c6_start_re.find(block) {
                let c6_content_start = c6_m.end();
                let after_c6 = &block[c6_content_start..];
                let bounded_body = if let Some(c7_m) = c7_start_re.find(after_c6) {
                    &after_c6[..c7_m.start()]
                } else {
                    after_c6
                };

                let without_edit_cow = edit_tag_re.replace_all(bounded_body, "");
                let without_edit = match without_edit_cow.find("</div>") {
                    Some(div_end) => &without_edit_cow[..div_end],
                    None => without_edit_cow.as_ref(),
                };
                let with_newlines = br_tag_re.replace_all(&without_edit, "\n");
                let without_tags = tag_re.replace_all(&with_newlines, "");
                let unescaped = html_unescape(&without_tags);
                let cleaned_lines: Vec<&str> = unescaped
                    .lines()
                    .map(|l| l.trim())
                    .filter(|l| !l.is_empty())
                    .collect();
                let comment = cleaned_lines.join("\n");
                if !comment.trim().is_empty() {
                    return Some(comment);
                }
            }
        }
    }

    None
}

fn build_search_payload(
    client: &mut PgClient,
    archive_id: &str,
    cover_asset_id: Option<i64>,
    archive_title: String,
    existing_tags: String,
    oneshot_param: &str,
    jpntitle: bool,
    fetch_uploader_comment: bool,
    enablepanda: bool,
    cover_verify: &CoverVerifyConfig,
) -> Result<SearchPayload, String> {
    let exact = extract_exact_gallery(oneshot_param);
    let is_exact_oneshot = exact.is_some();

    let gallery = match exact {
        Some(gallery) => gallery,
        None => lookup_gallery_by_title_and_tags(
            client,
            archive_id,
            cover_asset_id,
            &archive_title,
            &existing_tags,
            jpntitle,
            cover_verify,
        )?,
    };
    if gallery.gid.is_empty() {
        return Err("离线数据库中未找到匹配的画廊 / No matching gallery found in database".to_string());
    }

    // 正常候选搜索路径直接使用用户选中的 GalleryMatch 所携带的整行数据；
    // 只有 oneshot 直接提供 gid/token、而没有候选行数据时，才按 gid 查询一次。
    let (mut tags, title, release_at) = if is_exact_oneshot {
        let search_data = get_gallery_tags(client, &gallery.gid, jpntitle)?;
        (search_data.tags_csv, search_data.title, search_data.release_at)
    } else {
        let mut tags = gallery.tags.clone();
        if !gallery.category.is_empty() {
            tags.push(format!("category:{}", gallery.category.to_ascii_lowercase()));
        }
        if !gallery.uploader.is_empty() {
            tags.push(format!("uploader:{}", gallery.uploader));
        }
        let chosen_title = if jpntitle {
            if !gallery.title_jpn.is_empty() {
                gallery.title_jpn.clone()
            } else {
                gallery.title.clone()
            }
        } else {
            if !gallery.title.is_empty() {
                gallery.title.clone()
            } else {
                gallery.title_jpn.clone()
            }
        };
        (
            dedup_join_tags(tags),
            chosen_title,
            normalize_to_epoch_seconds(&gallery.posted),
        )
    };
    let updated_at = current_utc_timestamp();

    if !tags.is_empty() {
        if !tags.ends_with(',') {
            tags.push(',');
        }
        if !tags.ends_with(' ') {
            tags.push(' ');
        }
    }
    tags.push_str(&format!(
        "source:https://exhentai.org/g/{}/{}, source:https://e-hentai.org/g/{}/{}",
        gallery.gid, gallery.token, gallery.gid, gallery.token
    ));

    let mut description = String::new();
    if fetch_uploader_comment {
        HostBridge::progress(90, "正在拉取画廊上传者评论...");
        let gallery_url = format!("https://e-hentai.org/g/{}/{}/", gallery.gid, gallery.token);
        let uploader_to_match = if !gallery.uploader.trim().is_empty() {
            gallery.uploader.trim().to_string()
        } else {
            tags.split(',')
                .find_map(|t| t.trim().strip_prefix("uploader:").map(|s| s.to_string()))
                .unwrap_or_default()
        };

        let cookies = load_eh_login_cookies();
        let has_ex_auth = cookies.iter().any(|c| {
            c.name == "igneous" && !c.value.trim().is_empty() && !c.value.trim().eq_ignore_ascii_case("mystery")
        });

        let mut html_result = fetch_eh_gallery_html_with_retry(&gallery_url, &cookies);
        let need_ex_fallback = enablepanda && has_ex_auth && match &html_result {
            Ok(html) => html.contains("sadpanda") || (!html.contains(r#"class="c1""#) && !html.contains("class=\"c1 ") && (html.contains("homepage.e-hentai.org") || html.contains("Key was not accepted"))),
            Err(_) => true,
        };
        if need_ex_fallback {
            let ex_url = format!("https://exhentai.org/g/{}/{}/", gallery.gid, gallery.token);
            if let Ok(ex_html) = fetch_eh_gallery_html_with_retry(&ex_url, &cookies) {
                if ex_html.contains(r#"class="c1""#) || ex_html.contains("class=\"c1 ") {
                    html_result = Ok(ex_html);
                }
            }
        }

        match html_result {
            Ok(html) => {
                if let Some(comment) = extract_uploader_comment(&html, &uploader_to_match) {
                    HostBridge::log(
                        1,
                        &format!(
                            "已成功提取画廊 {} 上传者 [{}] 的说明评论作为摘要",
                            gallery.gid, uploader_to_match
                        ),
                    );
                    description = comment;
                } else {
                    HostBridge::log(
                        2,
                        &format!(
                            "画廊 {} 上传者 [{}] 未发布任何说明评论",
                            gallery.gid, uploader_to_match
                        ),
                    );
                }
            }
            Err(e) => {
                HostBridge::log(
                    2,
                    &format!(
                        "网络波动，画廊 {} 上传者评论摘要拉取失败: {e}，跳过摘要拉取",
                        gallery.gid
                    ),
                );
            }
        }
    }

    let _ = archive_id;
    Ok(SearchPayload {
        tags_csv: tags,
        title,
        release_at,
        updated_at,
        description,
    })
}

fn match_language_flags_slice(combined_title: &str, tags: &[String]) -> (bool, bool, bool, bool) {
    let lower = combined_title.to_ascii_lowercase();

    let has_tag = |lang: &str| {
        let target = format!("language:{lang}");
        tags.iter().any(|t| t.trim().eq_ignore_ascii_case(&target))
    };

    let zh_tokens = [
        "chinese", "中国翻訳", "中国翻译", "中国", "中國", "机翻",
        "汉化", "漢化", "中文", "渣嵌", "渣翻", "重嵌", "買動漫", "买动漫",
        "暮想出版", "未來數位", "未来數位", "未来数位",
    ];
    let is_zh = has_tag("chinese")
        || zh_tokens.iter().any(|&token| lower.contains(&token.to_ascii_lowercase()));

    let ko_tokens = ["korean", "韓国", "韩国", "한국", "한국어", "韓国翻訳", "韩国翻译"];
    let is_ko = has_tag("korean")
        || ko_tokens.iter().any(|&token| lower.contains(&token.to_ascii_lowercase()));

    let en_tokens = ["english", "英文", "英訳", "英翻"];
    let is_en = has_tag("english")
        || en_tokens.iter().any(|&token| lower.contains(&token.to_ascii_lowercase()));

    let is_ja_raw = lower.contains("日原版") || has_tag("japanese");

    (is_zh, is_ko, is_en, is_ja_raw)
}

fn has_bracketed_lang_token(lower: &str, token: &str) -> bool {
    let patterns = [
        format!("[{token}]"),
        format!("({token})"),
        format!("【{token}】"),
        format!("（{token}）"),
        format!("[{token} "),
        format!("({token} "),
        format!("【{token} "),
        format!("（{token} "),
    ];
    patterns.iter().any(|p| lower.contains(p))
}

fn detect_other_foreign_language_label(
    combined_title: &str,
    tags: &[String],
    is_zh: bool,
    is_ko: bool,
    is_en: bool,
) -> Option<&'static str> {
    let lower = combined_title.to_ascii_lowercase();
    let has_tag = |lang: &str| {
        let target = format!("language:{lang}");
        tags.iter().any(|t| t.trim().eq_ignore_ascii_case(&target))
    };

    if has_tag("russian")
        || combined_title.contains("ロシア翻訳")
        || combined_title.contains("ロシア語")
        || combined_title.contains("俄语")
        || combined_title.contains("俄翻")
        || combined_title.contains("俄译")
        || combined_title.contains("俄文")
        || has_bracketed_lang_token(&lower, "russian")
        || has_bracketed_lang_token(&lower, "русский")
    {
        return Some("【俄语/Russian】");
    }
    if has_tag("french")
        || combined_title.contains("フランス翻訳")
        || combined_title.contains("フランス語")
        || combined_title.contains("法语")
        || combined_title.contains("法翻")
        || has_bracketed_lang_token(&lower, "french")
        || has_bracketed_lang_token(&lower, "français")
        || has_bracketed_lang_token(&lower, "francais")
    {
        return Some("【法语/French】");
    }
    if has_tag("spanish")
        || combined_title.contains("スペイン翻訳")
        || combined_title.contains("スペイン語")
        || combined_title.contains("西班牙语")
        || combined_title.contains("西语")
        || has_bracketed_lang_token(&lower, "spanish")
        || has_bracketed_lang_token(&lower, "español")
        || has_bracketed_lang_token(&lower, "espanol")
    {
        return Some("【西语/Spanish】");
    }
    if has_tag("german")
        || combined_title.contains("ドイツ翻訳")
        || combined_title.contains("ドイツ語")
        || combined_title.contains("德语")
        || combined_title.contains("德翻")
        || has_bracketed_lang_token(&lower, "german")
        || has_bracketed_lang_token(&lower, "deutsch")
    {
        return Some("【德语/German】");
    }
    if has_tag("portuguese")
        || combined_title.contains("ポルトガル翻訳")
        || combined_title.contains("ポルトガル語")
        || combined_title.contains("ポルトガル")
        || combined_title.contains("葡萄牙语")
        || combined_title.contains("葡语")
        || has_bracketed_lang_token(&lower, "portuguese")
        || has_bracketed_lang_token(&lower, "português")
        || has_bracketed_lang_token(&lower, "portugues")
    {
        return Some("【葡语/Portuguese】");
    }
    if has_tag("italian")
        || combined_title.contains("イタリア翻訳")
        || combined_title.contains("イタリア語")
        || combined_title.contains("意大利语")
        || has_bracketed_lang_token(&lower, "italian")
        || has_bracketed_lang_token(&lower, "italiano")
    {
        return Some("【意语/Italian】");
    }
    if has_tag("thai")
        || combined_title.contains("タイ翻訳")
        || combined_title.contains("タイ語")
        || combined_title.contains("泰语")
        || combined_title.contains("泰翻")
        || has_bracketed_lang_token(&lower, "thai")
        || has_bracketed_lang_token(&lower, "ภาษาไทย")
    {
        return Some("【泰语/Thai】");
    }
    if has_tag("vietnamese")
        || combined_title.contains("ベトナム翻訳")
        || combined_title.contains("ベトナム語")
        || combined_title.contains("越南语")
        || has_bracketed_lang_token(&lower, "vietnamese")
        || has_bracketed_lang_token(&lower, "tiếng việt")
        || has_bracketed_lang_token(&lower, "tieng viet")
    {
        return Some("【越语/Vietnamese】");
    }
    if has_tag("indonesian")
        || combined_title.contains("インドネシア翻訳")
        || combined_title.contains("インドネシア語")
        || combined_title.contains("印尼语")
        || has_bracketed_lang_token(&lower, "indonesian")
        || has_bracketed_lang_token(&lower, "bahasa indonesia")
    {
        return Some("【印尼语/Indonesian】");
    }
    if has_tag("polish")
        || combined_title.contains("ポーランド翻訳")
        || combined_title.contains("ポーランド語")
        || combined_title.contains("波兰语")
        || has_bracketed_lang_token(&lower, "polish")
        || has_bracketed_lang_token(&lower, "polski")
    {
        return Some("【波兰语/Polish】");
    }
    if has_tag("ukrainian")
        || combined_title.contains("ウクライナ翻訳")
        || combined_title.contains("ウクライナ語")
        || combined_title.contains("乌克兰语")
        || has_bracketed_lang_token(&lower, "ukrainian")
    {
        return Some("【乌语/Ukrainian】");
    }
    if has_tag("turkish")
        || combined_title.contains("トルコ翻訳")
        || combined_title.contains("トルコ語")
        || combined_title.contains("土耳其语")
        || has_bracketed_lang_token(&lower, "turkish")
        || has_bracketed_lang_token(&lower, "türkçe")
    {
        return Some("【土语/Turkish】");
    }
    if has_tag("arabic")
        || combined_title.contains("アラビア翻訳")
        || combined_title.contains("アラビア語")
        || combined_title.contains("阿拉伯语")
        || has_bracketed_lang_token(&lower, "arabic")
    {
        return Some("【阿语/Arabic】");
    }
    if has_tag("dutch")
        || combined_title.contains("オランダ翻訳")
        || combined_title.contains("オランダ語")
        || combined_title.contains("荷兰语")
        || has_bracketed_lang_token(&lower, "dutch")
        || has_bracketed_lang_token(&lower, "nederlands")
    {
        return Some("【荷语/Dutch】");
    }
    if has_tag("czech")
        || combined_title.contains("チェコ翻訳")
        || combined_title.contains("チェコ語")
        || combined_title.contains("捷克语")
        || has_bracketed_lang_token(&lower, "czech")
    {
        return Some("【捷克语/Czech】");
    }
    if has_tag("hungarian")
        || combined_title.contains("ハンガリー翻訳")
        || combined_title.contains("ハンガリー語")
        || combined_title.contains("匈牙利语")
        || has_bracketed_lang_token(&lower, "hungarian")
    {
        return Some("【匈牙利语/Hungarian】");
    }

    let db_has_other_lang_tag = tags.iter().any(|t| {
        let tl = t.trim().to_ascii_lowercase();
        tl.starts_with("language:")
            && !tl.contains("japanese")
            && !tl.contains("chinese")
            && !tl.contains("english")
            && !tl.contains("korean")
            && !tl.contains("speechless")
            && !tl.contains("textless")
            && !tl.contains("translated")
            && !tl.contains("rewrite")
    });
    if db_has_other_lang_tag {
        return Some("【其他外语】");
    }

    let is_ja_translated = has_tag("japanese")
        || combined_title.contains("日本語翻訳")
        || combined_title.contains("日本語訳")
        || combined_title.contains("日文翻译")
        || combined_title.contains("日文翻譯");

    if !is_zh && !is_ko && !is_en && !is_ja_translated {
        let has_generic_translated = has_tag("translated")
            || combined_title.contains("翻訳]")
            || combined_title.contains("翻訳】")
            || combined_title.contains("翻訳)")
            || combined_title.contains("翻訳）")
            || combined_title.contains("翻译]")
            || combined_title.contains("翻译】")
            || combined_title.contains("翻译)")
            || combined_title.contains("翻译）")
            || lower.contains("translated]")
            || lower.contains("translated】")
            || lower.contains("translated)")
            || lower.contains("translated）");
        if has_generic_translated {
            return Some("【其他外语】");
        }
    }

    None
}

fn format_candidate_language_badge(combined_title: &str, tags: &[String]) -> &'static str {
    let (_, is_textless, _, _, _, _, _) = match_secondary_flags_slice(combined_title, tags);
    if is_textless {
        return "";
    }
    let (is_zh, is_ko, is_en, _is_ja_raw) = match_language_flags_slice(combined_title, tags);
    if is_zh {
        "【中文/汉化】"
    } else if is_en {
        "【English】"
    } else if is_ko {
        "【한국어】"
    } else if let Some(other_label) = detect_other_foreign_language_label(combined_title, tags, is_zh, is_ko, is_en) {
        other_label
    } else {
        "【日文/生肉】"
    }
}

fn match_language_flags(combined_title: &str, tags_json: &str) -> (bool, bool, bool, bool) {
    let tags = parse_json_string_array(tags_json);
    match_language_flags_slice(combined_title, &tags)
}

fn detect_title_expected_lang(raw: &str) -> ExpectedLang {
    let (is_zh, is_ko, is_en, _) = match_language_flags(raw, "[]");
    if is_zh {
        ExpectedLang::Chinese
    } else if is_ko {
        ExpectedLang::Korean
    } else if is_en {
        ExpectedLang::English
    } else {
        ExpectedLang::Japanese
    }
}

fn contains_ascii_word(text_lower: &str, word: &str) -> bool {
    text_lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|token| token == word)
}

fn text_matches_name(combined_title: &str, db_combined_norm: &str, name: &str) -> bool {
    let trimmed = name.trim();
    let count = trimmed.chars().count();
    if count == 0 {
        return false;
    }
    // 单字作者仅匹配候选标题内的闭括号形式 [X]/【X】/(X)/（X），不做裸子串包含
    if count == 1 {
        let lower_title = combined_title.to_lowercase();
        let lower_name = trimmed.to_lowercase();
        return lower_title.contains(&format!("[{lower_name}]"))
            || lower_title.contains(&format!("【{lower_name}】"))
            || lower_title.contains(&format!("({lower_name})"))
            || lower_title.contains(&format!("（{lower_name}）"));
    }
    if trimmed.is_ascii() && count <= 3 {
        let name_lower = trimmed.to_ascii_lowercase();
        let combined_lower = combined_title.to_ascii_lowercase();
        contains_ascii_word(&combined_lower, &name_lower)
    } else {
        let normalized = normalize_string(trimmed);
        !normalized.is_empty() && db_combined_norm.contains(&normalized)
    }
}

fn contains_bracketed_token(text: &str, tokens: &[&str], margin: usize) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0usize;

    let norm_tokens: Vec<String> = tokens
        .iter()
        .map(|t| normalize_string(t))
        .filter(|t| !t.is_empty())
        .collect();

    let matches_norm = |cand_norm: &str| -> bool {
        if cand_norm.is_empty() {
            return false;
        }
        norm_tokens.iter().any(|norm_tok| {
            cand_norm.contains(norm_tok.as_str())
                && cand_norm.chars().count() <= norm_tok.chars().count() + margin
        })
    };

    while i < chars.len() {
        // 兼容中英双角括号及小括号（如 E站常见的 (Decensored) / [Full Color] ）
        let (close, is_open) = match chars[i] {
            '[' => (']', true),
            '【' => ('】', true),
            '(' => (')', true),
            '（' => ('）', true),
            _ => ('\0', false),
        };

        if !is_open {
            i += 1;
            continue;
        }

        let start = i + 1;
        let mut j = start;
        while j < chars.len() && chars[j] != close {
            j += 1;
        }

        if j < chars.len() {
            let content: String = chars[start..j].iter().collect();
            // 1. 先检查整块括号归一化内容（解决 [Full Color] / [AI Generated] 含空格多词标签）
            if matches_norm(&normalize_string(&content)) {
                return true;
            }
            // 2. 再按分隔符与空白切分检查单词与相邻双词组合（兼容 [Full Color DL版] / [無修正 DL版]）
            let pieces: Vec<&str> = content
                .split(|c: char| c.is_whitespace() || matches!(c, '、' | ',' | '，' | '・' | '/' | '／' | '|' | '｜'))
                .filter(|p| !p.is_empty())
                .collect();

            for (idx, piece) in pieces.iter().enumerate() {
                if matches_norm(&normalize_string(piece)) {
                    return true;
                }
                if idx + 1 < pieces.len() {
                    let pair = format!("{}{}", piece, pieces[idx + 1]);
                    if matches_norm(&normalize_string(&pair)) {
                        return true;
                    }
                }
            }
            i = j + 1;
        } else {
            i = start;
        }
    }
    false
}

// EHDB 接收 JSON 字符串形式的 tags_json
fn match_secondary_flags_slice(combined_title: &str, tags: &[String]) -> (bool, bool, bool, bool, bool, bool, bool) {
    let has_any_tag = |target_tags: &[&str]| {
        tags.iter().any(|t| {
            let tl = t.trim().to_ascii_lowercase();
            target_tags.iter().any(|&target| tl == target)
        })
    };

    let is_uncensored = has_any_tag(&[
        "uncensored", "misc:uncensored", "decensored", "misc:decensored",
        "無修正", "无修正", "去码", "去碼", "步兵",
    ]) || contains_bracketed_token(combined_title, &[
        "无修正", "無修正", "去码", "去碼", "步兵",
        "uncensored", "decensored", "uncenseored", "decensor",
    ], 2);

    let is_textless = has_any_tag(&[
        "textless", "misc:textless", "language:textless",
        "speechless", "misc:speechless", "language:speechless",
        "无字", "無字",
    ]) || contains_bracketed_token(combined_title, &["textless", "speechless", "无字", "無字"], 2)
        || combined_title.to_ascii_lowercase().contains("textless")
        || combined_title.to_ascii_lowercase().contains("speechless")
        || combined_title.contains("无字")
        || combined_title.contains("無字");

    let is_colorized = has_any_tag(&[
        "full color", "misc:full color", "other:full color", "全彩", "カラー化", "colorized", "coloured"
    ]) || contains_bracketed_token(combined_title, &["全彩", "カラー化", "full color", "fullcolor", "colorized", "coloured"], 2);

    let is_sample = has_any_tag(&["sample", "misc:sample"])
        || contains_bracketed_token(combined_title, &["sample", "見本"], 1);

    let is_ongoing = has_any_tag(&["ongoing", "misc:ongoing"])
        || contains_bracketed_token(combined_title, &["ongoing", "未完", "進行中", "进行中"], 1);

        let is_incomplete = has_any_tag(&[
        "incomplete", "misc:incomplete",
        "ページ欠落", "欠落", "缺页", "缺頁", "落丁", "残缺",
    ]) || contains_bracketed_token(combined_title, &[
        "incomplete", "misc:incomplete",
        "ページ欠落", "欠落", "缺页", "缺頁", "落丁", "残缺",
    ], 1);

    let is_ai_generated = has_any_tag(&[
        "ai generated", "misc:ai generated", "other:ai generated",
        "ai-generated", "misc:ai-generated", "other:ai-generated",
        "ai生成", "ai繪圖", "ai绘图", "aiイラスト",
    ]) || contains_bracketed_token(combined_title, &[
        "ai generated", "ai-generated", "aigenerated", "ai生成", "ai 生成", "ai繪圖", "ai绘图", "aiイラスト",
    ], 2)
        || combined_title.to_ascii_lowercase().contains("ai generated")
        || combined_title.to_ascii_lowercase().contains("ai-generated")
        || combined_title.contains("AI生成")
        || combined_title.contains("ai生成");

    (is_uncensored, is_textless, is_colorized, is_sample, is_ongoing, is_incomplete, is_ai_generated)
}

#[allow(dead_code)]
fn match_secondary_flags(combined_title: &str, tags_json: &str) -> (bool, bool, bool, bool, bool, bool, bool) {
    let tags = parse_json_string_array(tags_json);
    match_secondary_flags_slice(combined_title, &tags)
}

fn match_input_secondary_flags(
    _context: &TitleSearchContext,
    raw_title: &str,
) -> (bool, bool, bool, bool, bool, bool, bool) {
    let is_uncensored = contains_bracketed_token(raw_title, &[
        "无修正", "無修正", "去码", "去碼", "步兵",
        "uncensored", "decensored", "uncenseored", "decensor",
    ], 2);

    let is_textless = contains_bracketed_token(raw_title, &["textless", "speechless", "无字", "無字"], 2)
        || raw_title.to_ascii_lowercase().contains("textless")
        || raw_title.to_ascii_lowercase().contains("speechless")
        || raw_title.contains("无字")
        || raw_title.contains("無字");
    let is_colorized = contains_bracketed_token(raw_title, &["全彩", "カラー化", "full color", "fullcolor", "colorized", "coloured"], 2);
    let is_sample = contains_bracketed_token(raw_title, &["sample", "見本"], 1);
    let is_ongoing = contains_bracketed_token(raw_title, &["ongoing", "未完", "进行中", "進行中"], 1);

        let is_incomplete = contains_bracketed_token(raw_title, &[
        "incomplete", "misc:incomplete",
        "ページ欠落", "欠落", "缺页", "缺頁", "落丁", "残缺",
    ], 1);

    let is_ai_generated = contains_bracketed_token(raw_title, &[
        "ai generated", "ai-generated", "aigenerated", "ai生成", "ai 生成", "ai繪圖", "ai绘图", "aiイラスト",
    ], 2)
        || raw_title.to_ascii_lowercase().contains("ai generated")
        || raw_title.to_ascii_lowercase().contains("ai-generated")
        || raw_title.contains("AI生成")
        || raw_title.contains("ai生成");

    (is_uncensored, is_textless, is_colorized, is_sample, is_ongoing, is_incomplete, is_ai_generated)
}

fn has_trgm_alnum_run(s: &str) -> bool {
    let mut run = 0usize;
    for c in s.chars() {
        if c.is_alphanumeric() {
            run += 1;
            if run >= 3 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

fn split_multispace_author_segments(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut seg_start = 0usize;
    let mut ws_start: Option<usize> = None;
    let mut ws_chars = 0usize;
    let mut has_wide_ws = false;

    for (idx, c) in s.char_indices() {
        if c.is_whitespace() {
            if ws_start.is_none() {
                ws_start = Some(idx);
                ws_chars = 0;
                has_wide_ws = false;
            }
            ws_chars += 1;
            if c == '\u{3000}' || c == '\t' {
                has_wide_ws = true;
            }
        } else if let Some(start) = ws_start.take() {
            if ws_chars >= 2 || has_wide_ws {
                let piece = s[seg_start..start].trim();
                if !piece.is_empty() {
                    out.push(piece);
                }
                seg_start = idx;
            }
            ws_chars = 0;
            has_wide_ws = false;
        }
    }

    let tail = if let Some(start) = ws_start {
        s[seg_start..start].trim()
    } else {
        s[seg_start..].trim()
    };
    if !tail.is_empty() {
        out.push(tail);
    }

    if out.len() >= 2 {
        out
    } else {
        Vec::new()
    }
}

fn build_name_title_sql_with_mode(name: &str, strict: bool) -> Option<String> {
    let trimmed = name.trim();
    let char_len = trimmed.chars().count();
    if char_len == 0 {
        return None;
    }
    if char_len >= 3 {
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        let pattern = if parts.len() >= 2 && parts.iter().any(|p| has_trgm_alnum_run(p)) {
            format!("%{}%", parts.join("%"))
        } else {
            format!("%{trimmed}%")
        };
        let pat = sql_literal(&pattern);
        return Some(format!("(title ILIKE {pat} OR title_jpn ILIKE {pat})"));
    }
    if char_len == 2 {
        if trimmed.is_ascii() && trimmed.chars().all(|c| c.is_ascii_alphanumeric()) {
            let tsq = sql_literal(&trimmed.to_ascii_lowercase());
            return Some(format!("title_tsv @@ to_tsquery('simple', {tsq})"));
        }
        let patterns: Vec<String> = if strict {
            vec![
                format!("%[{trimmed}]%"),
                format!("%({trimmed})%"),
                format!("%【{trimmed}】%"),
                format!("%（{trimmed}）%"),
                format!("%[{trimmed} (%"),
                format!("%[{trimmed}（%"),
                format!("%【{trimmed} (%"),
                format!("%【{trimmed}（%"),
                format!("%[{trimmed}、%"),
                format!("%({trimmed}、%"),
                format!("%、{trimmed}]%"),
                format!("%、{trimmed})%"),
            ]
        } else {
            vec![
                format!("%[{trimmed}%"),
                format!("%({trimmed}%"),
                format!("%【{trimmed}%"),
                format!("%（{trimmed}%"),
                format!("%{trimmed}]%"),
                format!("%{trimmed})%"),
            ]
        };
        let sub = patterns
            .iter()
            .map(|p| {
                let lit = sql_literal(p);
                format!("(title ILIKE {lit} OR title_jpn ILIKE {lit})")
            })
            .collect::<Vec<_>>()
            .join(" OR ");
        return Some(format!("({sub})"));
    }
    let patterns = [
        format!("%[{trimmed}]%"),
        format!("%({trimmed})%"),
        format!("%【{trimmed}】%"),
        format!("%（{trimmed}）%"),
    ];
    let sub = patterns
        .iter()
        .map(|p| {
            let lit = sql_literal(p);
            format!("(title ILIKE {lit} OR title_jpn ILIKE {lit})")
        })
        .collect::<Vec<_>>()
        .join(" OR ");
    Some(format!("({sub})"))
}

#[allow(dead_code)]
fn build_name_title_sql(name: &str) -> Option<String> {
    build_name_title_sql_with_mode(name, false)
}

fn build_author_side_sql(raw: &str, is_group: bool, allow_group_tag_for_artist: bool, strict: bool) -> Option<String> {
    let mut clauses = Vec::new();
    let mut tag_candidates: Vec<String> = Vec::new();

    let push_tags = |tag_val: &str, tags: &mut Vec<String>| {
        if is_group {
            let g_tag = format!("group:{tag_val}");
            if !tags.contains(&g_tag) {
                tags.push(g_tag);
            }
        } else {
            let a_tag = format!("artist:{tag_val}");
            if !tags.contains(&a_tag) {
                tags.push(a_tag);
            }
            if allow_group_tag_for_artist {
                let g_tag = format!("group:{tag_val}");
                if !tags.contains(&g_tag) {
                    tags.push(g_tag);
                }
            }
        }
    };

    let items: Vec<String> = if is_group {
        let t = raw.trim();
        if t.is_empty() { Vec::new() } else { vec![t.to_string()] }
    } else {
        split_artist_values(raw)
    };

    for item in items {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let collapsed = collapse_spaces(trimmed);
        if collapsed.is_ascii() && !collapsed.is_empty() {
            push_tags(&collapsed.to_ascii_lowercase(), &mut tag_candidates);
        } else if !collapsed.is_ascii() {
            for seg in split_multispace_author_segments(trimmed) {
                let seg_collapsed = collapse_spaces(seg);
                if seg_collapsed.is_ascii()
                    && seg_collapsed.chars().count() >= 3
                    && has_trgm_alnum_run(&seg_collapsed)
                {
                    push_tags(&seg_collapsed.to_ascii_lowercase(), &mut tag_candidates);
                }
            }
        }
        if let Some(title_cond) = build_name_title_sql_with_mode(trimmed, strict) {
            if !clauses.contains(&title_cond) {
                clauses.push(title_cond);
            }
        }
    }

    if tag_candidates.len() == 1 {
        let single_json = serde_json::to_string(&tag_candidates).unwrap();
        clauses.insert(0, format!("tags @> {}::jsonb", sql_literal(&single_json)));
    } else if tag_candidates.len() >= 2 {
        let arr_sql = tag_candidates
            .iter()
            .map(|t| sql_literal(t))
            .collect::<Vec<_>>()
            .join(", ");
        clauses.insert(0, format!("tags ?| ARRAY[{arr_sql}]"));
    }

    if clauses.is_empty() {
        None
    } else {
        Some(format!("({})", clauses.join(" OR ")))
    }
}

#[cfg(test)]
fn build_author_group_sql_with_mode(artist: &str, group: &str, strict: bool) -> Option<String> {
    let mut clauses = Vec::new();
    let mut tag_candidates: Vec<String> = Vec::new();
    let trimmed_group = group.trim();

    for clean_a in split_artist_values(artist) {
        let trimmed = clean_a.trim();
        if trimmed.is_empty() {
            continue;
        }
        let collapsed = collapse_spaces(trimmed);
        if collapsed.is_ascii() && !collapsed.is_empty() {
            let clean_lower = collapsed.to_ascii_lowercase();
            let a_tag = format!("artist:{clean_lower}");
            if !tag_candidates.contains(&a_tag) {
                tag_candidates.push(a_tag);
            }
            if trimmed_group.is_empty() {
                let g_tag = format!("group:{clean_lower}");
                if !tag_candidates.contains(&g_tag) {
                    tag_candidates.push(g_tag);
                }
            }
        } else if !collapsed.is_ascii() {
            // 非 ASCII 作者名因文件名清洗（如 ` / ` → `   `）出现连续空格或全角空格时，
            // 提取其中的独立 ASCII 别名段（>= 3 字符）补充至 JSONB 标签索引条件
            for seg in split_multispace_author_segments(trimmed) {
                let seg_collapsed = collapse_spaces(seg);
                if seg_collapsed.is_ascii()
                    && seg_collapsed.chars().count() >= 3
                    && has_trgm_alnum_run(&seg_collapsed)
                {
                    let seg_lower = seg_collapsed.to_ascii_lowercase();
                    let a_tag = format!("artist:{seg_lower}");
                    if !tag_candidates.contains(&a_tag) {
                        tag_candidates.push(a_tag);
                    }
                    if trimmed_group.is_empty() {
                        let g_tag = format!("group:{seg_lower}");
                        if !tag_candidates.contains(&g_tag) {
                            tag_candidates.push(g_tag);
                        }
                    }
                }
            }
        }
        if let Some(title_cond) = build_name_title_sql_with_mode(trimmed, strict) {
            if !clauses.contains(&title_cond) {
                clauses.push(title_cond);
            }
        }
    }

    if !trimmed_group.is_empty() {
        let group_collapsed = collapse_spaces(trimmed_group);
        if group_collapsed.is_ascii() && !group_collapsed.is_empty() {
            let g_tag = format!("group:{}", group_collapsed.to_ascii_lowercase());
            if !tag_candidates.contains(&g_tag) {
                tag_candidates.push(g_tag);
            }
        } else if !group_collapsed.is_ascii() {
            for seg in split_multispace_author_segments(trimmed_group) {
                let seg_collapsed = collapse_spaces(seg);
                if seg_collapsed.is_ascii()
                    && seg_collapsed.chars().count() >= 3
                    && has_trgm_alnum_run(&seg_collapsed)
                {
                    let g_tag = format!("group:{}", seg_collapsed.to_ascii_lowercase());
                    if !tag_candidates.contains(&g_tag) {
                        tag_candidates.push(g_tag);
                    }
                }
            }
        }
        if let Some(title_cond) = build_name_title_sql_with_mode(trimmed_group, strict) {
            if !clauses.contains(&title_cond) {
                clauses.push(title_cond);
            }
        }
    }

    if tag_candidates.len() == 1 {
        let single_json = serde_json::to_string(&tag_candidates).unwrap();
        clauses.insert(0, format!("tags @> {}::jsonb", sql_literal(&single_json)));
    } else if tag_candidates.len() >= 2 {
        let arr_sql = tag_candidates
            .iter()
            .map(|t| sql_literal(t))
            .collect::<Vec<_>>()
            .join(", ");
        clauses.insert(0, format!("tags ?| ARRAY[{arr_sql}]"));
    }

    if clauses.is_empty() {
        None
    } else {
        Some(format!("({})", clauses.join(" OR ")))
    }
}

#[cfg(test)]
fn build_author_group_sql(artist: &str, group: &str) -> Option<String> {
    build_author_group_sql_with_mode(artist, group, false)
}

#[cfg(test)]
fn build_author_group_sql_strict(artist: &str, group: &str) -> Option<String> {
    build_author_group_sql_with_mode(artist, group, true)
}

fn build_group_and_artist_sql(artist: &str, group: &str) -> Option<String> {
    if artist.trim().is_empty() || group.trim().is_empty() {
        return None;
    }
    let group_sql = build_author_side_sql(group, true, false, true)?;
    let artist_sql = build_author_side_sql(artist, false, false, true)?;
    Some(format!("({group_sql} AND {artist_sql})"))
}

fn build_punct_tolerant_title_regex(main_title: &str) -> Option<String> {
    let alnum_chars: Vec<char> = main_title
        .nfc()
        .map(|c| {
            let code = c as u32;
            if (0xFF01..=0xFF5E).contains(&code) {
                char::from_u32(code - 0xFEE0).unwrap_or(c)
            } else {
                match c {
                    'ō' | 'Ō' | 'ô' | 'Ô' => 'o',
                    'ū' | 'Ū' | 'û' | 'Û' => 'u',
                    'ā' | 'Ā' | 'â' | 'Â' => 'a',
                    'ē' | 'Ē' | 'ê' | 'Ê' => 'e',
                    'ī' | 'Ī' | 'î' | 'Î' => 'i',
                    _ => c,
                }
            }
        })
        .filter(|c| c.is_alphanumeric())
        .collect();
    let has_cjk = contains_japanese_or_cjk(main_title);
    let min_len = if has_cjk { 3 } else { 4 };
    if alnum_chars.len() < min_len {
        return None;
    }
    let take_len = alnum_chars.len().min(12);
    // 将 HTML 实体（如 &quot; / &#039; / &amp;）视为单个间隙单位，兼容库内未解码的 HTML 转义标题
    let pattern = alnum_chars[..take_len]
        .iter()
        .map(|c| c.to_string())
        .collect::<Vec<_>>()
        .join("(?:&[a-zA-Z0-9#]{2,7};|.){0,3}");
    Some(pattern)
}

fn search_by_title_regex_with_author(
    client: &mut PgClient,
    regex_pattern: &str,
    author_condition: &str,
    limit: usize,
) -> Result<Vec<QueryRow>, String> {
    let select = "SELECT gid::text AS gid, token::text AS token, title::text AS title, title_jpn::text AS title_jpn, category::text AS category, uploader::text AS uploader, thumb::text AS thumb, posted::text AS posted, tags::text AS tags FROM gallery";
    let lit = sql_literal(regex_pattern);
    let query = format!(
        "{select} WHERE {author_condition} AND (title ~* {lit} OR title_jpn ~* {lit}) ORDER BY posted DESC LIMIT {limit}"
    );
    client.query_rows(&query)
}

fn search_author_catalog(
    client: &mut PgClient,
    author_condition: &str,
    limit: usize,
) -> Result<Vec<QueryRow>, String> {
    let select = "SELECT gid::text AS gid, token::text AS token, title::text AS title, title_jpn::text AS title_jpn, category::text AS category, uploader::text AS uploader, thumb::text AS thumb, posted::text AS posted, tags::text AS tags FROM gallery";
    let query = format!(
        "{select} WHERE {author_condition} ORDER BY posted DESC, gid DESC LIMIT {limit}"
    );
    client.query_rows(&query)
}

fn build_authored_tier1_keywords(main_keywords: &[String], trgm_main_kws: &[String]) -> Vec<String> {
    if trgm_main_kws.is_empty() {
        return Vec::new();
    }
    // 已有作者条件及 >= 3 字符锚点词时保留 2 字符主标题词，收窄查询范围避免触及 LIMIT
    if main_keywords.len() > trgm_main_kws.len() {
        let mut out = Vec::new();
        for kw in main_keywords {
            if !out.contains(kw) {
                out.push(kw.clone());
            }
        }
        out
    } else {
        trgm_main_kws.to_vec()
    }
}

fn build_expected_lang_sql_filter(expected_lang: ExpectedLang) -> &'static str {
    match expected_lang {
        ExpectedLang::Japanese => "NOT (tags::text ILIKE '%language:translated%')",
        ExpectedLang::Chinese => "(tags::text ILIKE '%language:chinese%' OR title ILIKE '%chinese%' OR title_jpn ILIKE '%中国%')",
        ExpectedLang::English => "(tags::text ILIKE '%language:english%' OR title ILIKE '%english%')",
        ExpectedLang::Korean => "(tags::text ILIKE '%language:korean%' OR title ILIKE '%korean%' OR title_jpn ILIKE '%韓国%')",
    }
}

fn search_by_keywords_with_author(
    client: &mut PgClient,
    keywords: &[String],
    author_condition: Option<&str>,
    limit: usize,
) -> Result<Vec<QueryRow>, String> {
    search_by_keywords_with_author_and_lang(client, keywords, author_condition, None, limit)
}

fn search_by_keywords_with_author_and_lang(
    client: &mut PgClient,
    keywords: &[String],
    author_condition: Option<&str>,
    lang_filter: Option<ExpectedLang>,
    limit: usize,
) -> Result<Vec<QueryRow>, String> {
    if keywords.is_empty() && author_condition.is_none() {
        return Ok(Vec::new());
    }
    let select = "SELECT gid::text AS gid, token::text AS token, title::text AS title, title_jpn::text AS title_jpn, category::text AS category, uploader::text AS uploader, thumb::text AS thumb, posted::text AS posted, tags::text AS tags FROM gallery";
    let mut where_parts = Vec::new();

    if let Some(author_cond) = author_condition {
        where_parts.push(author_cond.to_string());
    }

    if !keywords.is_empty() {
        let kw_cond = keywords
            .iter()
            .map(|kw| {
                let pattern = format!("%{kw}%");
                format!("(title ILIKE {0} OR title_jpn ILIKE {0})", sql_literal(&pattern))
            })
            .collect::<Vec<_>>()
            .join(" AND ");
        where_parts.push(format!("({kw_cond})"));
    }

    if let Some(expected_lang) = lang_filter {
        where_parts.push(build_expected_lang_sql_filter(expected_lang).to_string());
    }

    let query = format!(
        "{} WHERE {} ORDER BY posted DESC LIMIT {}",
        select,
        where_parts.join(" AND "),
        limit
    );
    client.query_rows(&query)
}

fn build_sponsored_date_sql(date_marker: &str) -> Option<String> {
    let tuples = parse_date_tuple(date_marker);
    if !tuples.is_empty() {
        let mut conds = Vec::new();
        for (y, m_opt, d_opt) in tuples {
            let y_pat = format!("%{y}%");
            let y_lit = sql_literal(&y_pat);
            let clause = match (m_opt, d_opt) {
                (Some(m), Some(d)) => {
                    let m_re = if m < 10 { format!("0?{m}") } else { format!("{m}") };
                    let d_re = if d < 10 { format!("0?{d}") } else { format!("{d}") };
                    let re = format!("{y}[^0-9]{{0,2}}{m_re}[^0-9]{{0,2}}{d_re}");
                    let re_lit = sql_literal(&re);
                    format!("((title ILIKE {y_lit} OR title_jpn ILIKE {y_lit}) AND (title ~* {re_lit} OR title_jpn ~* {re_lit}))")
                }
                (Some(m), None) => {
                    let m_re = if m < 10 { format!("0?{m}") } else { format!("{m}") };
                    let re = format!("{y}[^0-9]{{0,2}}{m_re}");
                    let re_lit = sql_literal(&re);
                    format!("((title ILIKE {y_lit} OR title_jpn ILIKE {y_lit}) AND (title ~* {re_lit} OR title_jpn ~* {re_lit}))")
                }
                _ => format!("(title ILIKE {y_lit} OR title_jpn ILIKE {y_lit})"),
            };
            if !conds.contains(&clause) {
                conds.push(clause);
            }
        }
        if !conds.is_empty() {
            return Some(format!("({})", conds.join(" OR ")));
        }
    }
    let tolerant_date: String = date_marker
        .chars()
        .map(|c| if matches!(c, '-' | '.' | '_' | '/' | ' ' | '年' | '月' | '日') { '%' } else { c })
        .collect();
    if tolerant_date.trim_matches('%').is_empty() {
        return None;
    }
    let date_pat = format!("%{tolerant_date}%");
    Some(format!(
        "(title ILIKE {0} OR title_jpn ILIKE {0})",
        sql_literal(&date_pat)
    ))
}

fn search_sponsored_pack(
    client: &mut PgClient,
    author_condition: Option<&str>,
    platforms: &[String],
    date_marker: Option<&str>,
) -> Result<Vec<QueryRow>, String> {
    let select = "SELECT gid::text AS gid, token::text AS token, title::text AS title, title_jpn::text AS title_jpn, category::text AS category, uploader::text AS uploader, thumb::text AS thumb, posted::text AS posted, tags::text AS tags FROM gallery";
    let mut all_rows = Vec::new();
    let mut seen_gids = std::collections::HashSet::new();

    let plat_cond = if !platforms.is_empty() {
        Some(platforms
            .iter()
            .map(|p| {
                let pattern = format!("%{}%", p.to_ascii_lowercase());
                format!(
                    "(title ILIKE {0} OR title_jpn ILIKE {0})",
                    sql_literal(&pattern)
                )
            })
            .collect::<Vec<_>>()
            .join(" OR "))
    } else {
        None
    };

    let date_cond = date_marker.and_then(build_sponsored_date_sql);

    let mut run_query = |where_parts: Vec<String>, limit: usize, rows: &mut Vec<QueryRow>, seen: &mut std::collections::HashSet<String>| {
        if where_parts.is_empty() { return; }
        let query = format!(
            "{} WHERE {} ORDER BY posted DESC LIMIT {}",
            select,
            where_parts.join(" AND "),
            limit
        );
        if let Ok(r) = client.query_rows(&query) {
            for row in r {
                let gid = row_string(&row, "gid");
                if !gid.is_empty() && seen.insert(gid) {
                    rows.push(row);
                }
            }
        }
    };

    // Tier 1 (T1): 作者 + 平台 + 年份/日期
    if let (Some(auth), Some(ref plat), Some(ref date)) = (author_condition, &plat_cond, &date_cond) {
        run_query(vec![auth.to_string(), format!("({plat})"), date.clone()], 25, &mut all_rows, &mut seen_gids);
    }

    // Tier 2 (T2): 作者 + 平台（跨年份召回该作者的全部赞助图包）
    if let (Some(auth), Some(ref plat)) = (author_condition, &plat_cond) {
        run_query(vec![auth.to_string(), format!("({plat})")], 30, &mut all_rows, &mut seen_gids);
    }

    // Tier 3 (T3): 作者 + 年份/日期（前两级无结果时兜底）
    if all_rows.is_empty() {
        if let (Some(auth), Some(ref date)) = (author_condition, &date_cond) {
            run_query(vec![auth.to_string(), date.clone()], 25, &mut all_rows, &mut seen_gids);
        }
    }

    // Tier 4 (T4): 作者通用赞助图包检索（无结果时兜底）
    if all_rows.is_empty() {
        if let Some(auth) = author_condition {
            let generic_sources = "(title ILIKE '%patreon%' OR title_jpn ILIKE '%patreon%' OR title ILIKE '%fanbox%' OR title_jpn ILIKE '%fanbox%' OR title ILIKE '%fantia%' OR title_jpn ILIKE '%fantia%')";
            run_query(vec![auth.to_string(), generic_sources.to_string()], 30, &mut all_rows, &mut seen_gids);
        }
    }

    Ok(all_rows)
}

fn search_by_trigram(
    client: &mut PgClient,
    core: &str,
    author_condition: Option<&str>,
) -> Result<Vec<QueryRow>, String> {
    let select = "SELECT gid::text AS gid, token::text AS token, title::text AS title, title_jpn::text AS title_jpn, category::text AS category, uploader::text AS uploader, thumb::text AS thumb, posted::text AS posted, tags::text AS tags FROM gallery";
    let core_literal = sql_literal(core);
    let mut where_clause = format!("(title % {core_literal} OR title_jpn % {core_literal})");
    if let Some(auth) = author_condition {
        where_clause = format!("{} AND {}", auth, where_clause);
    }
    let query = format!(
        "{} WHERE {} ORDER BY GREATEST(similarity(title, {core_literal}), similarity(title_jpn, {core_literal})) DESC, posted DESC LIMIT 10",
        select, where_clause
    );
    client.query_rows(&query)
}

fn search_by_title_shards(
    client: &mut PgClient,
    shards: &[String],
    author_condition: Option<&str>,
    limit: usize,
) -> Result<Vec<QueryRow>, String> {
    if shards.is_empty() {
        return Ok(Vec::new());
    }

    let select = "SELECT gid::text AS gid, token::text AS token, title::text AS title, title_jpn::text AS title_jpn, category::text AS category, uploader::text AS uploader, thumb::text AS thumb, posted::text AS posted, tags::text AS tags FROM gallery";

    let mut where_conditions = Vec::new();
    let mut score_cases = Vec::new();

    for shard in shards {
        let pattern = format!("%{shard}%");
        let lit = sql_literal(&pattern);
        let cond = format!("(title ILIKE {0} OR title_jpn ILIKE {0})", lit);
        score_cases.push(format!("(CASE WHEN {cond} THEN 1 ELSE 0 END)"));
        where_conditions.push(cond);
    }

    let shard_or_clause = format!("({})", where_conditions.join(" OR "));
    let score_expr = score_cases.join(" + ");

    let where_clause = if let Some(auth) = author_condition {
        format!("{} AND {}", auth, shard_or_clause)
    } else {
        shard_or_clause
    };

    let query = format!(
        "{} WHERE {} ORDER BY ({}) DESC, posted DESC LIMIT {}",
        select, where_clause, score_expr, limit
    );

    client.query_rows(&query)
}

fn generate_title_shards(title: &str) -> Vec<String> {
    const COMMON_STOPWORDS: &[&str] = &[
        "ちゃん", "ちやん", "くん", "さん", "さま", "様", "先生", "ちゃんと",
        "オリジナル", "同人誌", "同人cg集", "成年コミック", "見本", "sample",
        "fanbox", "patreon", "fantia", "pixiv", "the", "and", "for"
    ];

    let cleaned: String = title
        .chars()
        .map(|c| {
            if matches!(c, '"' | '\'' | '“' | '”' | '‘' | '’' | '「' | '」' | '【' | '】'
                | '（' | '）' | '(' | ')' | '-' | '—' | '·' | '・' | '、' | '。'
                | '！' | '？' | '!' | '?' | '~' | '～' | '︱' | '｜' | '|'
                | '+' | '★' | '☆' | '♡' | '♥' | '♪' | '&' | '/' | '／')
            {
                ' '
            } else {
                c
            }
        })
        .collect();

    let mut shards = Vec::new();

    // 1. Western words (length >= 3)
    let mut cur_word = String::new();
    for c in cleaned.chars() {
        if c.is_ascii_alphabetic() {
            cur_word.push(c);
        } else {
            if cur_word.chars().count() >= 3 {
                let lower = cur_word.to_ascii_lowercase();
                if !COMMON_STOPWORDS.contains(&lower.as_str()) && !shards.contains(&cur_word) {
                    shards.push(cur_word.clone());
                }
            }
            cur_word.clear();
        }
    }
    if cur_word.chars().count() >= 3 {
        let lower = cur_word.to_ascii_lowercase();
        if !COMMON_STOPWORDS.contains(&lower.as_str()) && !shards.contains(&cur_word) {
            shards.push(cur_word);
        }
    }

    // 2. Continuous CJK chunks (strictly >= 3 chars so pg_trgm GIN index is always used)
    let mut push_cjk_chunk = |chunk: &str| {
        let chars: Vec<char> = chunk.chars().collect();
        let c_len = chars.len();
        if c_len >= 3 && !COMMON_STOPWORDS.contains(&chunk) {
            if !shards.iter().any(|s| s == chunk) {
                shards.push(chunk.to_string());
            }
            if c_len >= 6 {
                let p3: String = chars[..3].iter().collect();
                let p4: String = chars[..4].iter().collect();
                let s3: String = chars[c_len - 3..].iter().collect();
                let s4: String = chars[c_len - 4..].iter().collect();
                for s in [p3, p4, s3, s4] {
                    if !COMMON_STOPWORDS.contains(&s.as_str()) && s.chars().count() >= 3 && !shards.contains(&s) {
                        shards.push(s);
                    }
                }
            }
        }
    };

    let mut cur_cjk = String::new();
    for c in cleaned.chars() {
        if contains_japanese_or_cjk(&c.to_string()) {
            cur_cjk.push(c);
        } else if !cur_cjk.is_empty() {
            push_cjk_chunk(&cur_cjk);
            cur_cjk.clear();
        }
    }
    if !cur_cjk.is_empty() {
        push_cjk_chunk(&cur_cjk);
    }

    shards
}

fn dedup_shards_for_unauthored_sql(shards: &[String]) -> Vec<String> {
    const GENERIC_TAIL_SHARDS: &[&str] = &[
        "をつくる", "くる話", "をつくる話", "な漫画", "ちな漫画", "えっちな",
        "のはなし", "のお話", "まとめ", "イラスト",
    ];
    let filtered: Vec<&String> = shards
        .iter()
        .filter(|s| s.chars().count() >= 3 && !GENERIC_TAIL_SHARDS.contains(&s.as_str()))
        .collect();
    let mut minimal = Vec::new();
    for &cand in &filtered {
        let has_shorter_sub = filtered.iter().any(|&other| {
            other != cand && other.chars().count() < cand.chars().count() && cand.contains(other.as_str())
        });
        if !has_shorter_sub && !minimal.contains(cand) {
            minimal.push(cand.clone());
        }
    }
    if minimal.is_empty() {
        shards.iter().filter(|s| s.chars().count() >= 3).take(4).cloned().collect()
    } else {
        minimal
    }
}

fn min_substring_edit_distance(query: &str, target: &str) -> usize {
    let q: Vec<char> = query.chars().collect();
    let t: Vec<char> = target.chars().collect();
    let m = q.len();
    let n = t.len();

    if m == 0 {
        return 0;
    }
    if n == 0 {
        return m;
    }
    if n + 3 < m {
        return m;
    }

    // 半全局拟合对齐（Semiglobal Fitting Alignment）：前导和尾部字符代价为 0
    let mut prev = vec![0usize; n + 1];
    let mut curr = vec![0usize; n + 1];

    for i in 1..=m {
        curr[0] = i;
        let q_char = q[i - 1];
        for j in 1..=n {
            let t_char = t[j - 1];
            let cost = if q_char == t_char { 0 } else { 1 };
            curr[j] = (prev[j] + 1)
                .min(curr[j - 1] + 1)
                .min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }

    let mut min_dist = usize::MAX;
    for &d in &prev {
        if d < min_dist {
            min_dist = d;
        }
    }
    min_dist
}

fn extract_numeric_runs_no_leading_zeros(norm: &str) -> Vec<String> {
    let mut runs = Vec::new();
    let mut cur = String::new();
    for c in norm.chars() {
        if c.is_ascii_digit() {
            cur.push(c);
        } else if !cur.is_empty() {
            let trimmed = cur.trim_start_matches('0');
            runs.push(if trimmed.is_empty() {
                "0".to_string()
            } else {
                trimmed.to_string()
            });
            cur.clear();
        }
    }
    if !cur.is_empty() {
        let trimmed = cur.trim_start_matches('0');
        runs.push(if trimmed.is_empty() {
            "0".to_string()
        } else {
            trimmed.to_string()
        });
    }
    runs
}

fn has_conflicting_numeric_runs(query_norm: &str, cand_norm: &str) -> bool {
    let q_nums = extract_numeric_runs_no_leading_zeros(query_norm);
    if q_nums.is_empty() {
        return false;
    }
    let c_nums = extract_numeric_runs_no_leading_zeros(cand_norm);
    if c_nums.is_empty() {
        return false;
    }
    q_nums.iter().any(|qn| !c_nums.iter().any(|cn| cn == qn))
}

fn extract_volume_runs_no_leading_zeros(norm: &str) -> Vec<String> {
    let chars: Vec<char> = norm.chars().collect();
    let mut runs = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_digit() {
            let start = i;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
            let num_str: String = chars[start..i].iter().collect();
            let trimmed = num_str.trim_start_matches('0');
            let mut token = if trimmed.is_empty() {
                "0".to_string()
            } else {
                trimmed.to_string()
            };
            // 若紧跟单个 ASCII 字母且位于结尾或后面不是字母，识别为子卷号（如 "4c" / "2b"）
            if i < chars.len()
                && chars[i].is_ascii_alphabetic()
                && (i + 1 == chars.len() || !chars[i + 1].is_ascii_alphabetic())
            {
                token.push(chars[i].to_ascii_lowercase());
                i += 1;
            }
            runs.push(token);
        } else {
            i += 1;
        }
    }
    runs
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum VolumeSpec {
    None,
    Single(u32, Option<char>),
    Range(u32, u32),
}

static RE_VOL_RANGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[\s\-_~～〜・·/／「」『』\[\]()（）])(?:(?:vol\.?|volume|part|ch\.?|chapter|ep\.?|episode|no\.?|#|第)\s*)?(\d{1,3})\s*[-~～〜]\s*(\d{1,3})\s*(?:巻|卷|話|话|章|部|集)?(?:$|[\s\-_~～〜・·/／「」『』\[\]()（）!！?？])").unwrap()
});

static RE_VOL_EXPLICIT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[\s\-_~～〜・·/／「」『』\[\]()（）])(?:(?:vol\.?|volume|part|ch\.?|chapter|ep\.?|episode|no\.?|#)\s{0,2}|第\s?)(\d{1,4})([a-zA-Z])?(?:\s*(?:巻|卷|話|话|章|部|集))?(?:$|[\s\-_~～〜・·/／「」『』\[\]()（）!！?？])").unwrap()
});

static RE_VOL_TRAILING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(\d{1,4})([a-zA-Z])?\s*(?:巻|卷|話|话|章|部|集)?\s*$").unwrap()
});

static RE_VOL_ROMAN_EXPLICIT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[\s\-_~～〜・·/／「」『』\[\]()（）])(?:(?:vol\.?|volume|part|ch\.?|chapter|ep\.?|episode|no\.?|#)\s{0,2}|第\s?)(XII|XI|IX|VIII|VII|VI|IV|III|II|X|V|I)(?:\s*(?:巻|卷|話|话|章|部|集))?(?:$|[\s\-_~～〜・·/／「」『』\[\]()（）!！?？])").unwrap()
});

static RE_VOL_ROMAN_TRAILING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(XII|XI|IX|VIII|VII|VI|IV|III|II|X|V|I)\s*(?:巻|卷|話|话|章|部|集)?\s*$").unwrap()
});

fn parse_roman_numeral_value(token: &str) -> Option<u32> {
    match token.trim().to_ascii_uppercase().as_str() {
        "I" => Some(1),
        "II" => Some(2),
        "III" => Some(3),
        "IV" => Some(4),
        "V" => Some(5),
        "VI" => Some(6),
        "VII" => Some(7),
        "VIII" => Some(8),
        "IX" => Some(9),
        "X" => Some(10),
        "XI" => Some(11),
        "XII" => Some(12),
        _ => None,
    }
}

fn is_unicode_roman_char(c: char) -> bool {
    ('\u{2160}'..='\u{216B}').contains(&c) || ('\u{2170}'..='\u{217B}').contains(&c)
}

fn is_circled_number_char(c: char) -> bool {
    ('\u{2460}'..='\u{2473}').contains(&c)
}

fn normalize_raw_for_volume_parse(raw: &str) -> (String, bool) {
    let mut out = String::with_capacity(raw.len());
    let mut had_unicode_roman = false;
    for c in raw.chars() {
        if is_unicode_roman_char(c) {
            had_unicode_roman = true;
            if let Some(exp) = expand_variant_numeral_char(c) {
                if !out.ends_with(|ch: char| ch.is_whitespace()) {
                    out.push(' ');
                }
                out.push_str(&exp.to_ascii_uppercase());
            }
        } else if is_circled_number_char(c) {
            if let Some(exp) = expand_variant_numeral_char(c) {
                if !out.ends_with(|ch: char| ch.is_whitespace()) {
                    out.push(' ');
                }
                out.push_str(exp);
            }
        } else {
            let code = c as u32;
            if (0xFF10..=0xFF19).contains(&code)
                || (0xFF21..=0xFF3A).contains(&code)
                || (0xFF41..=0xFF5A).contains(&code)
            {
                out.push(char::from_u32(code - 0xFEE0).unwrap_or(c));
            } else if code == 0x3000 {
                out.push(' ');
            } else {
                out.push(c);
            }
        }
    }
    (out, had_unicode_roman)
}

/// 检索侧剥离存在多写法差异的卷号（罗马数字 Ⅰ~Ⅻ / I~XII、带圈数字 ①~⑳、全角数字末尾卷号），
/// 让同一系列的不同写法全部进入候选池，再由内存评分阶段按 III == Ⅲ == 3 精确排优。
fn strip_variant_volume_for_search(title: &str) -> String {
    let trimmed = title.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let has_variant_unicode = trimmed.chars().any(|c| {
        is_unicode_roman_char(c)
            || is_circled_number_char(c)
            || (0xFF10..=0xFF19).contains(&(c as u32))
    });
    let clean_tail = trimmed
        .trim_end_matches(|c: char| matches!(c, '!' | '！' | '?' | '？' | '♡' | '♥' | '★' | '☆' | '♪'))
        .trim_end();

    let (norm_raw, had_u_roman) = normalize_raw_for_volume_parse(clean_tail);
    let mut candidate_base: Option<String> = None;

    // 1. 显式罗马卷号（如 Vol.III / Part Ⅲ / 第Ⅱ話）
    if let Some(caps) = RE_VOL_ROMAN_EXPLICIT.captures(&norm_raw) {
        let full = caps.get(0).unwrap();
        let stripped = format!("{} {}", &norm_raw[..full.start()], &norm_raw[full.end()..]);
        candidate_base = Some(collapse_spaces(&stripped));
    } else if let Some(caps) = RE_VOL_ROMAN_TRAILING.captures(&norm_raw) {
        // 2. 末尾罗马卷号（如 全部君のせいだ。 Ⅲ / 全部君のせいだ。III / Title IV）
        let full = caps.get(0).unwrap();
        let rom_str = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let before = &norm_raw[..full.start()];
        let prev_char = before.chars().next_back();
        let separated = prev_char.map_or(false, |c| !c.is_ascii_alphabetic());
        let allow_single = had_u_roman
            || rom_str.len() >= 2
            || (rom_str == "I" && separated);
        if separated && allow_single {
            let base = before
                .trim_end_matches(|c: char| {
                    c.is_whitespace() || matches!(c, '。' | '.' | '-' | '_' | '~' | '～' | '・' | '·')
                })
                .trim()
                .to_string();
            candidate_base = Some(base);
        }
    } else if has_variant_unicode {
        // 3. 含带圈数字 ①~⑳ 或全角数字的末尾卷号
        if let Some(caps) = RE_VOL_TRAILING.captures(&norm_raw) {
            let full = caps.get(0).unwrap();
            let before = norm_raw[..full.start()]
                .trim_end_matches(|c: char| {
                    c.is_whitespace() || matches!(c, '。' | '.' | '-' | '_' | '~' | '～' | '・' | '·')
                })
                .trim()
                .to_string();
            candidate_base = Some(before);
        } else {
            // 句中独立带圈数字/Unicode 罗马数字兜底去除
            let stripped: String = trimmed
                .chars()
                .map(|c| if is_unicode_roman_char(c) || is_circled_number_char(c) { ' ' } else { c })
                .collect();
            candidate_base = Some(collapse_spaces(&stripped));
        }
    }

    if let Some(base) = candidate_base {
        let base_norm = normalize_string(&base);
        let is_cjk = contains_japanese_or_cjk(&base_norm);
        let len = base_norm.chars().count();
        if (is_cjk && len >= 2) || (!is_cjk && len >= 4) {
            return base;
        }
    }
    trimmed.to_string()
}

fn extract_volume_spec_and_base(raw_title: &str) -> (VolumeSpec, String) {
    let trimmed_orig = raw_title.trim();
    if trimmed_orig.is_empty() {
        return (VolumeSpec::None, String::new());
    }
    let (norm_buf, had_unicode_roman) = normalize_raw_for_volume_parse(trimmed_orig);
    let trimmed = norm_buf.trim();

    // 1. 检查区间合集（如 1-3、1~3、Vol.1-3、第1-3話），排除年份与日期
    if let Some(caps) = RE_VOL_RANGE.captures(trimmed) {
        let full = caps.get(0).unwrap();
        let s_str = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let e_str = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        if let (Ok(s), Ok(e)) = (s_str.parse::<u32>(), e_str.parse::<u32>()) {
            let matched_text = full.as_str().trim();
            if s >= 1 && s < e && e - s <= 20 && !is_date_token(matched_text) {
                let mut stripped = String::with_capacity(trimmed.len());
                stripped.push_str(&trimmed[..full.start()]);
                stripped.push(' ');
                stripped.push_str(&trimmed[full.end()..]);
                return (VolumeSpec::Range(s, e), normalize_string(&stripped));
            }
        }
    }

    // 2. 再检查显式前缀卷号（如 Vol.4、Vol 04、Vol.4c、Part 2、第3話、#2；以及 Vol.III / 第Ⅲ話）
    if let Some(caps) = RE_VOL_EXPLICIT.captures(trimmed) {
        let full = caps.get(0).unwrap();
        let num_str = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let sub_char = caps
            .get(2)
            .and_then(|m| m.as_str().chars().next())
            .map(|c| c.to_ascii_lowercase());
        if let Ok(num) = num_str.parse::<u32>() {
            if !(1970..=2099).contains(&num) {
                let mut stripped = String::with_capacity(trimmed.len());
                stripped.push_str(&trimmed[..full.start()]);
                stripped.push(' ');
                stripped.push_str(&trimmed[full.end()..]);
                return (VolumeSpec::Single(num, sub_char), normalize_string(&stripped));
            }
        }
    }

    if let Some(caps) = RE_VOL_ROMAN_EXPLICIT.captures(trimmed) {
        let full = caps.get(0).unwrap();
        let rom_str = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        if let Some(num) = parse_roman_numeral_value(rom_str) {
            let mut stripped = String::with_capacity(trimmed.len());
            stripped.push_str(&trimmed[..full.start()]);
            stripped.push(' ');
            stripped.push_str(&trimmed[full.end()..]);
            let base_norm = normalize_string(&stripped);
            if base_norm.chars().count() >= 2 {
                return (VolumeSpec::Single(num, None), base_norm);
            }
        }
    }

    // 3. 最后检查标题末尾的阿拉伯数字卷号（如 幼馴染3、CL-orz 40、Neko Neko Note 4c、作品①），排除 +1 / 5/5 / 6p / 4k / 日期 / 2000人
    let clean_tail = trimmed.trim_end_matches(|c: char| matches!(c, '!' | '！' | '?' | '？' | '♡' | '♥' | '★' | '☆' | '♪'));
    if let Some(caps) = RE_VOL_TRAILING.captures(clean_tail) {
        let full = caps.get(0).unwrap();
        let num_m = caps.get(1).unwrap();
        let num_str = num_m.as_str();
        let sub_char = caps
            .get(2)
            .and_then(|m| m.as_str().chars().next())
            .map(|c| c.to_ascii_lowercase());
        let before = &clean_tail[..full.start()];
        let prev_char = before.chars().next_back();
        let is_page_or_unit = matches!(sub_char, Some('p') | Some('k'));
        let is_plus_or_frac = matches!(prev_char, Some('+') | Some('/') | Some('／') | Some('×') | Some('*'));
        let before_ends_with_date_sep = matches!(prev_char, Some('-') | Some('.') | Some('/'))
            && before
                .trim_end_matches(|c| matches!(c, '-' | '.' | '/'))
                .rsplit(|c: char| c.is_whitespace() || matches!(c, '[' | ']' | '(' | ')'))
                .next()
                .map_or(false, |tok| is_valid_year4(tok) || is_date_token(tok));

        if !before.trim().is_empty() && !is_page_or_unit && !is_plus_or_frac && !before_ends_with_date_sep {
            if let Ok(num) = num_str.parse::<u32>() {
                if !(1970..=2099).contains(&num) {
                    let base_norm = normalize_string(before);
                    if base_norm.chars().count() >= 2 {
                        return (VolumeSpec::Single(num, sub_char), base_norm);
                    }
                }
            }
        }
    }

    // 4. 检查标题末尾的罗马数字卷号（如 全部君のせいだ。 Ⅲ / 全部君のせいだ。III / 全部君のせいだ。I / Title IV）
    if let Some(caps) = RE_VOL_ROMAN_TRAILING.captures(clean_tail) {
        let full = caps.get(0).unwrap();
        let rom_str = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let before = &clean_tail[..full.start()];
        let prev_char = before.chars().next_back();
        let separated = prev_char.map_or(false, |c| !c.is_ascii_alphabetic());
        // 避免误伤 "Project X" / "Gundam V" 等单字母结尾词：单字母 V/X 仅在来自 Unicode 罗马字符（Ⅴ/Ⅹ）时放行，
        // 单字母 I 及多字母 II..XII 在非拉丁字母分隔符后均可识别为卷号。
        let roman_allowed = had_unicode_roman
            || rom_str.len() >= 2
            || (rom_str == "I" && separated);
        if separated && roman_allowed && !before.trim().is_empty() {
            if let Some(num) = parse_roman_numeral_value(rom_str) {
                let base_norm = normalize_string(before);
                if base_norm.chars().count() >= 2 {
                    return (VolumeSpec::Single(num, None), base_norm);
                }
            }
        }
    }

    (VolumeSpec::None, normalize_string(trimmed))
}

/// 隔离分卷后的独立卷号打分：返回 `(volume_score_delta, is_volume_conflict)`。
/// - 双方均无卷号时返回 `(0, false)`，不改变非分卷标题的既有分值；
/// - 卷号冲突时仍允许同系列分卷进入候选池（由大幅分差排在目标卷下方），但阻断提前高置信截断；
/// - 合集区间（如 `1-3` / `1~3`）若无精确合集匹配，优先排给首卷 `1`（或无卷号第 1 卷），次级按顺序排给 `2`、`3`。
fn evaluate_volume_score(input_vol: &VolumeSpec, cand_vol: &VolumeSpec) -> (i64, bool) {
    match (input_vol, cand_vol) {
        (VolumeSpec::None, VolumeSpec::None) => (0, false),
        (VolumeSpec::Single(a, sa), VolumeSpec::Single(b, sb)) => {
            if a == b && sa == sb {
                (2500, false)
            } else if a == b {
                // 同主卷不同子卷（如 4 vs 4c、4a vs 4c）：明显优于无关卷号，但不触发高置信提前截断
                (-500, true)
            } else {
                (-3500, true)
            }
        }
        (VolumeSpec::None, VolumeSpec::Single(1, None)) => (-200, false),
        (VolumeSpec::Single(1, None), VolumeSpec::None) => (2000, false),
        (VolumeSpec::Range(s1, e1), VolumeSpec::Range(s2, e2)) => {
            if s2 <= s1 && e2 >= e1 {
                (2500, false)
            } else if s2 <= e1 && e2 >= s1 {
                (900, true)
            } else {
                (-3500, true)
            }
        }
        (VolumeSpec::Range(s, e), VolumeSpec::Single(v, sub)) => {
            if v == s && sub.is_none() {
                // 合集 1-3 缺合集时优先排给第 1 卷
                (1200, true)
            } else if v >= s && v <= e {
                // 次级按卷号递增顺序排给 2、3...
                let offset = (*v - *s) as i64;
                let sub_penalty = if sub.is_some() { 50 } else { 0 };
                ((900 - offset * 100 - sub_penalty).max(200), true)
            } else {
                (-3500, true)
            }
        }
        (VolumeSpec::Range(s, _), VolumeSpec::None) => {
            if *s == 1 {
                // 无卷号通常代表第 1 卷，合集 1-3 缺合集时与 1 卷同属第一优先级兜底
                (1200, true)
            } else {
                (-3500, true)
            }
        }
        (VolumeSpec::Single(v, _), VolumeSpec::Range(s, e)) => {
            if v >= s && v <= e {
                (600, true)
            } else {
                (-3500, true)
            }
        }
        (VolumeSpec::None, VolumeSpec::Range(s, _)) => {
            if *s == 1 {
                (400, true)
            } else {
                (-3500, true)
            }
        }
        // 其余跨卷冲突（如无卷号 vs 3卷，或 4c vs 无卷号）
        _ => (-3500, true),
    }
}

fn has_conflicting_volume_runs(query_norm: &str, cand_norm: &str) -> bool {
    let q_vols = extract_volume_runs_no_leading_zeros(query_norm);
    let c_vols = extract_volume_runs_no_leading_zeros(cand_norm);
    if q_vols.is_empty() && c_vols.is_empty() {
        return false;
    }
    if !q_vols.is_empty() && c_vols.is_empty() {
        return q_vols.iter().any(|v| v != "1");
    }
    if q_vols.is_empty() && !c_vols.is_empty() {
        return c_vols.iter().any(|v| v != "1");
    }
    q_vols.iter().any(|qv| !c_vols.iter().any(|cv| cv == qv))
}

fn extract_main_numeric_volume_tokens(main_title: &str) -> Vec<String> {
    let mut out = Vec::new();
    for token in main_title.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '-' | '_'
                    | '～'
                    | '~'
                    | '、'
                    | '，'
                    | '·'
                    | '・'
                    | '／'
                    | '/'
                    | '︱'
                    | '｜'
                    | '|'
                    | '「'
                    | '」'
                    | '『'
                    | '』'
                    | '.'
                    | '#'
                    | '!'
                    | '！'
                    | '?'
                    | '？'
            )
    }) {
        let len = token.len();
        let is_pure_num = (1..=4).contains(&len)
            && token.chars().all(|c| c.is_ascii_digit())
            && !is_date_token(token);
        let is_num_letter_vol = (2..=4).contains(&len) && {
            let bytes = token.as_bytes();
            bytes[..len - 1].iter().all(|b| b.is_ascii_digit())
                && bytes[len - 1].is_ascii_alphabetic()
        };
        if is_pure_num || is_num_letter_vol {
            let s = token.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

fn fuzzy_match_title_tolerance_with_auth(
    query_norm: &str,
    db_norm_title: &str,
    db_norm_title_jpn: &str,
    author_matched: bool,
) -> Option<usize> {
    let q_len = query_norm.chars().count();
    let is_cjk = contains_japanese_or_cjk(query_norm);
    let min_len = if author_matched {
        4
    } else if is_cjk {
        6
    } else {
        8
    };
    if q_len < min_len {
        return None;
    }

    let max_allowed_edits = if q_len < 10 {
        1
    } else if q_len < 14 {
        2
    } else {
        3
    };

    let dist_jpn = if !db_norm_title_jpn.is_empty()
        && !has_conflicting_numeric_runs(query_norm, db_norm_title_jpn)
    {
        min_substring_edit_distance(query_norm, db_norm_title_jpn)
    } else {
        usize::MAX
    };

    let dist_title = if !db_norm_title.is_empty()
        && !has_conflicting_numeric_runs(query_norm, db_norm_title)
    {
        min_substring_edit_distance(query_norm, db_norm_title)
    } else {
        usize::MAX
    };

    let min_dist = dist_jpn.min(dist_title);
    if min_dist <= max_allowed_edits {
        Some(min_dist)
    } else {
        None
    }
}

#[allow(dead_code)]
fn fuzzy_match_title_tolerance(
    query_norm: &str,
    db_norm_title: &str,
    db_norm_title_jpn: &str,
) -> Option<usize> {
    fuzzy_match_title_tolerance_with_auth(query_norm, db_norm_title, db_norm_title_jpn, true)
}

// --- 核心检索控制与降级多路聚合 ---

const SLICE_STOPWORDS_RAW: &[&str] = &[
    "えっちな漫画", "同人cg集", "成年コミック", "イラスト集",
    "オリジナル", "ちゃんと", "総集編", "最終話", "番外編", "完全版", "新装版", "修正版",
    "ちゃん", "ちやん", "同人誌", "おまけ", "cg集", "前編", "後編", "再録", "見本", "漫画",
    "sample", "only", "くん", "さん", "さま", "先生", "様",
];

static NORM_SLICE_STOPWORDS: LazyLock<HashSet<String>> = LazyLock::new(|| {
    SLICE_STOPWORDS_RAW.iter().map(|s| normalize_string(s)).collect()
});

#[allow(dead_code)]
static NORM_RELEVANCE_STOPWORDS_ORDERED: LazyLock<Vec<String>> = LazyLock::new(|| {
    let mut v: Vec<String> = SLICE_STOPWORDS_RAW.iter().map(|s| normalize_string(s)).filter(|s| !s.is_empty()).collect();
    v.sort_by(|a, b| b.chars().count().cmp(&a.chars().count()));
    v.dedup();
    v
});

const EXTRA_TOKEN_GROUPS: &[&[&str]] = &[
    &["買動漫", "买动漫"],
    &["全裸"],
    &["白虎", "无毛"],
    &["有毛", "陰毛"],
    &["有口罩"],
    &["黑丝"],
];

static NORM_EXTRA_TOKEN_GROUPS: LazyLock<Vec<Vec<String>>> = LazyLock::new(|| {
    EXTRA_TOKEN_GROUPS
        .iter()
        .map(|grp| grp.iter().map(|t| normalize_string(t)).collect())
        .collect()
});

fn is_stopword_or_version_slice(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() || is_version_only(trimmed) || is_common_tag(trimmed) || is_date_token(trimmed) {
        return true;
    }
    let norm = normalize_string(trimmed);
    NORM_SLICE_STOPWORDS.contains(&norm)
}

fn evaluate_slice_and_kw_match_single(
    context: &TitleSearchContext,
    cand_norm_main: &str,
    cand_norm_core: &str,
    author_matched: bool,
) -> (bool, bool, bool) {
    if cand_norm_main.is_empty() && cand_norm_core.is_empty() {
        return (false, false, false);
    }
    let slices = select_ordered_longest_slices(&context.main_title, 4);
    let mut matched_chars = 0usize;
    let mut slice_has_cjk = false;
    let mut any_valid_slice = false;
    let mut seen_slices = BTreeSet::new();

    for s in &slices {
        if is_stopword_or_version_slice(s) {
            continue;
        }
        let norm_s = normalize_string(s);
        let is_cjk = contains_japanese_or_cjk(&norm_s);
        let len = norm_s.chars().count();
        if ((is_cjk && len >= 3) || (!is_cjk && len >= 5))
            && (cand_norm_main.contains(&norm_s) || cand_norm_core.contains(&norm_s))
        {
            any_valid_slice = true;
            if is_cjk {
                slice_has_cjk = true;
            }
            if seen_slices.insert(norm_s) {
                matched_chars += len;
            }
        }
    }

    let mut partial_kw_match = false;
    let mut kw_matched_chars = 0usize;
    let mut kw_has_cjk = false;
    let mut seen_kws = BTreeSet::new();
    for kw in context.main_title.split(|c: char| {
        c.is_whitespace()
            || matches!(c, '-' | '_' | '～' | '~' | '、' | '，' | '。' | '·' | '・' | '／' | '/' | '︱' | '｜' | '|' | '「' | '」' | '『' | '』')
    }) {
        if kw.chars().count() < 2 || is_stopword_or_version_slice(kw) {
            continue;
        }
        let norm_kw = normalize_string(kw);
        let is_cjk = contains_japanese_or_cjk(&norm_kw);
        let len = norm_kw.chars().count();
        if ((is_cjk && len >= 3) || (!is_cjk && len >= 4))
            && (cand_norm_main.contains(&norm_kw) || cand_norm_core.contains(&norm_kw))
        {
            partial_kw_match = true;
            if is_cjk {
                kw_has_cjk = true;
            }
            if seen_kws.insert(norm_kw) {
                kw_matched_chars += len;
            }
        }
    }

    let main_len = context.normalized_main_title.chars().count().max(1);
    let best_cov = matched_chars.max(kw_matched_chars);
    let is_cjk_main = contains_japanese_or_cjk(&context.normalized_main_title);
    let min_unauth_chars = if is_cjk_main { 5 } else { 8 };

    let strong_allowed = if author_matched {
        let slice_min = if slice_has_cjk { 5 } else { 8 };
        let kw_min = if kw_has_cjk { 5 } else { 8 };
        let high_slice = any_valid_slice
            && (matched_chars >= slice_min || (matched_chars * 100 / main_len) >= 35);
        let high_kw = partial_kw_match
            && (seen_kws.len() >= 2
                || kw_matched_chars >= kw_min
                || (kw_matched_chars * 100 / main_len) >= 40);
        high_slice || high_kw
    } else {
        best_cov >= min_unauth_chars && (best_cov * 100 / main_len) >= 60
    };

    (any_valid_slice, partial_kw_match, strong_allowed)
}

fn evaluate_slice_and_kw_match_both(
    context: &TitleSearchContext,
    cand_main_en: &str,
    cand_core_en: &str,
    cand_main_jp: &str,
    cand_core_jp: &str,
    author_matched: bool,
) -> (bool, bool, bool) {
    let jp = evaluate_slice_and_kw_match_single(context, cand_main_jp, cand_core_jp, author_matched);
    let en = evaluate_slice_and_kw_match_single(context, cand_main_en, cand_core_en, author_matched);
    (jp.0 || en.0, jp.1 || en.1, jp.2 || en.2)
}

#[derive(Clone, Debug)]
struct PreparedDbRow {
    gid: String,
    token: String,
    title: String,
    title_jpn: String,
    category: String,
    uploader: String,
    thumb: String,
    posted: String,
    db_tags: Vec<String>,
    combined_title: String,
    db_combined_norm: String,
    cand_ctx_en: TitleSearchContext,
    cand_ctx_jp: TitleSearchContext,
    sec_flags: (bool, bool, bool, bool, bool, bool, bool),
    lang_flags: (bool, bool, bool, bool),
}

impl PreparedDbRow {
    fn from_row(row: QueryRow) -> Option<Self> {
        let gid = row_string(&row, "gid");
        let token = row_string(&row, "token");
        if gid.is_empty() || token.is_empty() {
            return None;
        }
        let title = html_unescape(&row_string(&row, "title"));
        let title_jpn = html_unescape(&row_string(&row, "title_jpn"));
        let tags_json = row_string(&row, "tags");
        let db_tags = parse_json_string_array(&tags_json);
        let db_norm_title = normalize_string(&title);
        let db_norm_title_jpn = normalize_string(&title_jpn);
        let combined_title = format!("{title} {title_jpn}");
        let db_combined_norm = format!("{db_norm_title} {db_norm_title_jpn}");
        let cand_ctx_en = preprocess_title(&title);
        let cand_ctx_jp = preprocess_title(&title_jpn);
        let sec_flags = match_secondary_flags_slice(&combined_title, &db_tags);
        let lang_flags = match_language_flags_slice(&combined_title, &db_tags);
        Some(Self {
            gid,
            token,
            title,
            title_jpn,
            category: row_string(&row, "category"),
            uploader: row_string(&row, "uploader"),
            thumb: row_string(&row, "thumb"),
            posted: row_string(&row, "posted"),
            db_tags,
            combined_title,
            db_combined_norm,
            cand_ctx_en,
            cand_ctx_jp,
            sec_flags,
            lang_flags,
        })
    }
}

fn evaluate_date_bonus(input_date: Option<&str>, cand_text: &str, has_real_work: bool) -> i64 {
    let Some(date_str) = input_date else {
        return 0;
    };
    let input_dates = parse_date_tuple(date_str);
    let cand_dates = parse_date_tuple(cand_text);
    if input_dates.is_empty() || cand_dates.is_empty() {
        return 0;
    }

    let only_year = input_dates.iter().all(|d| d.1.is_none());
    if only_year {
        if !has_real_work && input_dates.len() == 1 {
            let req_year = input_dates[0].0;
            if cand_dates.iter().all(|(y, _, _)| *y == req_year) {
                return 4500;
            }
        }
        let min_y = cand_dates.iter().map(|d| d.0).min().unwrap();
        let max_y = cand_dates.iter().map(|d| d.0).max().unwrap();
        for &(iy, _, _) in &input_dates {
            if cand_dates.iter().any(|(cy, _, _)| *cy == iy) || (cand_dates.len() >= 2 && iy >= min_y && iy <= max_y) {
                return 3500;
            }
        }
        return 0;
    }

    for &(iy, im, id) in &input_dates {
        for &(cy, cm, cd) in &cand_dates {
            if cy == iy {
                match (im, cm) {
                    (Some(im_val), Some(cm_val)) if im_val == cm_val => match (id, cd) {
                        (Some(id_val), Some(cd_val)) => {
                            if id_val == cd_val {
                                return 3500;
                            }
                        }
                        _ => return 3500,
                    },
                    (None, _) => return 3500,
                    _ => {}
                }
            }
        }
    }
    0
}

fn evaluate_cand_paren_title_match(
    input_norm_main: &str,
    cand_parens_en: &[String],
    cand_parens_jp: &[String],
) -> (i64, bool, bool) {
    if input_norm_main.is_empty() {
        return (0, false, false);
    }
    let in_len = input_norm_main.chars().count().max(1);
    let mut best_score = 0i64;
    let mut strong = false;
    let mut perfect = false;
    for p in cand_parens_en.iter().chain(cand_parens_jp.iter()) {
        let pn = normalize_string(p);
        if pn.is_empty() {
            continue;
        }
        if pn == input_norm_main {
            return (4500, true, true);
        }
        let p_len = pn.chars().count();
        let is_cjk = contains_japanese_or_cjk(&pn);
        if ((is_cjk && p_len >= 3) || (!is_cjk && p_len >= 4))
            && (pn.contains(input_norm_main)
                || (input_norm_main.contains(&pn) && (p_len * 100 / in_len) >= 50))
        {
            best_score = best_score.max(3500);
            strong = true;
            perfect = perfect || false;
        }
    }
    (best_score, strong, perfect)
}

fn evaluate_single_work_title_match(
    ctx: &TitleSearchContext,
    cand_core_en: &str,
    cand_core_jp: &str,
    cand_main_en: &str,
    cand_main_jp: &str,
    cand_raw_main_en: &str,
    cand_raw_main_jp: &str,
    cand_parens_en: &[String],
    cand_parens_jp: &[String],
    cand_title: &str,
    cand_title_jpn: &str,
    author_matched: bool,
) -> (i64, bool, bool, bool, i64, bool) {
    let input_norm_title = &ctx.normalized_core;
    let input_norm_main = &ctx.normalized_main_title;
    if input_norm_title.is_empty() {
        return (0, false, false, false, 0, false);
    }

    let (input_vol, input_base) = extract_volume_spec_and_base(&ctx.main_title);
    let (cand_vol_jp, cand_base_jp) = extract_volume_spec_and_base(cand_raw_main_jp);
    let (cand_vol_en, cand_base_en) = extract_volume_spec_and_base(cand_raw_main_en);

    // 根据标题侧匹配情况选择最合适的候选卷号，避免一侧有卷号另一侧为空时误判
    let (vol_score, vol_conflict) = if !cand_raw_main_jp.is_empty() && !cand_raw_main_en.is_empty() {
        let s_jp = evaluate_volume_score(&input_vol, &cand_vol_jp);
        let s_en = evaluate_volume_score(&input_vol, &cand_vol_en);
        if cand_vol_jp == VolumeSpec::None && cand_vol_en != VolumeSpec::None {
            s_en
        } else if cand_vol_en == VolumeSpec::None && cand_vol_jp != VolumeSpec::None {
            s_jp
        } else if s_jp.0 >= s_en.0 {
            s_jp
        } else {
            s_en
        }
    } else if !cand_raw_main_jp.is_empty() {
        evaluate_volume_score(&input_vol, &cand_vol_jp)
    } else if !cand_raw_main_en.is_empty() {
        evaluate_volume_score(&input_vol, &cand_vol_en)
    } else {
        (0, false)
    };

    let input_len = input_norm_title.chars().count().max(1);
    let is_cjk_core = contains_japanese_or_cjk(input_norm_title);
    let forward_contain_ok = author_matched || (is_cjk_core && input_len >= 3) || input_len >= 5;
    let valid_reverse_contain = |cand_s: &str| -> bool {
        let c_len = cand_s.chars().count();
        let is_cjk = contains_japanese_or_cjk(cand_s);
        ((is_cjk && c_len >= 3) || (!is_cjk && c_len >= 5)) && (c_len * 100 / input_len) >= 40
    };

    let mut score = 0i64;
    let mut strong = false;
    let mut perfect = false;
    let mut fuzzy_high = false;

    if cand_core_en == input_norm_title
        || cand_core_jp == input_norm_title
        || cand_main_en == input_norm_title
        || cand_main_jp == input_norm_title
    {
        score = 8000;
        perfect = true;
        strong = true;
    } else if !cand_core_jp.is_empty()
        && !vol_conflict
        && !has_conflicting_volume_runs(input_norm_title, cand_core_jp)
        && ((cand_core_jp.contains(input_norm_title) && forward_contain_ok)
            || (input_norm_title.contains(cand_core_jp) && valid_reverse_contain(cand_core_jp)))
    {
        score = 6500;
        strong = true;
    } else if !cand_core_en.is_empty()
        && !vol_conflict
        && !has_conflicting_volume_runs(input_norm_title, cand_core_en)
        && ((cand_core_en.contains(input_norm_title) && forward_contain_ok)
            || (input_norm_title.contains(cand_core_en) && valid_reverse_contain(cand_core_en)))
    {
        score = 5000;
        strong = true;
    } else if !input_norm_main.is_empty() {
        let (any_slice_matches, partial_match, slice_kw_strong) = evaluate_slice_and_kw_match_both(
            ctx,
            cand_main_en,
            cand_core_en,
            cand_main_jp,
            cand_core_jp,
            author_matched,
        );

        let base_len = input_base.chars().count();
        let base_is_cjk = contains_japanese_or_cjk(&input_base);
        let base_valid = (base_is_cjk && base_len >= 2) || (!base_is_cjk && base_len >= 4);
        let base_exact_hit = base_valid
            && (!cand_base_jp.is_empty() && cand_base_jp == input_base
                || !cand_base_en.is_empty() && cand_base_en == input_base);
        let base_contain_hit = base_valid
            && (author_matched || (base_is_cjk && base_len >= 3) || base_len >= 5)
            && ((!cand_base_jp.is_empty() && (cand_base_jp.contains(&input_base) || (input_base.contains(&cand_base_jp) && cand_base_jp.chars().count() * 100 / base_len.max(1) >= 50)))
                || (!cand_base_en.is_empty() && (cand_base_en.contains(&input_base) || (input_base.contains(&cand_base_en) && cand_base_en.chars().count() * 100 / base_len.max(1) >= 50))));

        if cand_main_en == input_norm_main || cand_main_jp == input_norm_main {
            score = 4500;
            perfect = true;
            strong = true;
        } else if base_exact_hit {
            // 剥离卷号后基础书名完全一致：允许同系列分卷进入候选池（04==4 / III==Ⅲ 时无冲突，不同卷由 vol_score 拉开排序）
            score = 4500;
            if !vol_conflict {
                perfect = true;
            }
            strong = true;
        } else if (!vol_conflict && (cand_core_en.contains(input_norm_main) || cand_core_jp.contains(input_norm_main)))
            || any_slice_matches
        {
            score = 3500;
            let main_len = input_norm_main.chars().count();
            let is_cjk = contains_japanese_or_cjk(input_norm_main);
            if !vol_conflict && (cand_core_en.contains(input_norm_main) || cand_core_jp.contains(input_norm_main)) {
                let min_cjk = if author_matched { 2 } else { 3 };
                if (is_cjk && main_len >= min_cjk) || main_len > 5 {
                    strong = true;
                }
            } else if slice_kw_strong {
                strong = true;
            }
        } else if base_contain_hit {
            score = 3500;
            strong = true;
        } else {
            if partial_match {
                score = 2500;
                if slice_kw_strong {
                    strong = true;
                }
            } else if let Some(edits) = fuzzy_match_title_tolerance_with_auth(
                input_norm_main.as_str(),
                cand_core_en,
                cand_core_jp,
                author_matched,
            ) {
                score = 3800 - (edits as i64 * 300);
                strong = true;
                let q_len = input_norm_main.chars().count();
                let is_cjk = contains_japanese_or_cjk(input_norm_main);
                if (is_cjk && q_len >= 5) || (!is_cjk && q_len >= 8) {
                    fuzzy_high = true;
                }
            } else if base_valid {
                if let Some(edits) = fuzzy_match_title_tolerance_with_auth(
                    input_base.as_str(),
                    &cand_base_en,
                    &cand_base_jp,
                    author_matched,
                ) {
                    score = 3500 - (edits as i64 * 300);
                    strong = true;
                }
            }
            score += calculate_similarity(&ctx.core, cand_title, cand_title_jpn) * 10;
        }

        // 作者已命中且候选将副标题/主题放在圆括号中时，允许主标题与 post_title_parens 比对
        if author_matched && !strong {
            let (p_score, p_strong, p_perfect) =
                evaluate_cand_paren_title_match(input_norm_main, cand_parens_en, cand_parens_jp);
            if p_strong {
                score = score.max(p_score);
                strong = true;
                perfect = perfect || p_perfect;
            }
        }
    } else {
        score = calculate_similarity(&ctx.core, cand_title, cand_title_jpn) * 10;
    }

    (score, strong, perfect, fuzzy_high, vol_score, vol_conflict)
}

fn evaluate_combined_work_title_match(
    context: &TitleSearchContext,
    sec_ctx_opt: Option<&TitleSearchContext>,
    cand_core_en: &str,
    cand_core_jp: &str,
    cand_main_en: &str,
    cand_main_jp: &str,
    cand_raw_main_en: &str,
    cand_raw_main_jp: &str,
    cand_parens_en: &[String],
    cand_parens_jp: &[String],
    cand_title: &str,
    cand_title_jpn: &str,
    author_matched: bool,
) -> (i64, bool, bool, bool, i64, bool) {
    let p = evaluate_single_work_title_match(
        context,
        cand_core_en,
        cand_core_jp,
        cand_main_en,
        cand_main_jp,
        cand_raw_main_en,
        cand_raw_main_jp,
        cand_parens_en,
        cand_parens_jp,
        cand_title,
        cand_title_jpn,
        author_matched,
    );
    if let Some(sec_ctx) = sec_ctx_opt {
        let s = evaluate_single_work_title_match(
            sec_ctx,
            cand_core_en,
            cand_core_jp,
            cand_main_en,
            cand_main_jp,
            cand_raw_main_en,
            cand_raw_main_jp,
            cand_parens_en,
            cand_parens_jp,
            cand_title,
            cand_title_jpn,
            author_matched,
        );
        let (vol_score, vol_conflict) = if s.0 > p.0 { (s.4, s.5) } else { (p.4, p.5) };
        (p.0.max(s.0), p.1 || s.1, p.2 || s.2, p.3 || s.3, vol_score, vol_conflict)
    } else {
        p
    }
}

fn check_author_match_prepared(
    p: &PreparedDbRow,
    input_artist_parts: &[String],
    input_group: &str,
    input_norm_group: &str,
) -> (bool, bool, bool, bool) {
    let artist_tag_match = input_artist_parts.iter().any(|artist| {
        let normalized = normalize_string(artist);
        if normalized.is_empty() {
            return false;
        }
        tag_value_matches(&p.db_tags, "artist", &normalized)
            || (input_norm_group.is_empty() && tag_value_matches(&p.db_tags, "group", &normalized))
    });
    let artist_text_match = input_artist_parts
        .iter()
        .any(|artist| text_matches_name(&p.combined_title, &p.db_combined_norm, artist));
    let group_tag_match = !input_norm_group.is_empty()
        && tag_value_matches(&p.db_tags, "group", input_norm_group);
    let group_text_match = !input_norm_group.is_empty()
        && text_matches_name(&p.combined_title, &p.db_combined_norm, input_group);
    (artist_tag_match, artist_text_match, group_tag_match, group_text_match)
}

fn prepared_rows_have_confident_match(
    rows: &[PreparedDbRow],
    context: &TitleSearchContext,
    sec_ctx_opt: Option<&TitleSearchContext>,
    raw_title: &str,
    expected_lang: ExpectedLang,
) -> bool {
    prepared_rows_have_confident_match_mode(rows, context, sec_ctx_opt, raw_title, expected_lang, false)
}

fn prepared_rows_have_confident_match_mode(
    rows: &[PreparedDbRow],
    context: &TitleSearchContext,
    sec_ctx_opt: Option<&TitleSearchContext>,
    raw_title: &str,
    expected_lang: ExpectedLang,
    require_perfect_title: bool,
) -> bool {
    if rows.is_empty() {
        return false;
    }

    let (expects_uncensored, expects_textless, expects_colorized, expects_sample, _expects_ongoing, expects_incomplete, expects_ai_generated) =
        match_input_secondary_flags(context, raw_title);
    let input_norm_main = &context.normalized_main_title;
    let input_norm_group = normalize_string(&context.group);
    let input_artist_parts = split_artist_values(&context.artist);
    let has_input_author = !context.artist.is_empty() || !context.group.is_empty();

    for p in rows {
        let (is_cand_uncensored, is_cand_textless, is_cand_colorized, is_cand_sample, _, is_cand_incomplete, is_cand_ai_generated) = p.sec_flags;

        if has_conflicting_date(context.date_marker.as_deref(), &p.combined_title) {
            continue;
        }
        if !expects_sample && is_cand_sample {
            continue;
        }
        if !expects_incomplete && is_cand_incomplete {
            continue;
        }
        if !expects_ai_generated && is_cand_ai_generated {
            continue;
        }
        if expects_textless && !is_cand_textless {
            continue;
        }
        if expects_uncensored && !is_cand_uncensored {
            continue;
        }
        if expects_colorized && !is_cand_colorized {
            continue;
        }

        let (is_zh, is_ko, is_en, _) = p.lang_flags;
        let is_other_foreign = !is_cand_textless
            && (is_ko
                || is_en
                || detect_other_foreign_language_label(&p.combined_title, &p.db_tags, is_zh, is_ko, is_en).is_some());
        let is_pure_raw = (!is_zh && !is_other_foreign) || is_cand_textless;

        match expected_lang {
            ExpectedLang::Chinese => { if !is_zh { continue; } }
            ExpectedLang::Japanese => { if !is_pure_raw && !is_cand_textless { continue; } }
            ExpectedLang::English => { if !is_en { continue; } }
            ExpectedLang::Korean => { if !is_ko { continue; } }
        }

        let (artist_tag_match, artist_text_match, group_tag_match, group_text_match) =
            check_author_match_prepared(p, &input_artist_parts, &context.group, &input_norm_group);
        let author_matched = group_tag_match || group_text_match || artist_tag_match || artist_text_match;

        let (title_score, mut title_matched_strongly, title_matched_perfectly, fuzzy_passed_high, _, vol_conflict) = evaluate_combined_work_title_match(
            context,
            sec_ctx_opt,
            &p.cand_ctx_en.normalized_core,
            &p.cand_ctx_jp.normalized_core,
            &p.cand_ctx_en.normalized_main_title,
            &p.cand_ctx_jp.normalized_main_title,
            &p.cand_ctx_en.main_title,
            &p.cand_ctx_jp.main_title,
            &p.cand_ctx_en.post_title_parens,
            &p.cand_ctx_jp.post_title_parens,
            &p.title,
            &p.title_jpn,
            author_matched,
        );

        if context.has_real_work && !context.is_platform_bracket_pack && vol_conflict {
            continue;
        }

        if context.is_platform_bracket_pack {
            let plat_lower = context.platform_bracket_name.to_ascii_lowercase();
            let cand_lower = p.db_combined_norm.to_ascii_lowercase();
            let plat_hit = cand_lower.contains(&plat_lower) || p.db_tags.iter().any(|t| t.to_ascii_lowercase().contains(&plat_lower));
            let title_or_author_hit = (!context.normalized_main_title.is_empty() && cand_lower.contains(&context.normalized_main_title))
                || (!context.normalized_core.is_empty() && cand_lower.contains(&context.normalized_core))
                || p.db_tags.iter().any(|t| {
                    let tl = t.to_ascii_lowercase();
                    (!context.normalized_main_title.is_empty() && tl.contains(&context.normalized_main_title))
                        || (!context.normalized_core.is_empty() && tl.contains(&context.normalized_core))
                });
            if plat_hit && title_or_author_hit {
                title_matched_strongly = true;
            }
        }

        if !context.has_real_work {
            let cand_lower = p.combined_title.to_ascii_lowercase();
            let plat_hit = context.platforms.iter().any(|plat| {
                let pl = plat.to_ascii_lowercase();
                cand_lower.contains(&pl) || p.db_tags.iter().any(|t| t.to_ascii_lowercase().contains(&pl))
            });
            let date_hit = evaluate_date_bonus(context.date_marker.as_deref(), &p.combined_title, false) > 0;
            let generic_kw_hit = cand_lower.contains("patreon") || cand_lower.contains("fanbox") || cand_lower.contains("fantia") || cand_lower.contains("pixiv");

            if author_matched && (plat_hit || date_hit || generic_kw_hit) {
                title_matched_strongly = true;
            }
        } else if !context.platforms.is_empty() && author_matched && !title_matched_strongly {
            let cand_lower = p.combined_title.to_ascii_lowercase();
            let plat_hit = context.platforms.iter().any(|plat| {
                let pl = plat.to_ascii_lowercase();
                cand_lower.contains(&pl) || p.db_tags.iter().any(|t| t.to_ascii_lowercase().contains(&pl))
            });
            let date_hit = evaluate_date_bonus(context.date_marker.as_deref(), &p.combined_title, false) > 0;
            if plat_hit && date_hit {
                title_matched_strongly = true;
            }
        }

        if !title_matched_strongly {
            continue;
        }
        // 低覆盖 partial_match（<2900 分）不触发提前截断，保留 3 编辑以内模糊容错与高置信命中
        if !require_perfect_title
            && context.has_real_work
            && !context.is_platform_bracket_pack
            && context.platforms.is_empty()
            && !title_matched_perfectly
            && !fuzzy_passed_high
            && title_score < 2900
        {
            continue;
        }
        if require_perfect_title
            && context.has_real_work
            && !context.is_platform_bracket_pack
            && !title_matched_perfectly
        {
            continue;
        }

        if has_input_author && !author_matched {
            let db_has_author_tags = p.db_tags
                .iter()
                .any(|t| t.starts_with("artist:") || t.starts_with("group:"));
            if db_has_author_tags {
                continue;
            }
        }

        let is_pure_numbers = !input_norm_main.is_empty()
            && input_norm_main
                .chars()
                .all(|c| c.is_ascii_digit() || c.is_whitespace() || c == '-' || c == '_');
        if !author_matched && is_pure_numbers && !title_matched_perfectly {
            continue;
        }

        return true;
    }

    false
}

fn has_prepared_work_match_with_attribute_mismatch(
    rows: &[PreparedDbRow],
    context: &TitleSearchContext,
    sec_ctx_opt: Option<&TitleSearchContext>,
    raw_title: &str,
) -> bool {
    let (expects_uncensored, expects_textless, expects_colorized, _expects_sample, _expects_ongoing, _expects_incomplete, expects_ai_generated) =
        match_input_secondary_flags(context, raw_title);

    let has_special_req = expects_textless || expects_uncensored || expects_colorized || expects_ai_generated;
    if !has_special_req || rows.is_empty() {
        return false;
    }

    let input_norm_group = normalize_string(&context.group);
    let input_artist_parts = split_artist_values(&context.artist);
    let has_input_author = !context.artist.is_empty() || !context.group.is_empty();

    for p in rows {
        let (is_cand_uncensored, is_cand_textless, is_cand_colorized, _, _, _, is_cand_ai_generated) = p.sec_flags;
        let is_mismatch = (expects_textless && !is_cand_textless)
            || (expects_uncensored && !is_cand_uncensored)
            || (expects_colorized && !is_cand_colorized)
            || (expects_ai_generated && !is_cand_ai_generated);
        if !is_mismatch {
            continue;
        }

        let (artist_tag_match, artist_text_match, group_tag_match, group_text_match) =
            check_author_match_prepared(p, &input_artist_parts, &context.group, &input_norm_group);
        let author_matched = group_tag_match || group_text_match || artist_tag_match || artist_text_match;

        let (_, mut title_matched_strongly, _, _, _, vol_conflict) = evaluate_combined_work_title_match(
            context,
            sec_ctx_opt,
            &p.cand_ctx_en.normalized_core,
            &p.cand_ctx_jp.normalized_core,
            &p.cand_ctx_en.normalized_main_title,
            &p.cand_ctx_jp.normalized_main_title,
            &p.cand_ctx_en.main_title,
            &p.cand_ctx_jp.main_title,
            &p.cand_ctx_en.post_title_parens,
            &p.cand_ctx_jp.post_title_parens,
            &p.title,
            &p.title_jpn,
            author_matched,
        );

        if context.has_real_work && !context.is_platform_bracket_pack && vol_conflict {
            continue;
        }

        if !context.has_real_work {
            let cand_lower = p.combined_title.to_ascii_lowercase();
            let plat_hit = context.platforms.iter().any(|plat| {
                let pl = plat.to_ascii_lowercase();
                cand_lower.contains(&pl) || p.db_tags.iter().any(|t| t.to_ascii_lowercase().contains(&pl))
            });
            let date_hit = evaluate_date_bonus(context.date_marker.as_deref(), &p.combined_title, false) > 0;
            let generic_kw_hit = cand_lower.contains("patreon") || cand_lower.contains("fanbox") || cand_lower.contains("fantia") || cand_lower.contains("pixiv");

            if author_matched && (plat_hit || date_hit || generic_kw_hit) {
                title_matched_strongly = true;
            }
        }

        if !title_matched_strongly {
            continue;
        }

        if has_input_author && !author_matched {
            let db_has_author_tags = p.db_tags
                .iter()
                .any(|t| t.starts_with("artist:") || t.starts_with("group:"));
            if db_has_author_tags {
                continue;
            }
        }

        return true;
    }

    false
}

fn fetch_db_last_posted(client: &mut PgClient) -> String {
    let cached = DB_LAST_POSTED.with(|cell| cell.borrow().1.clone());
    if !cached.is_empty() {
        return cached;
    }
    // 利用 Slinet6056/ehdb 原生复合 B-Tree 索引 idx_gallery_exp_posted_gid (expunged, posted DESC, gid DESC) 实现双顶点 O(1) 读取
    let sql = "SELECT GREATEST(\
        (SELECT posted FROM gallery WHERE expunged = FALSE ORDER BY posted DESC, gid DESC LIMIT 1),\
        (SELECT posted FROM gallery WHERE expunged = TRUE ORDER BY posted DESC, gid DESC LIMIT 1)\
    )::text AS max_p;";
    if let Ok(rows) = client.query_rows(sql) {
        if let Some(r) = rows.into_iter().next() {
            let max_p = row_string(&r, "max_p");
            if !max_p.is_empty() {
                DB_LAST_POSTED.with(|cell| cell.borrow_mut().1 = max_p.clone());
                return max_p;
            }
        }
    }
    String::new()
}

fn extract_bracket_gid(title: &str) -> Option<String> {
    let chars: Vec<char> = title.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '[' || chars[i] == '【' {
            let close = if chars[i] == '[' { ']' } else { '】' };
            let mut j = i + 1;
            while j < chars.len() && chars[j] != close {
                j += 1;
            }
            if j < chars.len() {
                let inner: String = chars[i + 1..j].iter().collect();
                let trimmed = inner.trim();
                // 仅识别 5~10 位纯数字画廊 GID，排除 1~4 位短数字作者名 (如 [77], [666])
                if trimmed.len() >= 5 && trimmed.len() <= 10 && trimmed.chars().all(|c| c.is_ascii_digit()) {
                    return Some(trimmed.to_string());
                }
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    None
}

fn get_gallery_by_gid(client: &mut PgClient, gid: &str) -> Result<GalleryMatch, String> {
    let sql = format!(
        "SELECT gid::text AS gid, token::text AS token, title::text AS title, title_jpn::text AS title_jpn, \
         category::text AS category, uploader::text AS uploader, posted::text AS posted, tags::text AS tags \
         FROM gallery WHERE gid = {} LIMIT 1",
        sql_numeric_literal(gid)?
    );
    let rows = client.query_rows(&sql)?;
    let row = rows
        .into_iter()
        .next()
        .ok_or_else(|| "离线数据库中未找到该画廊 / Gallery not found in database".to_string())?;

    let tags = parse_json_string_array(&row_string(&row, "tags"));
    Ok(GalleryMatch {
        gid: row_string(&row, "gid"),
        token: row_string(&row, "token"),
        title: html_unescape(&row_string(&row, "title")),
        title_jpn: html_unescape(&row_string(&row, "title_jpn")),
        category: row_string(&row, "category"),
        uploader: row_string(&row, "uploader"),
        posted: row_string(&row, "posted"),
        tags,
        ..Default::default()
    })
}

fn lookup_gallery_by_title_and_tags(
    client: &mut PgClient,
    archive_id: &str,
    cover_asset_id: Option<i64>,
    title: &str,
    _existing_tags: &str,
    jpntitle: bool,
    cover_verify: &CoverVerifyConfig,
) -> Result<GalleryMatch, String> {
    let title_nfc: String = title.nfc().collect();
    let orig_title_log = title_nfc.clone();

    // 0. 优先从标题中提取 [123456] / 【123456】 GID 进行本地精准主键直查
    let mut search_title = title_nfc;
    if let Some(gid) = extract_bracket_gid(&search_title) {
        if let Ok(matched) = get_gallery_by_gid(client, &gid) {
            return Ok(matched);
        }
        let stripped = search_title
            .replace(&format!("[{gid}]"), "")
            .replace(&format!("【{gid}】"), "");
        let temp_ctx = preprocess_title(&stripped);
        let has_other_content = !temp_ctx.artist.is_empty()
            || !temp_ctx.group.is_empty()
            || temp_ctx.has_real_work
            || stripped.trim().chars().count() >= 2;
        if !has_other_content {
            if is_debug_mode_enabled() {
                HostBridge::log(
                    2,
                    &format!(
                        "[EHDB] 检索失败（按 GID [{gid}] 未找到画廊且无其他有效标题词） archive={} title={}",
                        archive_id, orig_title_log
                    ),
                );
            } else {
                HostBridge::log(2, &format!("[EHDB] 暂无高置信匹配结果（未找到 GID [{gid}] 对应画廊）"));
            }
            return Err(format!("离线数据库中未找到 GID [{gid}] 对应的画廊 / Gallery with GID [{gid}] not found in database"));
        }
        // 使用剥离失效 GID 后的标题进入后续流程，防止 6/8 位数字 GID 污染 date_marker
        search_title = stripped;
    }

    let title = search_title.as_str();
    let context = preprocess_title(title);
    if is_debug_mode_enabled() {
        HostBridge::log(
            1,
            &format!(
                "[EHDB] 开始检索 archive={} title={} (社团={} 画师={} 主标题={})",
                archive_id, orig_title_log, context.group, context.artist, context.main_title
            ),
        );
    }
    let sec_ctx_holder = context
        .secondary_title
        .as_deref()
        .map(|sec| build_secondary_context(&context, sec));
    // 仅使用当前标题解析出的作者与社团检索，不混入 Lanlu 已有标签
    let artist = context.artist.clone();
    let group = context.group.clone();
    let expected_lang = detect_title_expected_lang(title);

    let mut prepared_rows: Vec<PreparedDbRow> = Vec::new();
    let mut seen_gids: HashSet<String> = HashSet::new();
    let artist_strict_cond = build_author_side_sql(&artist, false, group.trim().is_empty(), true);
    let artist_loose_cond = build_author_side_sql(&artist, false, group.trim().is_empty(), false);
    let group_strict_cond = build_author_side_sql(&group, true, false, true);
    let group_loose_cond = build_author_side_sql(&group, true, false, false);
    let group_and_artist_cond = build_group_and_artist_sql(&artist, &group);
    let has_author = artist_loose_cond.is_some() || group_loose_cond.is_some();

    let push_rows = |rows: Vec<QueryRow>, out: &mut Vec<PreparedDbRow>, seen: &mut HashSet<String>| -> usize {
        let start = out.len();
        for row in rows {
            let gid = row_string(&row, "gid");
            if !gid.is_empty() && seen.insert(gid) {
                if let Some(prep) = PreparedDbRow::from_row(row) {
                    out.push(prep);
                }
            }
        }
        start
    };

    let execute_ehdb_ladder = |
        client: &mut PgClient,
        target_ctx: &TitleSearchContext,
        target_sec: Option<&TitleSearchContext>,
        out_rows: &mut Vec<PreparedDbRow>,
        seen: &mut HashSet<String>,
    | -> bool {
        let mut modifier_pruned = false;
        let mut confident = prepared_rows_have_confident_match(out_rows, target_ctx, target_sec, title, expected_lang);
        if confident {
            return true;
        }

        // 检索侧剥离罗马数字/带圈数字等多写法卷号，并增加 `。` 作为切词分隔符
        let search_main_title = strip_variant_volume_for_search(&target_ctx.main_title);
        let main_keywords = search_main_title
            .split(|c: char| c.is_whitespace() || matches!(c, '-' | '_' | '～' | '~' | '、' | '，' | '。' | '·' | '・' | '／' | '/' | '︱' | '｜' | '|' | '「' | '」' | '『' | '』'))
            .filter(|token| token.chars().count() >= 2 && !is_date_token(token) && !is_generic_platform_term(token))
            .map(str::to_string)
            .collect::<Vec<_>>();

        // 仅将 >= 3 字符的关键词送入无短词保护的 ILIKE 查询，确保 100% 命中 gin_trgm_ops 索引
        let trgm_main_kws: Vec<String> = main_keywords
            .iter()
            .filter(|k| k.chars().count() >= 3)
            .cloned()
            .collect();

        let valid_title_tokens: Vec<&String> = main_keywords
            .iter()
            .filter(|k| {
                let lower = k.to_ascii_lowercase();
                let trimmed = lower.trim();
                !trimmed.chars().all(|c| c.is_ascii_digit())
                    && !is_version_only(trimmed)
                    && !is_date_token(trimmed)
                    && !is_generic_platform_term(trimmed)
            })
            .collect();

        let mut cjk_lens = Vec::new();
        let mut western_lens = Vec::new();
        for k in valid_title_tokens.iter() {
            let has_cjk_char = contains_japanese_or_cjk(k);
            let has_western = k.chars().any(|c| is_western_letter(c) || c.is_ascii_digit());
            let len = k.chars().count();
            if has_cjk_char && !has_western {
                cjk_lens.push(len);
            } else if has_western {
                western_lens.push(len);
            }
        }
        cjk_lens.sort_unstable_by(|a, b| b.cmp(a));
        western_lens.sort_unstable_by(|a, b| b.cmp(a));

        let has_cjk = !cjk_lens.is_empty();
        let has_western = !western_lens.is_empty();
        let anchor_long_pass = target_ctx.anchor_long_source.split_whitespace().any(anchor_long_token_passes);

        let has_anchor_title = if anchor_long_pass {
            true
        } else if has_cjk && has_western {
            let total_strs = cjk_lens.len() + western_lens.len();
            if total_strs == 2 {
                western_lens[0] >= 4 && cjk_lens[0] >= 3
            } else if total_strs >= 3 {
                let cond1 = western_lens.len() >= 2 && western_lens[0] >= 4 && western_lens[1] >= 4 && cjk_lens[0] >= 3;
                let cond2 = western_lens[0] >= 4 && cjk_lens.len() >= 2 && cjk_lens[0] >= 3 && cjk_lens[1] >= 3;
                cond1 || cond2
            } else {
                false
            }
        } else if has_cjk && !has_western {
            match cjk_lens.len() {
                1 => cjk_lens[0] >= 7,
                2 => cjk_lens[0] >= 4 && cjk_lens[1] >= 3,
                _ => cjk_lens.len() >= 3 && cjk_lens[0] >= 3 && cjk_lens[1] >= 3,
            }
        } else if has_western && !has_cjk {
            match western_lens.len() {
                1 => western_lens[0] >= 8,
                2 => (western_lens[0] >= 5 && western_lens[1] >= 4)
                    || (western_lens[0] >= 6 && western_lens[1] >= 3)
                    || (western_lens[0] >= 4 && western_lens[1] >= 4 && western_lens[0] + western_lens[1] >= 9),
                _ => (western_lens[0] >= 5 && western_lens[1] >= 4)
                    || (western_lens[0] >= 4 && western_lens[1] >= 4 && western_lens[2] >= 3)
                    || (western_lens[0] >= 6 && western_lens[1] >= 3),
            }
        } else {
            false
        };

        if target_ctx.is_platform_bracket_pack {
            let plat = &target_ctx.platform_bracket_name;
            let clean_core_kws = target_ctx
                .core
                .split(|c: char| c.is_whitespace() || matches!(c, '-' | '_' | '～' | '~' | '、' | '，' | '·' | '・' | '／' | '/' | '︱' | '｜' | '|'))
                .filter(|token| token.chars().count() >= 3 && !is_generic_platform_term(token))
                .map(str::to_string)
                .collect::<Vec<_>>();
            let mut kws = Vec::new();
            if plat.chars().count() >= 3 {
                kws.push(plat.clone());
            }
            kws.extend(clean_core_kws.clone());

            if !kws.is_empty() {
                if let Ok(rows) = search_by_keywords_with_author(client, &kws, None, 25) {
                    let s = push_rows(rows, out_rows, seen);
                    confident = prepared_rows_have_confident_match(&out_rows[s..], target_ctx, target_sec, title, expected_lang);
                }
            }

            if !confident && !trgm_main_kws.is_empty() {
                let mut kws_no_date = Vec::new();
                if plat.chars().count() >= 3 {
                    kws_no_date.push(plat.clone());
                }
                kws_no_date.extend(trgm_main_kws.clone());
                if let Ok(rows) = search_by_keywords_with_author(client, &kws_no_date, None, 25) {
                    let s = push_rows(rows, out_rows, seen);
                    confident = prepared_rows_have_confident_match(&out_rows[s..], target_ctx, target_sec, title, expected_lang);
                }
            }

            if !confident && !clean_core_kws.is_empty() {
                if let Ok(rows) = search_by_keywords_with_author(client, &clean_core_kws, None, 25) {
                    let s = push_rows(rows, out_rows, seen);
                    confident = prepared_rows_have_confident_match(&out_rows[s..], target_ctx, target_sec, title, expected_lang);
                }
            }

            if !confident {
                out_rows.clear();
                seen.clear();
                return false;
            }
            return true;
        } else if !target_ctx.has_real_work {
            let sponsor_auth = artist_loose_cond.as_deref().or(group_loose_cond.as_deref());
            if let Ok(rows) = search_sponsored_pack(
                client,
                sponsor_auth,
                &target_ctx.platforms,
                target_ctx.date_marker.as_deref(),
            ) {
                let s = push_rows(rows, out_rows, seen);
                confident = prepared_rows_have_confident_match(&out_rows[s..], target_ctx, target_sec, title, expected_lang);
            }
            if !confident && artist_loose_cond.is_some() && group_loose_cond.is_some() {
                if let Ok(rows) = search_sponsored_pack(
                    client,
                    group_loose_cond.as_deref(),
                    &target_ctx.platforms,
                    target_ctx.date_marker.as_deref(),
                ) {
                    let s = push_rows(rows, out_rows, seen);
                    confident = prepared_rows_have_confident_match(&out_rows[s..], target_ctx, target_sec, title, expected_lang);
                }
            }
            return confident;
        } else {
            if has_author {
                let numeric_vol_kws = extract_main_numeric_volume_tokens(&search_main_title);
                let tier1_kws = build_authored_tier1_keywords(&main_keywords, &trgm_main_kws);
                const TIER1_AUTHOR_LIMIT: usize = 100;

                // 严格执行「优先 artist、无高置信再 fallback 到 group」的作者检索顺序
                let mut ordered_tier1_auths: Vec<&str> = Vec::new();
                if let Some(a_sql) = artist_loose_cond.as_deref() {
                    ordered_tier1_auths.push(a_sql);
                }
                if let Some(g_sql) = group_loose_cond.as_deref() {
                    if !ordered_tier1_auths.contains(&g_sql) {
                        ordered_tier1_auths.push(g_sql);
                    }
                }

                // Tier 1a (T1a): 当主标题含数字卷号/编号（如 "CL-orz 40" / "Neko Neko Note 4c"）时，
                // 优先用画师 + 卷号精确直查（未命中高置信时再回退社团）
                if !numeric_vol_kws.is_empty() {
                    let mut vol_kws = tier1_kws.clone();
                    for num in &numeric_vol_kws {
                        if !vol_kws.contains(num) {
                            vol_kws.push(num.clone());
                        }
                    }
                    for &auth_sql in &ordered_tier1_auths {
                        if confident {
                            break;
                        }
                        if let Ok(rows) = search_by_keywords_with_author(client, &vol_kws, Some(auth_sql), TIER1_AUTHOR_LIMIT) {
                            let saturated = rows.len() >= TIER1_AUTHOR_LIMIT;
                            let s = push_rows(rows, out_rows, seen);
                            confident = prepared_rows_have_confident_match_mode(&out_rows[s..], target_ctx, target_sec, title, expected_lang, true);
                            if !confident && saturated {
                                if let Ok(lang_rows) = search_by_keywords_with_author_and_lang(client, &vol_kws, Some(auth_sql), Some(expected_lang), 60) {
                                    let s2 = push_rows(lang_rows, out_rows, seen);
                                    confident = prepared_rows_have_confident_match_mode(&out_rows[s2..], target_ctx, target_sec, title, expected_lang, true);
                                }
                            }
                        }
                    }
                }

                // Tier 1b (T1b): 优先画师 + 主标题词直查（已剥离罗马数字等变体卷号与发行后缀），无高置信再回退社团
                if !confident && !tier1_kws.is_empty() {
                    for &auth_sql in &ordered_tier1_auths {
                        if confident {
                            break;
                        }
                        if let Ok(rows) = search_by_keywords_with_author(client, &tier1_kws, Some(auth_sql), TIER1_AUTHOR_LIMIT) {
                            let saturated = rows.len() >= TIER1_AUTHOR_LIMIT;
                            let s = push_rows(rows, out_rows, seen);
                            confident = prepared_rows_have_confident_match_mode(&out_rows[s..], target_ctx, target_sec, title, expected_lang, true);
                            if !confident && saturated {
                                if let Ok(lang_rows) = search_by_keywords_with_author_and_lang(client, &tier1_kws, Some(auth_sql), Some(expected_lang), 60) {
                                    let s2 = push_rows(lang_rows, out_rows, seen);
                                    confident = prepared_rows_have_confident_match_mode(&out_rows[s2..], target_ctx, target_sec, title, expected_lang, true);
                                }
                            }
                        }
                    }
                }

                // Tier 1c (T1c): 超短主标题（如 2 字 `カヤ`，无 >=3 字符 trgm 锚点词）+ 圆括号原作（如 `ブルーアーカイブ`）直查，
                // 利用高区分度原作词走 gin_trgm_ops 索引秒查，避免 2 字画师多路 OR 扫表或 300 条溢出
                if !confident && trgm_main_kws.is_empty() && !target_ctx.post_title_parens.is_empty() {
                    let parody_kws: Vec<String> = target_ctx
                        .post_title_parens
                        .iter()
                        .map(|p| p.trim())
                        .filter(|p| p.chars().count() >= 3 && !is_common_tag(p) && !is_date_token(p))
                        .map(str::to_string)
                        .collect();
                    if !parody_kws.is_empty() {
                        let mut ordered_parody_auths: Vec<&str> = Vec::new();
                        if let Some(a_sql) = artist_strict_cond.as_deref().or(artist_loose_cond.as_deref()) {
                            ordered_parody_auths.push(a_sql);
                        }
                        if let Some(g_sql) = group_strict_cond.as_deref().or(group_loose_cond.as_deref()) {
                            if !ordered_parody_auths.contains(&g_sql) {
                                ordered_parody_auths.push(g_sql);
                            }
                        }
                        for &auth_sql in &ordered_parody_auths {
                            if confident {
                                break;
                            }
                            for parody in &parody_kws {
                                if confident {
                                    break;
                                }
                                let mut kws = vec![parody.clone()];
                                for mk in &main_keywords {
                                    if !kws.contains(mk) {
                                        kws.push(mk.clone());
                                    }
                                }
                                let mut hit_any = false;
                                match search_by_keywords_with_author(client, &kws, Some(auth_sql), 60) {
                                    Ok(rows) if !rows.is_empty() => {
                                        hit_any = true;
                                        let s = push_rows(rows, out_rows, seen);
                                        confident = prepared_rows_have_confident_match(&out_rows[s..], target_ctx, target_sec, title, expected_lang);
                                    }
                                    Ok(_) => {}
                                    Err(err) if is_debug_mode_enabled() => {
                                        HostBridge::log(2, &format!("[EHDB] Tier 1c 原作+短标题查询异常: {err}"));
                                    }
                                    Err(_) => {}
                                }
                                if !confident && !hit_any {
                                    if let Ok(rows) = search_by_keywords_with_author(client, std::slice::from_ref(parody), Some(auth_sql), 60) {
                                        let s = push_rows(rows, out_rows, seen);
                                        confident = prepared_rows_have_confident_match(&out_rows[s..], target_ctx, target_sec, title, expected_lang);
                                    }
                                }
                            }
                        }
                    }
                }

                // 赞助图包双路由兜底：输入含赞助平台（如 Fanbox/Patreon）但带有副标题（如 blue archive only）时，
                // 若常规关键词直查未达高置信，主动按赞助图包路径（画师 + 平台 + 日期 / 画师 + 平台）补捞
                if !confident && !target_ctx.platforms.is_empty() {
                    for &auth_sql in &ordered_tier1_auths {
                        if confident {
                            break;
                        }
                        if let Ok(rows) = search_sponsored_pack(
                            client,
                            Some(auth_sql),
                            &target_ctx.platforms,
                            target_ctx.date_marker.as_deref(),
                        ) {
                            let s = push_rows(rows, out_rows, seen);
                            confident = prepared_rows_have_confident_match(&out_rows[s..], target_ctx, target_sec, title, expected_lang);
                        }
                    }
                }

                // Tier 2 (T2): 优先拉取画师作品集（最多 300 条）；未命中高置信时再回退拉取社团作品集
                if !confident {
                    let run_catalog_with_overflow = |
                        client: &mut PgClient,
                        strict_sql: Option<&str>,
                        loose_sql: Option<&str>,
                        extra_overflow_sql: Option<&str>,
                        out_rows: &mut Vec<PreparedDbRow>,
                        seen: &mut HashSet<String>,
                    | -> bool {
                        let mut hit = false;
                        let mut overflow_sqls: Vec<&str> = Vec::new();
                        let mut tried_sqls: Vec<&str> = Vec::new();

                        for cand_sql in [strict_sql, loose_sql].into_iter().flatten() {
                            if hit || tried_sqls.contains(&cand_sql) {
                                continue;
                            }
                            tried_sqls.push(cand_sql);
                            match search_author_catalog(client, cand_sql, 300) {
                                Ok(rows) => {
                                    if rows.len() >= 300 && !overflow_sqls.contains(&cand_sql) {
                                        overflow_sqls.push(cand_sql);
                                    }
                                    let s = push_rows(rows, out_rows, seen);
                                    hit = prepared_rows_have_confident_match(&out_rows[s..], target_ctx, target_sec, title, expected_lang);
                                }
                                Err(err) if is_debug_mode_enabled() => {
                                    HostBridge::log(2, &format!("[EHDB] Tier 2 作者作品集查询异常: {err}"));
                                }
                                Err(_) => {}
                            }
                        }

                        if !hit && !overflow_sqls.is_empty() {
                            if let Some(ga_sql) = extra_overflow_sql {
                                if let Ok(rows) = search_author_catalog(client, ga_sql, 300) {
                                    if rows.len() >= 300 && !overflow_sqls.contains(&ga_sql) {
                                        overflow_sqls.push(ga_sql);
                                    }
                                    let s = push_rows(rows, out_rows, seen);
                                    hit = prepared_rows_have_confident_match(&out_rows[s..], target_ctx, target_sec, title, expected_lang);
                                }
                            }
                        }

                        if !hit && !overflow_sqls.is_empty() {
                            let shards = generate_title_shards(&search_main_title);
                            let regex_pat = build_punct_tolerant_title_regex(&search_main_title);
                            for ov_auth in overflow_sqls {
                                if hit {
                                    break;
                                }
                                if !shards.is_empty() {
                                    if let Ok(rows) = search_by_title_shards(client, &shards, Some(ov_auth), 40) {
                                        let s = push_rows(rows, out_rows, seen);
                                        hit = prepared_rows_have_confident_match(&out_rows[s..], target_ctx, target_sec, title, expected_lang);
                                    }
                                }
                                if !hit {
                                    if let Some(ref pat) = regex_pat {
                                        if let Ok(rows) = search_by_title_regex_with_author(client, pat, ov_auth, 40) {
                                            let s = push_rows(rows, out_rows, seen);
                                            hit = prepared_rows_have_confident_match(&out_rows[s..], target_ctx, target_sec, title, expected_lang);
                                        }
                                    }
                                }
                            }
                        }

                        hit
                    };

                    // 2a: 优先仅查画师（同时召回个人本与社团合作本，且不会被社团作品挤出 300 条窗口）
                    if artist_strict_cond.is_some() || artist_loose_cond.is_some() {
                        confident = run_catalog_with_overflow(
                            client,
                            artist_strict_cond.as_deref(),
                            artist_loose_cond.as_deref(),
                            group_and_artist_cond.as_deref(),
                            out_rows,
                            seen,
                        );
                    }

                    // 2b: 仅当画师侧未找到高置信匹配时，再回退查社团作品集
                    if !confident && (group_strict_cond.is_some() || group_loose_cond.is_some()) {
                        confident = run_catalog_with_overflow(
                            client,
                            group_strict_cond.as_deref(),
                            group_loose_cond.as_deref(),
                            None,
                            out_rows,
                            seen,
                        );
                    }
                }

                // Tier 2 黄金临界熔断：作者作品集已命中同作但缺失无字/无修/AI属性时，跳过 Tier 3 无作者盲搜
                if !confident && has_prepared_work_match_with_attribute_mismatch(out_rows, target_ctx, target_sec, title) {
                    modifier_pruned = true;
                }
            }

            // Tier 3 (T3): 脱离作者的纯标题检索（严格要求通过锚点门槛）
            if !modifier_pruned && !confident && has_anchor_title {
                if !trgm_main_kws.is_empty() {
                    if let Ok(rows) = search_by_keywords_with_author(client, &trgm_main_kws, None, 15) {
                        let s = push_rows(rows, out_rows, seen);
                        confident = prepared_rows_have_confident_match(&out_rows[s..], target_ctx, target_sec, title, expected_lang);
                    }
                }

                if !confident {
                    let raw_shards = generate_title_shards(&search_main_title);
                    let tier3_shards = dedup_shards_for_unauthored_sql(&raw_shards);
                    if !tier3_shards.is_empty() {
                        if let Ok(rows) = search_by_title_shards(client, &tier3_shards, None, 30) {
                            let s = push_rows(rows, out_rows, seen);
                            confident = prepared_rows_have_confident_match(&out_rows[s..], target_ctx, target_sec, title, expected_lang);
                        }
                    }
                }

                let clean_title = &search_main_title;
                let clean_title_len = clean_title.chars().count();
                let is_cjk = contains_japanese_or_cjk(clean_title);
                let trigram_safe = (is_cjk && clean_title_len >= 3) || (!is_cjk && clean_title_len > 4);
                if !confident && trigram_safe {
                    if let Ok(rows) = search_by_trigram(client, clean_title, None) {
                        let s = push_rows(rows, out_rows, seen);
                        confident = prepared_rows_have_confident_match(&out_rows[s..], target_ctx, target_sec, title, expected_lang);
                    }
                }
            }
        }

        confident
    };

    let primary_confident = execute_ehdb_ladder(
        client,
        &context,
        sec_ctx_holder.as_ref(),
        &mut prepared_rows,
        &mut seen_gids,
    );

    if !primary_confident {
        if context.is_platform_bracket_pack {
            if is_debug_mode_enabled() {
                HostBridge::log(
                    2,
                    &format!(
                        "[EHDB] 检索失败（未找到匹配的赞助图包画廊，未进入封面校验） archive={} title={}",
                        archive_id, orig_title_log
                    ),
                );
            } else {
                HostBridge::log(2, "[EHDB] 暂无高置信匹配结果（赞助图包未命中）");
            }
            return Err(format!("离线数据库中未找到标题为 [{}] 的赞助图包画廊 / Gallery with title [{}] not found in database", title, title));
        }
        if let Some(ref sec_context) = sec_ctx_holder {
            execute_ehdb_ladder(
                client,
                sec_context,
                None,
                &mut prepared_rows,
                &mut seen_gids,
            );
        }
    }

    if prepared_rows.is_empty() {
        let last_posted = fetch_db_last_posted(client);
        let cutoff = if last_posted.len() >= 10 { &last_posted[..10] } else { &last_posted };
        if is_debug_mode_enabled() {
            HostBridge::log(
                2,
                &format!(
                    "[EHDB] 暂无高置信匹配结果（数据库初筛召回 0 条，未进入封面校验，收录截止: {}） archive={} title={}",
                    if cutoff.is_empty() { "未知" } else { cutoff },
                    archive_id,
                    orig_title_log
                ),
            );
        } else {
            HostBridge::log(2, "[EHDB] 暂无高置信匹配结果（数据库初筛召回 0 条）");
        }
        let msg = if !cutoff.is_empty() {
            format!("离线库暂无高置信匹配结果（收录截止: {}） / No high-confidence match in EHDB (cutoff: {})", cutoff, cutoff)
        } else {
            "离线库暂无高置信匹配结果 / No high-confidence match in EHDB".to_string()
        };
        return Err(msg);
    }

    select_best_match_prepared(
        client,
        archive_id,
        cover_asset_id,
        prepared_rows,
        &context,
        title,
        expected_lang,
        jpntitle,
        cover_verify,
    )
}

/// 切片选词：将标题按照特殊符号（如❤、♡、★等）、标点符号及普通分隔符切片，
/// 将所有切片从长到短排序，取最长且不超过 E 站搜索词配额的切片，
/// 然后按照原标题的先后排列顺序返回。
pub fn select_ordered_longest_slices(
    title: &str,
    max_terms: usize,
) -> Vec<String> {
    if title.trim().is_empty() || max_terms == 0 {
        return Vec::new();
    }

    let is_slice_delimiter = |c: char| -> bool {
        matches!(
            c,
            '❤' | '♥' | '♡' | '★' | '☆' | '♪' | '♫' | '◆' | '◇' | '▲' | '▼' | '■' | '□' | '●' | '○' | '♠' | '♣' | '♦'
            | ',' | '，' | '、' | '。' | '!' | '！' | '?' | '？' | ':' | '：' | ';' | '；'
            | '~' | '～' | '—' | '|' | '︱' | '｜' | '/' | '／' | '・' | '·'
            | '_' | '+' | '&' | '“' | '”' | '‘' | '’'
            | '「' | '」' | '『' | '』' | '《' | '》' | '〈' | '〉' | '【' | '】' | '[' | ']' | '(' | ')' | '（' | '）'
        )
    };

    let mut raw_slices: Vec<(usize, String)> = Vec::new();
    let mut current = String::new();
    let mut slice_idx = 0usize;

    for c in title.chars() {
        if is_slice_delimiter(c) {
            let trimmed = current.trim().trim_matches(|ch: char| matches!(ch, '-' | '_' | ' ' | '"' | '\'')).to_string();
            if !trimmed.is_empty() {
                raw_slices.push((slice_idx, trimmed));
                slice_idx += 1;
            }
            current.clear();
        } else {
            current.push(c);
        }
    }
    let trimmed = current.trim().trim_matches(|ch: char| matches!(ch, '-' | '_' | ' ' | '"' | '\'')).to_string();
    if !trimmed.is_empty() {
        raw_slices.push((slice_idx, trimmed));
    }

    // 针对 " - " 分隔符做二次切分
    let mut refined_slices = Vec::new();
    let mut ref_idx = 0usize;
    for (_, s) in raw_slices {
        for part in s.split(" - ") {
            let p_trim = part.trim().trim_matches(|ch: char| matches!(ch, '-' | '_' | ' ' | '"' | '\'')).to_string();
            if !p_trim.is_empty() {
                refined_slices.push((ref_idx, p_trim));
                ref_idx += 1;
            }
        }
    }

    if refined_slices.is_empty() {
        return Vec::new();
    }

    // 按切片字符数从长到短排序
    let mut sorted_by_len = refined_slices.clone();
    sorted_by_len.sort_by(|a, b| b.1.chars().count().cmp(&a.1.chars().count()));

    // 取最长且不超过配额的切片
    let take_count = max_terms.min(sorted_by_len.len());
    let mut selected = sorted_by_len.into_iter().take(take_count).collect::<Vec<_>>();

    // 按照原来标题的排列顺序重新排序
    selected.sort_by_key(|item| item.0);

    selected.into_iter().map(|item| item.1).collect()
}

fn contains_japanese_kana(s: &str) -> bool {
    s.chars().any(|c| ('\u{3040}'..='\u{309F}').contains(&c) || ('\u{30A0}'..='\u{30FF}').contains(&c))
}

#[allow(dead_code)]
fn sub_has_meaningful_stem(sub: &str) -> bool {
    let mut cleaned = sub.to_string();
    for sw in NORM_RELEVANCE_STOPWORDS_ORDERED.iter() {
        if cleaned.contains(sw.as_str()) {
            cleaned = cleaned.replace(sw.as_str(), " ");
        }
    }
    cleaned.split_whitespace().any(|piece| {
        piece.chars().count() >= 3
    })
}

#[allow(dead_code)]
fn has_minimal_title_relevance(query_main: &str, db_norm_title: &str, db_norm_title_jpn: &str) -> bool {
    let q = normalize_string(query_main);
    if q.is_empty() {
        return true;
    }
    let q_chars: Vec<char> = q.chars().collect();

    let check_target = |target: &str| -> bool {
        if target.is_empty() {
            return false;
        }
        if q_chars.len() <= 2 {
            return target.contains(&q);
        }
        if target.contains(&q) && sub_has_meaningful_stem(&q) {
            return true;
        }
        let t_chars: Vec<char> = target.chars().collect();
        if t_chars.len() == 2 && q.contains(target) && !NORM_SLICE_STOPWORDS.contains(target) {
            return true;
        }
        if t_chars.len() < 3 {
            return false;
        }

        // O(M * N) 一维滚动 DP，零子串堆分配，仅在极长公共子串末尾且长度 >= 3 时检查有效词干
        let m = q_chars.len();
        let n = t_chars.len();
        let mut prev = vec![0usize; n + 1];
        let mut curr = vec![0usize; n + 1];

        for i in 0..m {
            for j in 0..n {
                if q_chars[i] == t_chars[j] {
                    let len = prev[j] + 1;
                    curr[j + 1] = len;
                    let is_run_end = i + 1 == m || j + 1 == n || q_chars[i + 1] != t_chars[j + 1];
                    if len >= 3 && is_run_end {
                        let sub: String = q_chars[i + 1 - len..=i].iter().collect();
                        if sub_has_meaningful_stem(&sub) {
                            return true;
                        }
                    }
                } else {
                    curr[j + 1] = 0;
                }
            }
            std::mem::swap(&mut prev, &mut curr);
        }
        false
    };

    check_target(db_norm_title) || check_target(db_norm_title_jpn)
}

fn calculate_candidate_levenshtein_score_single(
    input_norm_main: &str,
    cand1_main: &str,
    cand2_main: &str,
) -> i64 {
    let input_len = input_norm_main.chars().count();
    if input_len == 0 {
        return 0;
    }
    let calc_score = |cand_norm: &str| -> i64 {
        if cand_norm.is_empty() {
            return 0;
        }
        let cand_len = cand_norm.chars().count();
        let max_len = input_len.max(cand_len);
        if max_len == 0 {
            return 0;
        }
        let dist = levenshtein_distance(input_norm_main, cand_norm);
        let matched_chars = max_len.saturating_sub(dist);
        let steps = (matched_chars * 20) / max_len;
        (steps as i64) * 300
    };
    calc_score(cand1_main).max(calc_score(cand2_main))
}

fn levenshtein_distance(a: &str, b: &str) -> usize {
    let b_chars: Vec<char> = b.chars().collect();
    let b_len = b_chars.len();
    if b_len == 0 {
        return a.chars().count();
    }
    let mut prev: Vec<usize> = (0..=b_len).collect();
    let mut curr = vec![0usize; b_len + 1];
    for (i, a_ch) in a.chars().enumerate() {
        curr[0] = i + 1;
        for (j, &b_ch) in b_chars.iter().enumerate() {
            let cost = usize::from(a_ch != b_ch);
            curr[j + 1] = (prev[j + 1] + 1)
                .min(curr[j] + 1)
                .min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b_len]
}

fn calculate_candidate_levenshtein_score_from_mains(
    context: &TitleSearchContext,
    cand1_main: &str,
    cand2_main: &str,
) -> i64 {
    let mut best = calculate_candidate_levenshtein_score_single(
        &context.normalized_main_title,
        cand1_main,
        cand2_main,
    );
    if let Some(ref sec) = context.secondary_title {
        let norm_sec = normalize_string(sec);
        if !norm_sec.is_empty() {
            best = best.max(calculate_candidate_levenshtein_score_single(
                &norm_sec,
                cand1_main,
                cand2_main,
            ));
        }
    }
    best
}

#[allow(dead_code)]
fn calculate_candidate_levenshtein_score(
    context: &TitleSearchContext,
    cand_title: &str,
    cand_title_jpn: &str,
) -> i64 {
    let cand1_main = if !cand_title.is_empty() {
        preprocess_title(cand_title).normalized_main_title
    } else {
        String::new()
    };
    let cand2_main = if !cand_title_jpn.is_empty() {
        preprocess_title(cand_title_jpn).normalized_main_title
    } else {
        String::new()
    };
    calculate_candidate_levenshtein_score_from_mains(context, &cand1_main, &cand2_main)
}

fn rank_prepared_candidates(
    prepared_rows: Vec<PreparedDbRow>,
    context: &TitleSearchContext,
    raw_title: &str,
    expected_lang: ExpectedLang,
) -> Vec<EhdbCandidate> {
    let (expects_uncensored, expects_textless, expects_colorized, expects_sample, expects_ongoing, expects_incomplete, expects_ai_generated) =
        match_input_secondary_flags(context, raw_title);

    let input_norm_main = &context.normalized_main_title;
    let input_norm_group = normalize_string(&context.group);
    let input_artist_parts = split_artist_values(&context.artist);
    let sec_ctx_holder = context
        .secondary_title
        .as_deref()
        .map(|sec| build_secondary_context(context, sec));
    let norm_raw_tags: Vec<String> = context.raw_tags.iter().map(|t| normalize_string(t)).collect();

    let mut ranked = prepared_rows
        .into_iter()
        .filter_map(|p| {
            let (artist_tag_match, artist_text_match, group_tag_match, group_text_match) =
                check_author_match_prepared(&p, &input_artist_parts, &context.group, &input_norm_group);

            let mut score = 0i64;
            let mut author_matched = false;

            if group_tag_match {
                score += 3200;
                author_matched = true;
            } else if group_text_match {
                score += 2400;
                author_matched = true;
            }

            if artist_tag_match {
                score += 3600;
                author_matched = true;
            } else if artist_text_match {
                score += 2800;
                author_matched = true;
            }

            let cand_core_en = p.cand_ctx_en.normalized_core.clone();
            let cand_core_jp = p.cand_ctx_jp.normalized_core.clone();
            let cand_main_en = p.cand_ctx_en.normalized_main_title.clone();
            let cand_main_jp = p.cand_ctx_jp.normalized_main_title.clone();

            let (title_score, mut title_matched_strongly, title_matched_perfectly, fuzzy_passed_high, vol_score, _vol_conflict) =
                evaluate_combined_work_title_match(
                    context,
                    sec_ctx_holder.as_ref(),
                    &cand_core_en,
                    &cand_core_jp,
                    &cand_main_en,
                    &cand_main_jp,
                    &p.cand_ctx_en.main_title,
                    &p.cand_ctx_jp.main_title,
                    &p.cand_ctx_en.post_title_parens,
                    &p.cand_ctx_jp.post_title_parens,
                    &p.title,
                    &p.title_jpn,
                    author_matched,
                );
            score += title_score + vol_score;

            let cand_combined_lower = p.combined_title.to_ascii_lowercase();
            if context.is_platform_bracket_pack {
                let plat_lower = context.platform_bracket_name.to_ascii_lowercase();
                let cand_lower = p.db_combined_norm.to_ascii_lowercase();
                let plat_hit = cand_lower.contains(&plat_lower) || p.db_tags.iter().any(|t| t.to_ascii_lowercase().contains(&plat_lower));
                let work_hit = (!context.normalized_main_title.is_empty() && cand_lower.contains(&context.normalized_main_title))
                    || (!context.normalized_core.is_empty() && cand_lower.contains(&context.normalized_core))
                    || p.db_tags.iter().any(|t| {
                        let tl = t.to_ascii_lowercase();
                        (!context.normalized_main_title.is_empty() && tl.contains(&context.normalized_main_title))
                            || (!context.normalized_core.is_empty() && tl.contains(&context.normalized_core))
                    });
                if plat_hit && work_hit {
                    score += 4000;
                    title_matched_strongly = true;
                }
            }

            if !context.platforms.is_empty() {
                let mut platform_matched_count = 0;
                for plat in &context.platforms {
                    let plat_lower = plat.to_ascii_lowercase();
                    let in_cand_title = cand_combined_lower.contains(&plat_lower);
                    let in_cand_tags = p.db_tags.iter().any(|t| t.to_ascii_lowercase().contains(&plat_lower));
                    if in_cand_title || in_cand_tags {
                        platform_matched_count += 1;
                    }
                }
                if platform_matched_count > 0 {
                    score += if platform_matched_count >= 2 { 5500 } else { 4000 };
                }
            }

            let date_bonus = evaluate_date_bonus(context.date_marker.as_deref(), &p.combined_title, context.has_real_work);
            score += date_bonus;

            let date_conflict = has_conflicting_date(context.date_marker.as_deref(), &p.combined_title);
            if date_conflict {
                score -= 500;
            }

            // 带副标题赞助图包：作者、平台、日期均命中且无日期冲突时保留入池
            if context.has_real_work && !context.platforms.is_empty() && author_matched && !title_matched_strongly && date_bonus > 0 && !date_conflict {
                let plat_hit = context.platforms.iter().any(|plat| {
                    let pl = plat.to_ascii_lowercase();
                    cand_combined_lower.contains(&pl) || p.db_tags.iter().any(|t| t.to_ascii_lowercase().contains(&pl))
                });
                if plat_hit {
                    title_matched_strongly = true;
                }
            }

            let (is_candidate_uncensored, is_candidate_textless, is_candidate_colorized, is_candidate_sample, is_candidate_ongoing, is_candidate_incomplete, is_candidate_ai_generated) =
                p.sec_flags;

            let mut parody_char_score = 0i64;
            for paren in &context.post_title_parens {
                let norm = normalize_string(paren);
                if norm.chars().count() < 2 {
                    continue;
                }
                let hit_parody = tag_value_matches(&p.db_tags, "parody", &norm) || p.db_combined_norm.contains(&norm);
                let hit_character = tag_value_matches(&p.db_tags, "character", &norm);
                if hit_parody {
                    parody_char_score = parody_char_score.max(500);
                } else if hit_character {
                    parody_char_score = parody_char_score.max(250);
                }
            }
            score += parody_char_score;

            if !context.has_real_work {
                let has_input_author = !context.artist.is_empty() || !context.group.is_empty();
                if has_input_author && !author_matched {
                    return None;
                }
            } else {
                let is_pure_numbers = input_norm_main
                    .chars()
                    .all(|c| c.is_ascii_digit() || c.is_whitespace() || c == '-' || c == '_');
                if !author_matched {
                    if !title_matched_strongly {
                        return None;
                    }
                    if is_pure_numbers && !title_matched_perfectly {
                        return None;
                    }
                } else {
                    // 仅允许标题强匹配（含剥离卷号后的同系列基础书名强匹配与模糊容错）进入候选池
                    if !title_matched_strongly && !title_matched_perfectly {
                        return None;
                    }
                }
            }

            let has_input_author = !context.artist.is_empty() || !context.group.is_empty();
            let db_has_author_tags = p.db_tags.iter().any(|t| t.starts_with("artist:") || t.starts_with("group:"));
            if has_input_author && db_has_author_tags && !author_matched {
                if !title_matched_perfectly && !fuzzy_passed_high {
                    return None;
                }
                score -= 1500;
            }

            let cand_norm_tags: Vec<String> = p.db_tags.iter().map(|t| normalize_string(t)).collect();
            for group_norms in NORM_EXTRA_TOKEN_GROUPS.iter() {
                let input_has = group_norms.iter().any(|nt| !nt.is_empty() && norm_raw_tags.iter().any(|rt| rt.contains(nt)));
                if input_has {
                    let cand_has = group_norms.iter().any(|nt| {
                        !nt.is_empty()
                            && (p.db_combined_norm.contains(nt) || cand_norm_tags.iter().any(|ct| ct.contains(nt)))
                    });
                    if cand_has {
                        score += 500;
                    }
                }
            }

            let (is_zh, is_ko, is_en, _is_ja_raw) = p.lang_flags;
            let lower_comb = &cand_combined_lower;

            let is_other_foreign = !is_candidate_textless
                && (is_ko
                    || is_en
                    || detect_other_foreign_language_label(&p.combined_title, &p.db_tags, is_zh, is_ko, is_en).is_some());

            let is_pure_raw = (!is_zh && !is_other_foreign) || is_candidate_textless;

            let cand_is_dl = contains_ascii_word(lower_comb, "dl")
                || lower_comb.contains("digital")
                || p.db_tags.iter().any(|t| {
                    let tl = t.to_ascii_lowercase();
                    tl == "dl" || tl == "digital" || tl.contains("dl版")
                });

            if cand_is_dl {
                let is_other_lang = match expected_lang {
                    ExpectedLang::Japanese => !is_pure_raw && !is_candidate_textless,
                    ExpectedLang::Chinese => !is_zh && !is_pure_raw,
                    ExpectedLang::English => !is_en && !is_pure_raw,
                    ExpectedLang::Korean => !is_ko && !is_pure_raw,
                };
                if !is_other_lang {
                    if is_pure_raw || is_candidate_textless {
                        score += 500;
                    } else if (expected_lang == ExpectedLang::Chinese && is_zh)
                        || (expected_lang == ExpectedLang::English && is_en)
                        || (expected_lang == ExpectedLang::Korean && is_ko)
                    {
                        score += 500;
                    }
                }
            }

            match expected_lang {
                ExpectedLang::Chinese => {
                    if is_zh { score += 2000; } else if is_pure_raw { score += 500; } else { score -= 500; }
                }
                ExpectedLang::Korean => {
                    if is_ko { score += 2000; } else if is_pure_raw { score += 500; } else { score -= 500; }
                }
                ExpectedLang::English => {
                    if is_en { score += 2000; } else if is_pure_raw { score += 500; } else { score -= 500; }
                }
                ExpectedLang::Japanese => {
                    if is_pure_raw || is_candidate_textless { score += 2000; } else { score -= 1500; }
                }
            }

            if expects_uncensored {
                if is_candidate_uncensored { score += 300; }
            } else if !is_candidate_uncensored {
                score += 100;
            }
            if expects_textless {
                if is_candidate_textless { score += 1000; }
            } else if !is_candidate_textless {
                score += 100;
            }
            if expects_colorized {
                if is_candidate_colorized { score += 300; }
            } else if !is_candidate_colorized {
                score += 100;
            }
            if expects_sample {
                if is_candidate_sample { score += 300; }
            } else if !is_candidate_sample {
                score += 100;
            } else {
                score -= 300;
            }
            if expects_ongoing {
                if is_candidate_ongoing { score += 300; }
            } else if !is_candidate_ongoing {
                score += 100;
            }
            if expects_incomplete {
                if is_candidate_incomplete { score += 300; }
            } else if !is_candidate_incomplete {
                score += 100;
            } else {
                score -= 300;
            }
            if expects_ai_generated {
                if is_candidate_ai_generated { score += 300; }
            } else if is_candidate_ai_generated {
                score -= 300;
            }

            if context.has_real_work {
                score += calculate_candidate_levenshtein_score_from_mains(
                    context,
                    &cand_main_en,
                    &cand_main_jp,
                );
            }

            Some(EhdbCandidate {
                gid: p.gid,
                token: p.token,
                title: if !p.title_jpn.is_empty() { p.title_jpn.clone() } else { p.title.clone() },
                title_alt: if !p.title.is_empty() { p.title } else { p.title_jpn },
                score,
                posted: normalize_posted_value(&p.posted),
                cover: p.thumb,
                tags: p.db_tags,
                category: p.category,
                uploader: p.uploader,
            })
        })
        .collect::<Vec<_>>();

    ranked.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| {
                b.gid
                    .parse::<u64>()
                    .unwrap_or(0)
                    .cmp(&a.gid.parse::<u64>().unwrap_or(0))
            })
            .then_with(|| b.gid.cmp(&a.gid))
    });
    ranked
}

#[allow(dead_code)]
fn rank_candidates(
    rows: Vec<QueryRow>,
    context: &TitleSearchContext,
    raw_title: &str,
    expected_lang: ExpectedLang,
) -> Vec<EhdbCandidate> {
    let prepared: Vec<PreparedDbRow> = rows.into_iter().filter_map(PreparedDbRow::from_row).collect();
    rank_prepared_candidates(prepared, context, raw_title, expected_lang)
}

const MAX_LOCAL_COVER_BYTES: usize = 32 * 1024 * 1024;
const MAX_REMOTE_THUMB_BYTES: usize = 8 * 1024 * 1024;
const LOCAL_ASSET_TIMEOUT_MS: i32 = 5_000;
const THUMB_FETCH_TIMEOUT_MS: i32 = 10_000;

fn parse_positive_i64(value: &Value) -> Option<i64> {
    match value {
        Value::Number(n) => n.as_i64().filter(|&v| v > 0),
        Value::String(s) => s.trim().parse::<i64>().ok().filter(|&v| v > 0),
        _ => None,
    }
}

fn extract_cover_asset_id(metadata: &Map<String, Value>) -> Option<i64> {
    if let Some(assets) = metadata.get("assets") {
        if let Some(arr) = assets.as_array() {
            for entry in arr {
                let key = entry
                    .get("key")
                    .or_else(|| entry.get("slot"))
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_default();
                if key == "cover" || key == "thumb" || key == "thumbnail" {
                    if let Some(id) = entry
                        .get("value")
                        .or_else(|| entry.get("asset_id"))
                        .and_then(parse_positive_i64)
                    {
                        return Some(id);
                    }
                }
            }
        } else if let Some(obj) = assets.as_object() {
            for slot in ["cover", "thumb", "thumbnail"] {
                if let Some(id) = obj.get(slot).and_then(parse_positive_i64) {
                    return Some(id);
                }
            }
        }
    }
    for key in ["cover_asset_id", "thumb_asset_id"] {
        if let Some(id) = metadata.get(key).and_then(parse_positive_i64) {
            return Some(id);
        }
    }
    None
}

fn resolve_lanlu_local_port() -> u16 {
    std::env::var("PORT")
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(8082)
}

fn load_local_cover_from_lanlu_asset(
    asset_id: i64,
    lanlu_api_token: &str,
) -> Result<cover_sim::CoverVisualProfile, String> {
    let port = resolve_lanlu_local_port();
    let url = format!("http://127.0.0.1:{port}/api/assets/{asset_id}");
    let mut headers = vec![(
        "Accept".to_string(),
        "image/avif,image/webp,image/jpeg,image/png,image/gif,*/*;q=0.8".to_string(),
    )];
    let clean_token = normalize_lanlu_api_token(lanlu_api_token);
    if !clean_token.is_empty() {
        headers.push(("Authorization".to_string(), format!("Bearer {clean_token}")));
    }
    let t_http = Instant::now();
    let resp = http_request_with_policy(
        "GET",
        &url,
        None,
        None,
        &[],
        &headers,
        LOCAL_ASSET_TIMEOUT_MS,
        &[Duration::from_millis(300)],
    )?;
    let http_ms = t_http.elapsed().as_millis() as u64;
    if !(200..300).contains(&resp.status) {
        return Err(format!("GET {url} returned HTTP {}", resp.status));
    }
    if resp.body.is_empty() {
        return Err(format!("GET {url} returned empty body"));
    }
    if resp.body.len() > MAX_LOCAL_COVER_BYTES {
        return Err(format!("asset #{asset_id} too large: {} bytes", resp.body.len()));
    }
    if looks_like_html_payload(&resp.body) {
        return Err(format!("GET {url} returned HTML instead of image"));
    }
    let decoded = cover_sim::decode_cover_profile_timed(&resp.body)?;
    let profile = decoded.profile;
    if is_debug_mode_enabled() {
        HostBridge::log(
            1,
            &format!(
                "[CoverSim] 已直读 Lanlu 缩略图资产 #{} ({} bytes, {}x{}, chroma={:.1}) [http={}ms decode={}ms feat={}ms]，免解压",
                asset_id,
                resp.body.len(),
                profile.width,
                profile.height,
                profile.full.chroma_energy,
                http_ms,
                decoded.decode_ms,
                decoded.feature_ms
            ),
        );
    }
    Ok(profile)
}

fn host_export_path_to_wasi_candidates(raw_path: &str, archive_id: &str) -> Vec<String> {
    let mut out = Vec::new();
    let trimmed = raw_path.trim().replace('\\', "/");
    if trimmed.is_empty() {
        return out;
    }
    // Lanlu mounts `${pluginDir}` at `/plugin` in WASI, while export_cover_for_search
    // returns host paths like `/app/data/cache/plugins/ehdb/cache/<archive_id>/cover_original.<ext>`.
    if let Some(pos) = trimmed.rfind("/cache/") {
        let guest = format!("/plugin{}", &trimmed[pos..]);
        if !out.contains(&guest) {
            out.push(guest);
        }
    }
    if let Some(file_name) = trimmed.rsplit('/').next().filter(|s| !s.is_empty()) {
        let guest = format!("/plugin/cache/{archive_id}/{file_name}");
        if !out.contains(&guest) {
            out.push(guest);
        }
    }
    if !out.contains(&trimmed) {
        out.push(trimmed);
    }
    out
}

fn normalize_thumb_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with("//") {
        return format!("https:{trimmed}");
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return trimmed.to_string();
    }
    if trimmed.starts_with('/') {
        return format!("https://ehgt.org{trimmed}");
    }
    format!("https://{trimmed}")
}

fn build_thumb_candidate_urls(raw: &str, has_ex_auth: bool) -> Vec<String> {
    let primary = normalize_thumb_url(raw);
    if primary.is_empty() {
        return Vec::new();
    }
    let mut urls = Vec::new();
    if let Ok(parsed) = Url::parse(&primary) {
        let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
        let path_q = request_path(&parsed);
        if host == "s.exhentai.org" || host == "exhentai.org" {
            let ehgt_alt = format!("https://ehgt.org{path_q}");
            if !has_ex_auth {
                // Without valid ExHentai cookies, s.exhentai.org returns Sad Panda; try ehgt.org first.
                urls.push(ehgt_alt);
                urls.push(primary);
            } else {
                urls.push(primary);
                if !urls.contains(&ehgt_alt) {
                    urls.push(ehgt_alt);
                }
            }
            return urls;
        } else if host == "ehgt.org" && has_ex_auth {
            urls.push(primary);
            // ehgt.org serves thumbnails at `/<xx>/<yy>/...` (without `/t/`), while
            // s.exhentai.org requires the `/t/` prefix (`/t/<xx>/<yy>/...`).
            let ex_path = if path_q.starts_with("/t/") {
                path_q.clone()
            } else if path_q.starts_with('/') {
                format!("/t{path_q}")
            } else {
                format!("/t/{path_q}")
            };
            let ex_alt = format!("https://s.exhentai.org{ex_path}");
            if !urls.contains(&ex_alt) {
                urls.push(ex_alt);
            }
            return urls;
        }
    }
    urls.push(primary);
    urls
}

fn looks_like_html_payload(bytes: &[u8]) -> bool {
    let sample = bytes
        .iter()
        .copied()
        .skip_while(|b| b.is_ascii_whitespace())
        .take(16)
        .collect::<Vec<_>>();
    let lower = String::from_utf8_lossy(&sample).to_ascii_lowercase();
    lower.starts_with("<!doctype") || lower.starts_with("<html") || lower.starts_with("<head")
}

fn is_eh_error_placeholder_response(
    requested_url: &str,
    final_url: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Option<&'static str> {
    let final_lower = final_url.to_ascii_lowercase();
    if final_lower.contains("/509.gif")
        || final_lower.contains("/509s.gif")
        || final_lower.contains("sadpanda")
        || final_lower.contains("/blank.gif")
    {
        return Some("redirected to E-Hentai 509/placeholder image");
    }

    let req_path_lower = Url::parse(requested_url)
        .ok()
        .map(|u| u.path().to_ascii_lowercase())
        .unwrap_or_else(|| requested_url.to_ascii_lowercase());
    let expected_non_gif = req_path_lower.ends_with(".jpg")
        || req_path_lower.ends_with(".jpeg")
        || req_path_lower.ends_with(".webp")
        || req_path_lower.ends_with(".png");

    let is_gif_magic = body.starts_with(b"GIF87a") || body.starts_with(b"GIF89a");
    let is_gif_ct = header_value(headers, "Content-Type")
        .map(|v| v.to_ascii_lowercase().contains("image/gif"))
        .unwrap_or(false);
    if expected_non_gif && (is_gif_magic || is_gif_ct) {
        return Some("received GIF error placeholder (509/SadPanda) for non-GIF thumbnail URL");
    }

    None
}

fn fetch_remote_thumb_bytes(
    raw_url: &str,
    cookies: &[LoginCookie],
    has_ex_auth: bool,
    pool: &mut HttpKeepAlivePool,
) -> Result<(Vec<u8>, bool, HttpTiming), String> {
    let urls = build_thumb_candidate_urls(raw_url, has_ex_auth);
    if urls.is_empty() {
        return Err("empty thumbnail URL".to_string());
    }
    let headers = vec![(
        "Accept".to_string(),
        "image/webp,image/jpeg,image/png,image/gif,*/*;q=0.8".to_string(),
    )];
    let mut last_err = String::new();
    for url in urls {
        let referer = if url.contains("exhentai.org") {
            "https://exhentai.org/"
        } else {
            "https://e-hentai.org/"
        };
        for placeholder_try in 0..2 {
            match http_request_with_policy_pooled(
                "GET",
                &url,
                None,
                Some(referer),
                cookies,
                &headers,
                THUMB_FETCH_TIMEOUT_MS,
                &[Duration::from_millis(800), Duration::from_millis(2000)],
                Some(pool),
            ) {
                Ok(resp) if (200..300).contains(&resp.status) => {
                    if resp.body.is_empty() {
                        last_err = format!("empty thumbnail body from {url}");
                        if placeholder_try == 0 {
                            std::thread::sleep(Duration::from_millis(1000));
                            continue;
                        }
                        break;
                    }
                    if resp.body.len() > MAX_REMOTE_THUMB_BYTES {
                        last_err =
                            format!("thumbnail too large ({} bytes) from {url}", resp.body.len());
                        break;
                    }
                    if looks_like_html_payload(&resp.body) {
                        last_err = format!("HTML error payload instead of image from {url}");
                        if placeholder_try == 0 {
                            std::thread::sleep(Duration::from_millis(1000));
                            continue;
                        }
                        break;
                    }
                    if let Some(reason) = is_eh_error_placeholder_response(
                        &url,
                        &resp.final_url,
                        &resp.headers,
                        &resp.body,
                    ) {
                        last_err = format!("{reason} ({url}, {} bytes)", resp.body.len());
                        if placeholder_try == 0 && !url.contains("exhentai.org") {
                            std::thread::sleep(Duration::from_millis(1500));
                            continue;
                        }
                        break;
                    }
                    return Ok((resp.body, resp.reused_conn, resp.timing));
                }
                Ok(resp) => {
                    last_err = format!("HTTP {} from {url}", resp.status);
                    break;
                }
                Err(err) => {
                    last_err = format!("fetch {url} failed: {err}");
                    break;
                }
            }
        }
    }
    Err(last_err)
}

fn load_local_cover_from_archive_export(
    archive_id: &str,
) -> Result<cover_sim::CoverVisualProfile, String> {
    let t_export = Instant::now();
    let exported = HostBridge::export_cover_for_search(archive_id)?;
    let export_ms = t_export.elapsed().as_millis() as u64;
    let _ = (&exported.archive_id, &exported.entry_name, &exported.original_sha1, &exported.upload_sha1);
    let mut candidate_paths = Vec::new();
    for raw in [exported.original_path.as_str(), exported.upload_path.as_str()] {
        for mapped in host_export_path_to_wasi_candidates(raw, archive_id) {
            if !candidate_paths.contains(&mapped) {
                candidate_paths.push(mapped);
            }
        }
    }
    if candidate_paths.is_empty() {
        return Err("宿主未返回本地封面路径 (original_path / upload_path 均为空)".to_string());
    }

    let mut last_err = String::new();
    for path in candidate_paths {
        let t_read = Instant::now();
        match fs::read(&path) {
            Ok(bytes) if bytes.is_empty() => {
                last_err = format!("本地封面文件为空: {path}");
            }
            Ok(bytes) if bytes.len() > MAX_LOCAL_COVER_BYTES => {
                last_err = format!("本地封面文件过大 ({} bytes): {path}", bytes.len());
            }
            Ok(bytes) => {
                let read_ms = t_read.elapsed().as_millis() as u64;
                match cover_sim::decode_cover_profile_timed(&bytes) {
                    Ok(decoded) => {
                        let profile = decoded.profile;
                        if is_debug_mode_enabled() {
                            HostBridge::log(
                                1,
                                &format!(
                                    "[CoverSim] 已通过回退提取读取本地封面 {} ({} bytes, {}x{}) [export={}ms read={}ms decode={}ms feat={}ms]",
                                    path,
                                    bytes.len(),
                                    profile.width,
                                    profile.height,
                                    export_ms,
                                    read_ms,
                                    decoded.decode_ms,
                                    decoded.feature_ms
                                ),
                            );
                        }
                        return Ok(profile);
                    }
                    Err(err) => {
                        last_err = format!("解码本地封面 {path} 失败: {err}");
                    }
                }
            }
            Err(err) => {
                last_err = format!("读取本地封面 {path} 失败: {err}");
            }
        }
    }
    Err(last_err)
}

fn load_local_cover_profile(
    archive_id: &str,
    initial_cover_asset_id: Option<i64>,
    lanlu_api_token: &str,
) -> Result<cover_sim::CoverVisualProfile, String> {
    // Tier 1 (Zero decompression): read Lanlu's already-generated cover thumbnail asset via local HTTP API.
    // Note: Lanlu's `/api/assets/{id}` route is protected by `AuthMiddleware.requiredAuthMiddleware()`
    // (Bearer token or auth_token cookie), so a user-configured `lanlu_api_token` is required for direct read.
    let asset_id = initial_cover_asset_id.or_else(|| {
        HostBridge::get_archive_metadata(archive_id)
            .ok()
            .map(ensure_metadata_object)
            .and_then(|meta| extract_cover_asset_id(&meta))
    });

    let mut asset_err = String::new();
    let clean_token = normalize_lanlu_api_token(lanlu_api_token);
    match asset_id {
        Some(id) if !clean_token.is_empty() => {
            HostBridge::progress(58, &format!("正在直读本地缩略图资产 (#{id})..."));
            match load_local_cover_from_lanlu_asset(id, &clean_token) {
                Ok(profile) => return Ok(profile),
                Err(err) => {
                    if is_debug_mode_enabled() {
                        HostBridge::log(
                            2,
                            &format!("[CoverSim] 直读 Lanlu 缩略图资产 #{id} 失败 ({err})，回退提取压缩包封面"),
                        );
                    }
                    if err.contains("HTTP 401") || err.contains("HTTP 403") {
                        HostBridge::progress(
                            62,
                            &format!("缩略图资产(#{id})鉴权失败，回退提取压缩包封面..."),
                        );
                    } else {
                        HostBridge::progress(
                            62,
                            &format!("缩略图资产(#{id})直读失败，回退提取压缩包封面..."),
                        );
                    }
                    asset_err = err;
                }
            }
        }
        Some(id) => {
            if is_debug_mode_enabled() {
                HostBridge::log(
                    1,
                    &format!(
                        "[CoverSim] 已命中封面资产 #{id}，但未配置 lanlu_api_token（Lanlu /api/assets/{id} 需登录鉴权），本次回退提取压缩包封面"
                    ),
                );
            }
            HostBridge::progress(62, "未配置 Lanlu Token，正在快速提取压缩包封面...");
        }
        None => {
            if is_debug_mode_enabled() {
                HostBridge::log(
                    1,
                    "[CoverSim] 当前档案元数据未包含封面资产 ID，正在快速提取压缩包封面",
                );
            }
            HostBridge::progress(62, "未命中缩略图资产，正在快速提取压缩包封面...");
        }
    }

    // Tier 2 (Fallback): fast archive cover extraction without ffmpeg transcoding + WASI /plugin path mapping.
    load_local_cover_from_archive_export(archive_id).map_err(|export_err| {
        if asset_err.is_empty() {
            export_err
        } else {
            format!("asset_err={asset_err}; export_err={export_err}")
        }
    })
}

#[derive(Clone, Debug)]
struct VerifiedCandidate {
    candidate: EhdbCandidate,
    similarity: Option<cover_sim::SimilarityBreakdown>,
}

#[derive(Clone, Debug)]
enum CoverVerifyOutcome {
    /// Disabled, local cover unreadable, or all thumbnail fetches failed -> passthrough original ranked list
    Skipped(Vec<VerifiedCandidate>),
    /// Found the first candidate within top-N passing `> threshold_pct` and stopped early.
    /// Keeps the exact original title/score ranking order without promoting the cover-matched item
    /// or demoting rejected items (a double-page spread cover can score low even when its gallery
    /// has the most accurate tags, whereas a lower-ranked cover match may be missing tags).
    Passed {
        candidates: Vec<VerifiedCandidate>,
        matched_index: usize,
        compared_count: usize,
        top_n: usize,
    },
    /// At least 1 thumbnail compared, but ALL checked candidates (up to top-N) were `<= threshold_pct`.
    /// Manual mode stays in the candidate pool UI (with sentinel reject option at index 0),
    /// while batch/non-interactive mode auto-selects default_index=0 and blocks as no high-confidence match.
    RejectedAll {
        candidates: Vec<VerifiedCandidate>,
        top_n: usize,
        compared_count: usize,
        max_sim_pct: f32,
        threshold_pct: f32,
    },
}

fn filter_top_candidates_by_similarity<F>(
    ranked: Vec<EhdbCandidate>,
    threshold_pct: f32,
    max_candidates: usize,
    mut score_candidate: F,
) -> CoverVerifyOutcome
where
    F: FnMut(usize, &EhdbCandidate) -> Result<cover_sim::SimilarityBreakdown, String>,
{
    let limit = max_candidates.clamp(MIN_COVER_VERIFY_CANDIDATES, MAX_COVER_VERIFY_CANDIDATES_LIMIT);
    let top_n = ranked.len().min(limit);
    let mut annotated = Vec::with_capacity(ranked.len());
    let mut compared_count = 0usize;
    let mut max_sim_pct = 0.0f32;
    let mut matched_index: Option<usize> = None;

    for (idx, item) in ranked.into_iter().enumerate() {
        if matched_index.is_some() || idx >= top_n {
            // Early-stopped or beyond top-N: preserve remaining unchecked candidates in original title order.
            annotated.push(VerifiedCandidate {
                candidate: item,
                similarity: None,
            });
            continue;
        }

        match score_candidate(idx, &item) {
            Ok(breakdown) => {
                compared_count += 1;
                if breakdown.score_pct > max_sim_pct {
                    max_sim_pct = breakdown.score_pct;
                }
                if breakdown.score_pct > threshold_pct {
                    matched_index = Some(idx);
                }
                annotated.push(VerifiedCandidate {
                    candidate: item,
                    similarity: Some(breakdown),
                });
            }
            Err(_) => {
                annotated.push(VerifiedCandidate {
                    candidate: item,
                    similarity: None,
                });
            }
        }
    }

    if let Some(hit_idx) = matched_index {
        // 仅对最终排序好的候选池执行封面比对，严格保持原标题/标签权重排序（不置顶命中项、不移位未达标项），
        // 仅在原位标注封面相似度，防止跨页封面导致标签更全的首选画廊被降位或缺失标签的次选画廊误置顶。
        return CoverVerifyOutcome::Passed {
            candidates: annotated,
            matched_index: hit_idx,
            compared_count,
            top_n,
        };
    }

    if compared_count == 0 {
        return CoverVerifyOutcome::Skipped(annotated);
    }

    CoverVerifyOutcome::RejectedAll {
        candidates: annotated,
        top_n,
        compared_count,
        max_sim_pct,
        threshold_pct,
    }
}

fn verify_top_candidates_with_local_cover(
    archive_id: &str,
    raw_title: &str,
    cover_asset_id: Option<i64>,
    ranked: Vec<EhdbCandidate>,
    cover_verify: &CoverVerifyConfig,
) -> CoverVerifyOutcome {
    if !cover_verify.enabled || archive_id.trim().is_empty() || ranked.is_empty() {
        let passthrough = ranked
            .into_iter()
            .map(|candidate| VerifiedCandidate {
                candidate,
                similarity: None,
            })
            .collect();
        return CoverVerifyOutcome::Skipped(passthrough);
    }

    let debug = is_debug_mode_enabled();
    if debug {
        HostBridge::log(
            1,
            &format!(
                "[CoverSim] 开始校验 archive={} title={} (上限={} 阈值={:.0}%)",
                archive_id,
                raw_title,
                cover_verify
                    .max_candidates
                    .clamp(MIN_COVER_VERIFY_CANDIDATES, MAX_COVER_VERIFY_CANDIDATES_LIMIT),
                cover_verify.threshold_pct
            ),
        );
    }

    let local_profile =
        match load_local_cover_profile(archive_id, cover_asset_id, &cover_verify.lanlu_api_token) {
            Ok(p) => p,
            Err(err) => {
                if debug {
                    HostBridge::log(
                        2,
                        &format!("本地封面读取失败，跳过封面相似度校验并回退标题排序: {err}"),
                    );
                } else {
                    HostBridge::log(2, "[CoverSim] 本地封面读取失败，回退标题排序结果");
                }
                let passthrough = ranked
                    .into_iter()
                    .map(|candidate| VerifiedCandidate {
                        candidate,
                        similarity: None,
                    })
                    .collect();
                return CoverVerifyOutcome::Skipped(passthrough);
            }
        };

    let cookies = load_eh_login_cookies();
    let has_ex_auth = cookies.iter().any(|c| {
        c.name == "igneous"
            && !c.value.trim().is_empty()
            && !c.value.trim().eq_ignore_ascii_case("mystery")
    });
    let top_n = ranked.len().min(
        cover_verify
            .max_candidates
            .clamp(MIN_COVER_VERIFY_CANDIDATES, MAX_COVER_VERIFY_CANDIDATES_LIMIT),
    );

    #[derive(Clone)]
    struct RemoteThumbEval {
        breakdown: cover_sim::SimilarityBreakdown,
        remote_w: u32,
        remote_h: u32,
        remote_bytes: usize,
        remote_chroma: f32,
        http_ms: u64,
        http_timing: HttpTiming,
        decode_ms: u64,
        feat_ms: u64,
        cmp_ms: u64,
        conn_tag: &'static str,
    }

    let mut url_cache: HashMap<String, Result<RemoteThumbEval, String>> = HashMap::new();
    let mut thumb_pool = HttpKeepAlivePool::default();

    let outcome = filter_top_candidates_by_similarity(
        ranked,
        cover_verify.threshold_pct,
        cover_verify.max_candidates,
        |idx, item| {
            let pct = 68 + ((idx + 1) * 18 / top_n.max(1)) as i32;
            HostBridge::progress(
                pct.min(88),
                &format!("正在拉取并比对 E 站缩略图 ({}/{})...", idx + 1, top_n),
            );
            let norm_url = normalize_thumb_url(&item.cover);
            if norm_url.is_empty() {
                if debug {
                    HostBridge::log(
                        2,
                        &format!("[CoverSim] #{} gid={} 缺少缩略图 URL，跳过比对", idx + 1, item.gid),
                    );
                }
                return Err("missing thumb url".to_string());
            }

            let eval = if let Some(cached) = url_cache.get(&norm_url) {
                cached.clone().map(|mut info| {
                    info.http_ms = 0;
                    info.http_timing = HttpTiming::default();
                    info.decode_ms = 0;
                    info.feat_ms = 0;
                    info.cmp_ms = 0;
                    info.conn_tag = "cache";
                    info
                })
            } else {
                let t_http = Instant::now();
                let fetched = fetch_remote_thumb_bytes(&norm_url, &cookies, has_ex_auth, &mut thumb_pool);
                let http_ms = t_http.elapsed().as_millis() as u64;
                let computed = fetched.and_then(|(bytes, reused_conn, http_timing)| {
                    let remote_bytes = bytes.len();
                    let decoded = cover_sim::decode_cover_profile_timed(&bytes)?;
                    let t_cmp = Instant::now();
                    let breakdown =
                        cover_sim::compare_cover_profiles(&local_profile, &decoded.profile);
                    let cmp_ms = t_cmp.elapsed().as_millis() as u64;
                    Ok(RemoteThumbEval {
                        breakdown,
                        remote_w: decoded.profile.width,
                        remote_h: decoded.profile.height,
                        remote_bytes,
                        remote_chroma: decoded.profile.full.chroma_energy,
                        http_ms,
                        http_timing,
                        decode_ms: decoded.decode_ms,
                        feat_ms: decoded.feature_ms,
                        cmp_ms,
                        conn_tag: if reused_conn { "reused" } else { "new" },
                    })
                });
                url_cache.insert(norm_url.clone(), computed.clone());
                computed
            };

            if debug {
                match &eval {
                    Ok(info) => {
                        let b = info.breakdown;
                        let status = if b.score_pct > cover_verify.threshold_pct {
                            "PASS"
                        } else {
                            "REJECT"
                        };
                        let http_detail = match info.conn_tag {
                            "new" => {
                                let cert_tag = if info.http_timing.cert_cache.is_empty() {
                                    String::new()
                                } else {
                                    format!("({})", info.http_timing.cert_cache)
                                };
                                format!(
                                    "new: tcp_proxy={}ms tls={}ms{} io={}ms",
                                    info.http_timing.tcp_proxy_ms,
                                    info.http_timing.tls_ms,
                                    cert_tag,
                                    info.http_timing.io_ms
                                )
                            }
                            "reused" => format!("reused: io={}ms", info.http_timing.io_ms),
                            other => other.to_string(),
                        };
                        HostBridge::log(
                            1,
                            &format!(
                                "[CoverSim] #{} [{}] gid={} sim={:.1}% (grad={:.1}% zncc={:.1}% chroma={:.1}%{} hash={:.1}% mode={}) [local={}x{}/c={:.1} remote={}x{}/{}B/c={:.1}] [http={}ms({}) decode={}ms feat={}ms cmp={}ms] title={}",
                                idx + 1,
                                status,
                                item.gid,
                                b.score_pct,
                                b.grad_pct,
                                b.zncc_y_pct,
                                b.chroma_pct,
                                if b.used_chroma { "" } else { "[gray]" },
                                b.hash_pct,
                                b.matched_mode,
                                local_profile.width,
                                local_profile.height,
                                local_profile.full.chroma_energy,
                                info.remote_w,
                                info.remote_h,
                                info.remote_bytes,
                                info.remote_chroma,
                                info.http_ms,
                                http_detail,
                                info.decode_ms,
                                info.feat_ms,
                                info.cmp_ms,
                                item.title
                            ),
                        );
                    }
                    Err(err) => {
                        HostBridge::log(
                            2,
                            &format!(
                                "[CoverSim] #{} gid={} 缩略图比对失败: {}",
                                idx + 1,
                                item.gid,
                                err
                            ),
                        );
                    }
                }
            }
            eval.map(|info| info.breakdown)
        },
    );

    match &outcome {
        CoverVerifyOutcome::Skipped(_) => {
            HostBridge::log(
                2,
                &format!(
                    "[CoverSim] 前 {} 个候选均未能拉取或解码缩略图，回退标题排序结果",
                    top_n
                ),
            );
        }
        CoverVerifyOutcome::Passed {
            matched_index,
            compared_count,
            top_n,
            ..
        } => {
            if debug {
                if *matched_index + 1 < *top_n {
                    HostBridge::log(
                        1,
                        &format!(
                            "[CoverSim] 第 {} 个候选命中阈值 (>{:.0}%)，提前停止后续比对（本次共比对 {}/{} 项）",
                            matched_index + 1,
                            cover_verify.threshold_pct,
                            compared_count,
                            top_n
                        ),
                    );
                }
            } else {
                HostBridge::log(
                    1,
                    &format!(
                        "[CoverSim] 封面校验通过（命中第 {} 项，共比对 {}/{} 项）",
                        matched_index + 1,
                        compared_count,
                        top_n
                    ),
                );
            }
        }
        CoverVerifyOutcome::RejectedAll {
            top_n,
            compared_count,
            max_sim_pct,
            threshold_pct,
            ..
        } => {
            if debug {
                HostBridge::log(
                    2,
                    &format!(
                        "[CoverSim] 前 {} 个候选中比对了 {} 个缩略图，最高相似度 {:.1}% <= {:.0}%；手动模式将停留候选列表供排查，批量模式将通过默认拦截项自动阻断 (archive={} title={})",
                        top_n, compared_count, max_sim_pct, threshold_pct, archive_id, raw_title
                    ),
                );
            } else {
                HostBridge::log(
                    2,
                    &format!(
                        "[CoverSim] 封面校验未通过（暂无高置信结果，前 {} 候选最高 {:.1}% <= {:.0}%）",
                        top_n, max_sim_pct, threshold_pct
                    ),
                );
            }
        }
    }
    outcome
}

fn build_candidate_ui_option(
    entry: &VerifiedCandidate,
    jpntitle: bool,
    threshold_pct: f32,
    show_unverified_tag: bool,
) -> Value {
    let item = &entry.candidate;
    let combined = format!("{} {}", item.title, item.title_alt);
    let mut tag = match entry.similarity {
        Some(sim) if sim.score_pct <= threshold_pct => format!("⚠️【封面 {:.0}% 未达标】", sim.score_pct),
        Some(sim) => format!("【封面 {:.0}%】", sim.score_pct),
        None if show_unverified_tag => "【未比对】".to_string(),
        None => String::new(),
    };
    tag.push_str(format_candidate_language_badge(&combined, &item.tags));

    let (is_unc, is_textless, is_colorized, is_sample, is_ongoing, is_incomplete, is_ai) =
        match_secondary_flags_slice(&combined, &item.tags);
    if is_unc { tag.push_str("【无修正】"); }
    if is_textless { tag.push_str("【无字】"); }
    if is_colorized { tag.push_str("【全彩】"); }
    if is_sample { tag.push_str("【Sample】"); }
    if is_ongoing { tag.push_str("【连载中】"); }
    if is_incomplete { tag.push_str("【Incomplete】"); }
    if is_ai { tag.push_str("【AI生成】"); }

    let display_title = if jpntitle && !item.title.is_empty() {
        &item.title
    } else if !item.title_alt.is_empty() {
        &item.title_alt
    } else if !item.title.is_empty() {
        &item.title
    } else {
        "Untitled"
    };

    let mut desc = build_candidate_description(item, jpntitle);
    if let Some(sim) = entry.similarity {
        desc.push_str(&format!(
            " | CoverSim: {:.1}% (Grad:{:.0}% ZNCC:{:.0}% Hash:{:.0}%)",
            sim.score_pct, sim.grad_pct, sim.zncc_y_pct, sim.hash_pct
        ));
    }

    json!({
        "label": format!("{tag} {display_title}"),
        "description": desc,
        "cover": item.cover,
    })
}

fn resolve_selection_from_outcome<S>(
    outcome: CoverVerifyOutcome,
    cutoff: &str,
    jpntitle: bool,
    threshold_pct: f32,
    mut run_select: S,
) -> Result<EhdbCandidate, String>
where
    S: FnMut(&str, Vec<Value>, &str, i32) -> Result<usize, String>,
{
    let title = if !cutoff.is_empty() {
        format!("EHDB 候选匹配 (收录至: {})", cutoff)
    } else {
        "EHDB 候选匹配".to_string()
    };

    match outcome {
        CoverVerifyOutcome::Passed {
            candidates: verified_list,
            matched_index,
            compared_count,
            top_n,
        } => {
            let options = verified_list
                .iter()
                .map(|entry| build_candidate_ui_option(entry, jpntitle, threshold_pct, true))
                .collect::<Vec<_>>();
            let early_stop_note = if matched_index + 1 < top_n {
                "并提前停止"
            } else {
                ""
            };
            let message = format!(
                "已通过封面相似度校验（第 {} 项命中 >{:.0}%，共比对 {}/{} 项{}，保持原标题权重排序），请选择版本：",
                matched_index + 1,
                threshold_pct,
                compared_count,
                top_n,
                early_stop_note,
            );
            let index = run_select(&title, options, &message, 0)?;
            verified_list
                .get(index)
                .or_else(|| verified_list.first())
                .map(|entry| entry.candidate.clone())
                .ok_or_else(|| "未选择任何候选画廊 / No candidate selected".to_string())
        }
        CoverVerifyOutcome::Skipped(verified_list) => {
            let options = verified_list
                .iter()
                .map(|entry| build_candidate_ui_option(entry, jpntitle, threshold_pct, false))
                .collect::<Vec<_>>();
            let message = "检测到离线库匹配条目，请选择版本（按精准权重排序）：";
            let index = run_select(&title, options, message, 0)?;
            verified_list
                .get(index)
                .or_else(|| verified_list.first())
                .map(|entry| entry.candidate.clone())
                .ok_or_else(|| "未选择任何候选画廊 / No candidate selected".to_string())
        }
        CoverVerifyOutcome::RejectedAll {
            candidates,
            top_n,
            compared_count,
            max_sim_pct,
            threshold_pct,
        } => {
            // Option 0 is the sentinel block option with default_index = 0:
            // - Batch/non-interactive mode: Lanlu ui.select returns default_index = 0 and blocks.
            // - Manual interactive mode: Lanlu stays on the candidate pool popup so the user can inspect
            //   every candidate's thumbnail & similarity score, click Option 0 (or Cancel) to abort, or
            //   manually pick a candidate below.
            let mut options = Vec::with_capacity(candidates.len() + 1);
            options.push(json!({
                "label": format!(
                    "⛔【封面未达标 · 放弃本次刮削 】前 {} 候选最高 {:.1}% ≤ {:.0}%",
                    top_n, max_sim_pct, threshold_pct
                ),
                "description": format!(
                    "前 {} 个候选与本地封面相似度均未超过阈值；批量识别将自动选中此项阻断（视为未搜到高置信结果），手动刮削可查看下方候选缩略图排查错误结果或强制点选",
                    top_n
                ),
                "cover": "",
            }));
            for entry in &candidates {
                options.push(build_candidate_ui_option(entry, jpntitle, threshold_pct, true));
            }

            let message = format!(
                "⚠️ 封面相似度校验未通过（前 {} 候选比对 {} 项，最高 {:.1}% ≤ {:.0}%）。选取首项放弃刮削；批量识别将自动阻断：",
                top_n, compared_count, max_sim_pct, threshold_pct
            );
            let index = run_select(&title, options, &message, 0)?;
            if index == 0 {
                return Err(format!(
                    "离线库暂无高置信匹配结果（封面相似度校验未通过：前 {} 候选比对 {} 项，最高 {:.1}% <= {:.0}%，已自动阻断） / No high-confidence match in EHDB (cover similarity rejected top-{}: {} compared, max {:.1}% <= {:.0}%)",
                    top_n, compared_count, max_sim_pct, threshold_pct, top_n, compared_count, max_sim_pct, threshold_pct
                ));
            }
            candidates
                .get(index - 1)
                .map(|entry| entry.candidate.clone())
                .ok_or_else(|| "未选择任何候选画廊 / No candidate selected".to_string())
        }
    }
}

fn select_best_match_prepared(
    client: &mut PgClient,
    archive_id: &str,
    cover_asset_id: Option<i64>,
    prepared_rows: Vec<PreparedDbRow>,
    context: &TitleSearchContext,
    raw_title: &str,
    expected_lang: ExpectedLang,
    jpntitle: bool,
    cover_verify: &CoverVerifyConfig,
) -> Result<GalleryMatch, String> {
    let recalled_count = prepared_rows.len();
    let ranked = rank_prepared_candidates(prepared_rows, context, raw_title, expected_lang);
    let last_posted = fetch_db_last_posted(client);
    let cutoff = if last_posted.len() >= 10 { &last_posted[..10] } else { &last_posted };

    if ranked.is_empty() {
        if is_debug_mode_enabled() {
            HostBridge::log(
                2,
                &format!(
                    "[EHDB] 暂无高置信匹配结果（库内初筛召回 {} 条，但全部未通过标题/作者强匹配过滤，未进入封面校验，收录截止: {}） archive={} title={}",
                    recalled_count,
                    if cutoff.is_empty() { "未知" } else { cutoff },
                    archive_id,
                    raw_title
                ),
            );
        } else {
            HostBridge::log(
                2,
                &format!("[EHDB] 暂无高置信匹配结果（库内初筛召回 {} 条，均未通过强匹配过滤）", recalled_count),
            );
        }
        let msg = if !cutoff.is_empty() {
            format!("离线库暂无高置信匹配结果（收录截止: {}） / No high-confidence match in EHDB (cutoff: {})", cutoff, cutoff)
        } else {
            "离线库暂无高置信匹配结果 / No high-confidence match in EHDB".to_string()
        };
        return Err(msg);
    }

    if !cover_verify.enabled {
        HostBridge::log(1, &format!("[EHDB] 已找到 {} 条匹配候选", ranked.len()));
    }

    let outcome = verify_top_candidates_with_local_cover(
        archive_id,
        raw_title,
        cover_asset_id,
        ranked,
        cover_verify,
    );
    let picked = resolve_selection_from_outcome(
        outcome,
        cutoff,
        jpntitle,
        cover_verify.threshold_pct,
        |title, options, message, default_index| {
            HostBridge::select_index(title, options, message, default_index, 120)
        },
    )?;

    Ok(GalleryMatch {
        gid: picked.gid,
        token: picked.token,
        title: picked.title_alt,
        title_jpn: picked.title,
        tags: picked.tags.clone(),
        category: picked.category.clone(),
        uploader: picked.uploader.clone(),
        posted: picked.posted.clone(),
        thumb: picked.cover.clone(),
    })
}

fn remove_suffix_markers(input: &str) -> String {
    let mut out = input.trim().to_string();
    let lower = out.to_ascii_lowercase();
    for ext in [".zip", ".rar", ".7z", ".cbz", ".cbr"] {
        if lower.ends_with(ext) {
            out.truncate(out.len() - ext.len());
            break;
        }
    }
    out
}

// 区分纯汉字双语（无假名）中的「日文汉字（新字体/国字/日文常用繁体）」与「简体中文独有字」
// 两者字符集严格互斥，不含中日共用同码字（如 国/学/体/宝/声/数/来/当 等）
const JP_DISTINCT_KANJI: &str = "駅広気読売続発関戦鉄銭対団圧囲応価仮観帰駆継鶏芸撃県検権験厳済桜雑歯児実獣縦焼証浄譲斉専繊騒臓択沢単転闘髪変辺満薬訳様竜両緑隣霊齢練労録図処収伝廃拝抜浜払仏並弁舗報豊毎揺頼覧涙暦歴庁黒歩戸別説剣働込畑峠辻枠咲匂凪雫覗馴馬頭愛漢語話請謝東書長門開見車風飛魚鳥電夢楽姉妹娘遊戯";
const SC_ONLY_HANZI: &str = "们这为么吗呢头买卖东书长开关见观爱恶惊惯愿态总变欢戏树机极构样桥档检楼标栏权杀杂梦气汉汤净测济浓涂涌涛涨润渔渗渐满滤滨滩灭灯灵灾灿炉炼烂烧热焕烫营爷牵狭狮狱猎猪献环现电畅疗疯痒痴发皱监盘码砖础硕确碍祸离种积称稳穷窃窍竞笔笼筑筹签简篮类粮紧圣联聪职肠肤肿胀胁胜脉脏脑脱脸腻腾舰舱艳艺节苍苏范荣药获蓝处虚亏虽补衬装裤袜袭规视览觉亲触誉负赶趋跃踪辞辩边达迁过迈运还进远违连迟迹适选递逻遗遥邮邻酿释鉴队阳阴阵阶际陆陈险隐难雏雕雾韩韵飞齐齿龄龙龟优仅仆从仓仪价众伙伟传伤伦伪佣侠侣侦侧俩俭债倾偿储儿兑兰兴养兽军农决况冻凄准凉减凑几凤凭凯击划则刚创删别刮制办务动劲劳势勋汇华协单卫厂厅厉压厌厕厢厦厨县只叶叹吓听启员呜哑哗唤啸喷嘱团园围图圆场坏块坚坛坝坟坠垒垦垫报墙壳壶备复够夸夹夺奋奖妆妇妈妩娇娱婴婶孙宁实宠审宪宽宾对寻导寿将尔尘尝层屉届屡岁岂岗岛岭峡币帅师帐帘帜带帮干广庄庆库应庙庞废异弃张弯弹强归录彻忆忧怀怜恳恼悬惨惩愤战户扑执扩扫扬扰抚抛抢护担拟拥拦拧拨择挚挠挡挣挤挥捞损捡换据掳掷掺揽搀搁搂搅摄摆摊撑撤撵攒敌敛斋斗斩无时旷晓晕暂术杨枪柜栈栖桦桩椭概榄樱欧毁毕氢氧泽洁洒洼浊浏浑涝涩淀湾溃溅滚滥潇炽烛烟烦焖牺狈狰獭玛琐瑶瓮畴疟疡症瘪瘫皑瞎瞩矿砾祷禄秃秽税窝窥笋筛箫篱粪糟纲绚绞绮绯绰缀缴网罗罚罢义习翘翻肃肾胡腊舆茧荐莹萧萨葱蒋蓟蔷蕾虏虾蚁蚂蚕蛰蜕蜗蜡蝇蝉觅订讨训讳讶讹讼讽诀诅诈诊诏诘诙诛诞诡询诣诲诵诽谅谊谍谐谚谬谭谴贞贡贯贮贾贿赎赘赵轧轩辫辽逊邓郑针钉钙钝钞钠钦钩钮钳铭铸铺销锡锤锯闰闸阀阉阎阐隶霉韦韧顷驭驯驴驼骆骇说话请谢译识认让记讲许论设访证评诉词诗诚详该读课谁调谈谋谜谦谣谨谱诱误诺诸谓谎铁钱银铜钟钢钥铃铅错链锁锅锋锦镜镇键钻红约级纪纯纳纵纷纸纹线练组细织终经结绕绘给绝统丝继绩绪续绳维绵综绿缓编缘缚缝缩财贫货贩贪责贤败账质购贴贵贷贸费贺贼资赋赌赏赐赔赖赚赛赞赠赢马驰驱驶驻驾骂骄验骑骗骚骤门闪闭问闯闲间闷闹闻闺阁阅阔车轨转轮软轰轻载较辅辆辈辉辑输页顶项顺须顽顾顿颁颂预领颇颈颊频颗题颜额颠颤鸟鸡鸣鸦鸭鸽鸿鹅鹤鹰鱼鲁鲜鲤鲸风飘飙饥饭饮饰饱饲饵饶饺饼饿馆馋馒";

fn score_jp_vs_sc_kanji(s: &str) -> (usize, usize) {
    let mut jp = 0usize;
    let mut sc = 0usize;
    for c in s.chars() {
        if JP_DISTINCT_KANJI.contains(c) {
            jp += 1;
        } else if SC_ONLY_HANZI.contains(c) {
            sc += 1;
        }
    }
    (jp, sc)
}

fn is_sponsored_platform_name(s: &str) -> bool {
    let lower = s.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "patreon" | "fanbox" | "fantia" | "pixiv" | "skeb" | "ci-en" | "cien" | "gumroad" | "subscribestar" | "booth" | "cwt"
    )
}

fn preprocess_title(title: &str) -> TitleSearchContext {
    let title_nfc: String = title.nfc().collect();
    let title = title_nfc.as_str();
    let mut group = String::new();
    let mut artist = String::new();
    let mut raw_tags = Vec::new();

    let mut blocks: Vec<(&str, String)> = Vec::new();
    let mut current_text = String::new();
    let chars: Vec<char> = title.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        let c = chars[i];
        let pair = match c {
            '[' => Some((']', "square")),
            '【' => Some(('】', "square")),
            '(' => Some((')', "paren")),
            '（' => Some(('）', "paren")),
            _ => None,
        };

        if let Some((close, kind)) = pair {
            let mut depth = 1i32;
            let mut j = i + 1;
            while j < chars.len() {
                if chars[j] == c {
                    depth += 1;
                } else if chars[j] == close {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                j += 1;
            }

            if j < chars.len() {
                if !current_text.trim().is_empty() {
                    blocks.push(("text", current_text.trim().to_string()));
                    current_text.clear();
                }
                let content: String = chars[i + 1..j].iter().collect();
                blocks.push((kind, content.trim().to_string()));
                i = j + 1;
                continue;
            }

            current_text.push(c);
            i += 1;
            continue;
        }

        current_text.push(c);
        i += 1;
    }

    if !current_text.trim().is_empty() {
        blocks.push(("text", current_text.trim().to_string()));
    }

    // 判断首方括号是否为赞助平台且作品名前所有方括号均不含作者名
    let first_sq = blocks.iter().position(|(k, _)| *k == "square");
    let first_text = blocks.iter().position(|(k, c)| *k == "text" && !c.trim().is_empty()).unwrap_or(blocks.len());

    let is_platform_bracket_pack = if let Some(sq_idx) = first_sq {
        if sq_idx < first_text && is_sponsored_platform_name(&blocks[sq_idx].1) {
            let has_author_before_text = blocks[..first_text].iter().enumerate().any(|(idx, (k, content))| {
                if idx == sq_idx {
                    return false;
                }
                if *k == "square" {
                    let is_gid = content.chars().all(|c| c.is_ascii_digit()) && content.len() >= 5;
                    !is_common_tag(content)
                        && !is_date_token(content)
                        && !is_gid
                        && !looks_like_event(content)
                        && !looks_like_commercial_mag(content)
                        && !is_sponsored_platform_name(content)
                } else {
                    false
                }
            });
            !has_author_before_text
        } else {
            false
        }
    } else {
        false
    };

    let platform_bracket_name = if is_platform_bracket_pack {
        blocks[first_sq.unwrap()].1.trim().to_string()
    } else {
        String::new()
    };

    let has_valid_author_square_before_text = blocks[..first_text].iter().any(|(k, content)| {
        if *k == "square" {
            let is_gid_num = content.chars().all(|c| c.is_ascii_digit()) && content.len() >= 5;
            !is_common_tag(content)
                && !is_date_token(content)
                && !is_gid_num
                && !looks_like_event(content)
                && !looks_like_commercial_mag(content)
                && !is_sponsored_platform_name(content)
        } else {
            false
        }
    });

    let mut title_parts = Vec::new();
    let mut post_title_parens = Vec::new();
    let total_blocks = blocks.len();
    let last_text_idx = blocks.iter().rposition(|(k, c)| *k == "text" && !c.trim().is_empty());

    for (block_idx, (kind, content)) in blocks.into_iter().enumerate() {
        if kind == "text" {
            if content.starts_with(']') || content.starts_with('】') {
                let clean = content.trim_start_matches(|c| c == ']' || c == '】').trim();
                let has_later_text = last_text_idx.map_or(false, |last| last > block_idx) && block_idx + 1 < total_blocks;

                if block_idx <= 2
                    && artist.is_empty()
                    && group.is_empty()
                    && title_parts.len() == 1
                    && post_title_parens.len() <= 1
                    && (!clean.is_empty() || has_later_text)
                {
                    group = title_parts.pop().unwrap_or_default();
                    artist = post_title_parens.pop().unwrap_or_default();
                }

                if !clean.is_empty() {
                    title_parts.push(clean.to_string());
                }
                continue;
            }

            if content.ends_with(']') || content.ends_with('】') {
                let clean = content.trim_end_matches(|c| c == ']' || c == '】').trim();
                if !clean.is_empty()
                    && artist.is_empty()
                    && group.is_empty()
                    && title_parts.is_empty()
                    && !is_common_tag(clean)
                {
                    artist = clean.to_string();
                    continue;
                }
            }
            title_parts.push(content);
        } else if kind == "square" {
            let is_gid_num = content.chars().all(|c| c.is_ascii_digit()) && content.len() >= 5;
            if is_platform_bracket_pack && is_sponsored_platform_name(&content) {
                // 首方括号为赞助平台，不作为作者提取
            } else if artist.is_empty()
                && group.is_empty()
                && title_parts.is_empty()
                && !is_common_tag(&content)
                && !is_gid_num
                && !is_date_token(&content)
                && !looks_like_event(&content)
                && !looks_like_commercial_mag(&content)
            {
                if let Some((detected_group, detected_artist)) = split_group_artist(&content) {
                    group = detected_group;
                    artist = detected_artist;
                } else {
                    artist = content.clone();
                }
            }
            raw_tags.push(content);
        } else {
            if looks_like_event(&content) || looks_like_commercial_mag(&content) || is_common_tag(&content) || is_date_token(&content) {
                // 忽略展会、商业杂志、分类标签等
            } else if title_parts.is_empty() && artist.is_empty() && group.is_empty() && !has_valid_author_square_before_text {
                artist = content.clone();
            } else if !title_parts.is_empty() {
                post_title_parens.push(content.clone());
            }
            raw_tags.push(content);
        }
    }

    let mut core = title_parts.join(" ");
    core = remove_suffix_markers(&core);
    core = collapse_spaces(&core);
    let normalized_core = normalize_string(&core);

    let anchor_long_source = build_anchor_long_source(&core);

    let clean_work_side = |s: &str| -> String {
        s.trim().trim_matches(|c: char| matches!(c, '-' | '_' | '～' | '~' | '—' | '·' | '・' | '?' | ',' | '"' | '\'' | '♡' | '♥' | '❤' | '★' | '☆' | '♪' | '[' | ']' | '【' | '】' | '(' | ')' | '（' | '）' | '「' | '」' | '『' | '』')).trim().to_string()
    };

    let mut main_title = core.clone();
    let mut secondary_title: Option<String> = None;

    for sep in ["︱", "｜", "|", "／", "/", " - ", "—"] {
        if let Some(pos) = main_title.find(sep) {
            let left = main_title[..pos].trim();
            let right = main_title[pos + sep.len()..].trim();
            if matches!(sep, "/" | "／") {
                let left_num_or_date = left.chars().all(|c| c.is_ascii_digit()) || is_date_token(left);
                let right_num_or_date = right.chars().all(|c| c.is_ascii_digit()) || is_date_token(right);
                if left_num_or_date || right_num_or_date {
                    continue;
                }
            }
            let left_has_kana = contains_japanese_kana(left);
            let right_has_kana = contains_japanese_kana(right);

            if !left_has_kana && right_has_kana {
                let (l, r) = (left.to_string(), right.to_string());
                main_title = r;
                secondary_title = Some(l);
                break;
            } else if left_has_kana && !right_has_kana {
                let (l, r) = (left.to_string(), right.to_string());
                main_title = l;
                secondary_title = Some(r);
                break;
            } else if !left_has_kana && !right_has_kana {
                let left_has_cjk = left.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c));
                let right_has_cjk = right.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c));
                let left_has_latin = left.chars().any(|c| c.is_ascii_alphabetic());
                let right_has_latin = right.chars().any(|c| c.is_ascii_alphabetic());

                if left_has_latin && !left_has_cjk && right_has_cjk {
                    let (l, r) = (left.to_string(), right.to_string());
                    main_title = l;
                    secondary_title = Some(r);
                    break;
                } else if right_has_latin && !right_has_cjk && left_has_cjk {
                    let (l, r) = (left.to_string(), right.to_string());
                    main_title = r;
                    secondary_title = Some(l);
                    break;
                } else if left_has_cjk && right_has_cjk {
                    // 两侧均为纯汉字（无假名）时，区分日文汉字（新字体/国字/常用繁体）与简体中文独有字：
                    // 优先将日文汉字侧作为主标题，简体中文侧作为副标题
                    let (l_jp, l_sc) = score_jp_vs_sc_kanji(left);
                    let (r_jp, r_sc) = score_jp_vs_sc_kanji(right);
                    let left_is_jp_side = l_jp > l_sc && r_sc > r_jp;
                    let right_is_jp_side = r_jp > r_sc && l_sc > l_jp;
                    let left_only_sc = l_sc > 0 && l_jp == 0 && r_sc == 0;
                    let right_only_sc = r_sc > 0 && r_jp == 0 && l_sc == 0;
                    if left_is_jp_side || right_only_sc {
                        let (l, r) = (left.to_string(), right.to_string());
                        main_title = l;
                        secondary_title = Some(r);
                        break;
                    } else if right_is_jp_side || left_only_sc {
                        let (l, r) = (left.to_string(), right.to_string());
                        main_title = r;
                        secondary_title = Some(l);
                        break;
                    }
                }
            }
        }
    }

    let main_title = clean_work_side(&main_title);
    let secondary_title = secondary_title
        .map(|s| clean_work_side(&s))
        .filter(|s| {
            if s.is_empty() || is_stopword_or_version_slice(s) || s.chars().all(|c| c.is_ascii_digit()) {
                return false;
            }
            let len = s.chars().count();
            if contains_japanese_or_cjk(s) {
                len >= 3
            } else {
                len >= 5 && s.chars().any(|c| c.is_alphabetic())
            }
        });

    let pure_work = extract_pure_work_title(&main_title);
    let is_cjk = contains_japanese_or_cjk(&pure_work);
    let pure_len = pure_work.chars().count();
    
    // 长度门槛：含 CJK 字符 >= 3，纯西文 >= 4
    let final_main_title = if !pure_work.is_empty() && ((is_cjk && pure_len >= 3) || (!is_cjk && pure_len >= 4)) {
        pure_work
    } else {
        main_title
    };
    let normalized_main_title = normalize_string(&final_main_title);

    let all_text = format!("{} {} {}", title, core, raw_tags.join(" "));
    let platforms = extract_platforms(&all_text);
    let date_marker = extract_date_marker(&all_text);

    let has_real_work_token = has_real_work_tokens(&final_main_title);
    let has_real_work = has_real_work_token
        && !final_main_title.is_empty()
        && (contains_japanese_or_cjk(&final_main_title)
            || (!is_generic_platform_term(&final_main_title) && final_main_title.chars().count() >= 2));

    // --- 纯净关键词提取 ---
    let keywords = core
        .split(|c: char| {
            c.is_whitespace()
                || matches!(c, '-' | '_' | '～' | '~' | '、' | '，' | '·' | '・' | '／' | '/' | '︱' | '｜' | '|')
        })
        .filter(|token| token.chars().count() >= 2 && !is_date_token(token) && !is_generic_platform_term(token))
        .take(10)
        .map(str::to_string)
        .collect::<Vec<_>>();

    TitleSearchContext {
        core,
        main_title: final_main_title,
        secondary_title,
        anchor_long_source,
        keywords,
        group,
        artist,
        post_title_parens,
        raw_tags,
        normalized_core,
        normalized_main_title,
        has_real_work,
        platforms,
        date_marker,
        is_platform_bracket_pack,
        platform_bracket_name,
    }
}

fn build_secondary_context(base: &TitleSearchContext, sec_title: &str) -> TitleSearchContext {
    let clean_sec = sec_title.trim().trim_matches(|c: char| matches!(c, '-' | '_' | '～' | '~' | '—' | '·' | '・' | '?' | ',' | '"' | '\'' | '♡' | '♥' | '❤' | '★' | '☆' | '♪' | '[' | ']' | '【' | '】' | '「' | '」' | '『' | '』' | '(' | ')' | '（' | '）')).trim().to_string();
    let pure_sec = extract_pure_work_title(&clean_sec);
    let pure_sec_empty = pure_sec.trim().is_empty();
    let is_cjk = contains_japanese_or_cjk(&pure_sec);
    let pure_len = pure_sec.chars().count();
    let final_sec_title = if !pure_sec.is_empty() && ((is_cjk && pure_len >= 3) || (!is_cjk && pure_len >= 4)) {
        pure_sec
    } else {
        clean_sec.clone()
    };

    let keywords = final_sec_title
        .split(|c: char| {
            c.is_whitespace() || matches!(c, '-' | '_' | '～' | '~' | '、' | '，' | '·' | '・' | '／' | '/' | '︱' | '｜' | '|')
        })
        .filter(|token| token.chars().count() >= 2 && !is_date_token(token) && !is_generic_platform_term(token))
        .take(10)
        .map(str::to_string)
        .collect::<Vec<_>>();

    let anchor_long_source = build_anchor_long_source(&clean_sec);
    let normalized_main_title = normalize_string(&final_sec_title);
    let normalized_core = normalize_string(&clean_sec);

    let has_real_work_token = has_real_work_tokens(&final_sec_title);
    let has_real_work = !pure_sec_empty && has_real_work_token
        && !final_sec_title.is_empty()
        && (contains_japanese_or_cjk(&final_sec_title)
            || (!is_generic_platform_term(&final_sec_title) && final_sec_title.chars().count() >= 2));

    TitleSearchContext {
        core: clean_sec,
        main_title: final_sec_title,
        secondary_title: None,
        anchor_long_source,
        keywords,
        group: base.group.clone(),
        artist: base.artist.clone(),
        post_title_parens: base.post_title_parens.clone(),
        raw_tags: base.raw_tags.clone(),
        normalized_core,
        normalized_main_title,
        has_real_work,
        platforms: base.platforms.clone(),
        date_marker: base.date_marker.clone(),
        is_platform_bracket_pack: base.is_platform_bracket_pack,
        platform_bracket_name: base.platform_bracket_name.clone(),
    }
}


fn calculate_similarity(input: &str, db_title: &str, db_title_jpn: &str) -> i64 {
    let input_lower = input.to_ascii_lowercase();
    let title_lower = db_title.to_ascii_lowercase();
    let title_jpn_lower = db_title_jpn.to_ascii_lowercase();
    let mut score = 0i64;
    if !input_lower.is_empty()
        && (title_lower.contains(&input_lower) || title_jpn_lower.contains(&input_lower))
    {
        score += 50;
    }
    for word in input_lower
        .split(|c: char| c.is_whitespace() || c == '-' || c == '_')
        .filter(|word| word.chars().count() >= 2)
    {
        if title_lower.contains(word) || title_jpn_lower.contains(word) {
            score += 10;
        }
    }
    score
}

fn tag_value_matches(tags: &[String], key: &str, wanted_normalized: &str) -> bool {
    let key_lower = key.to_ascii_lowercase();
    tags.iter().any(|tag| {
        let mut pieces = tag.splitn(2, ':');
        let tag_key = pieces.next().unwrap_or_default().trim().to_ascii_lowercase();
        let value = pieces.next().unwrap_or_default().trim();
        tag_key == key_lower && !value.is_empty() && normalize_string(value) == wanted_normalized
    })
}

fn split_artist_values(artist: &str) -> Vec<String> {
    artist
        .split(|c| matches!(c, '、' | ',' | '/' | '／' | '&'))
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect()
}

fn sql_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn sql_numeric_literal(value: &str) -> Result<String, String> {
    if value.chars().all(|ch| ch.is_ascii_digit()) {
        Ok(value.to_string())
    } else {
        Err("gid must be numeric".to_string())
    }
}

fn row_string(row: &QueryRow, key: &str) -> String {
    row.values.get(key).cloned().unwrap_or_default()
}

fn build_candidate_description(candidate: &EhdbCandidate, jpntitle: bool) -> String {
    let mut parts = Vec::<String>::new();
    if jpntitle {
        if !candidate.title_alt.is_empty() && candidate.title_alt != candidate.title {
            parts.push(format!("Romaji/EN: {}", candidate.title_alt));
        }
    } else {
        if !candidate.title.is_empty() && candidate.title != candidate.title_alt {
            parts.push(format!("Original: {}", candidate.title));
        }
    }
    if !candidate.posted.is_empty() {
        parts.push(format!("Posted: {}", candidate.posted));
    }
    parts.push(format!("gid:{}", candidate.gid));
    parts.push(format!("Score: {}", candidate.score));
    parts.join(" | ")
}

fn normalize_posted_value(value: &str) -> String {
    let raw = value.trim();
    if raw.is_empty() {
        return String::new();
    }
    if !raw.chars().all(|ch| ch.is_ascii_digit()) {
        return raw.to_string();
    }
    if raw.len() >= 10 {
        return raw.to_string();
    }
    raw.to_string()
}

fn normalize_to_epoch_seconds(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.chars().all(|ch| ch.is_ascii_digit()) {
        let maybe_secs = if trimmed.len() > 12 {
            trimmed[..trimmed.len() - 3].parse::<i64>().ok()
        } else {
            trimmed.parse::<i64>().ok()
        };
        if let Some(secs) = maybe_secs {
            if let Some(ts) = epoch_seconds_to_utc_timestamp(secs) {
                return ts;
            }
        }
        return String::new();
    }
    trimmed.to_string()
}

fn epoch_seconds_to_utc_timestamp(secs: i64) -> Option<String> {
    let fmt = format_description!("[year]-[month]-[day] [hour]:[minute]:[second]");
    OffsetDateTime::from_unix_timestamp(secs)
        .ok()
        .and_then(|dt| dt.format(fmt).ok())
}

fn current_utc_timestamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if secs > 0 {
        epoch_seconds_to_utc_timestamp(secs).unwrap_or_default()
    } else {
        String::new()
    }
}

fn parse_json_string_array(raw: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(raw).unwrap_or_default()
}

fn percent_decode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx] == b'%' && idx + 2 < bytes.len() {
            if let (Some(a), Some(b)) = (hex_value(bytes[idx + 1]), hex_value(bytes[idx + 2])) {
                out.push((a * 16 + b) as char);
                idx += 3;
                continue;
            }
        }
        if bytes[idx] == b'+' {
            out.push(' ');
        } else {
            out.push(bytes[idx] as char);
        }
        idx += 1;
    }
    out
}

fn hex_value(ch: u8) -> Option<u8> {
    match ch {
        b'0'..=b'9' => Some(ch - b'0'),
        b'a'..=b'f' => Some(ch - b'a' + 10),
        b'A'..=b'F' => Some(ch - b'A' + 10),
        _ => None,
    }
}

fn collapse_spaces(input: &str) -> String {
    input.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn next_scram_nonce() -> String {
    SCRAM_NONCE_SEQ.with(|seq| {
        let mut seq = seq.borrow_mut();
        let current = *seq;
        *seq = seq.saturating_add(1);
        let mut nonce = format!("lanluwasm{:016x}", current);
        while nonce.len() < 24 {
            nonce.push(char::from(b'A' + (nonce.len() % 26) as u8));
        }
        nonce
    })
}

fn normalize_password(pass: &[u8]) -> Vec<u8> {
    let Ok(pass) = str::from_utf8(pass) else {
        return pass.to_vec();
    };
    match stringprep::saslprep(pass) {
        Ok(value) => value.into_owned().into_bytes(),
        Err(_) => pass.as_bytes().to_vec(),
    }
}

fn hi(password: &[u8], salt: &[u8], iterations: u32) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(password).expect("hmac init");
    mac.update(salt);
    mac.update(&[0, 0, 0, 1]);
    let mut prev = mac.finalize().into_bytes().to_vec();
    let mut out = prev.clone();
    for _ in 1..iterations {
        let mut round = Hmac::<Sha256>::new_from_slice(password).expect("hmac init");
        round.update(&prev);
        prev = round.finalize().into_bytes().to_vec();
        for (lhs, rhs) in out.iter_mut().zip(prev.iter()) {
            *lhs ^= *rhs;
        }
    }
    out
}

fn parse_scram_fields(message: &str) -> Result<HashMap<String, String>, String> {
    let mut out = HashMap::new();
    for part in message.split(',') {
        let (key, value) = part
            .split_once('=')
            .ok_or_else(|| format!("invalid SCRAM field: {part}"))?;
        out.insert(key.to_string(), value.to_string());
    }
    Ok(out)
}

fn format_pg_fields(mut fields: backend::ErrorFields<'_>) -> String {
    let mut message = String::new();
    while let Ok(Some(field)) = fields.next() {
        if field.type_() == b'M' {
            message = String::from_utf8_lossy(field.value_bytes()).to_string();
            break;
        }
    }
    if message.is_empty() {
        "unknown database error".to_string()
    } else {
        message
    }
}

fn backend_tag_name(message: &backend::Message) -> &'static str {
    match message {
        backend::Message::AuthenticationCleartextPassword => "AuthenticationCleartextPassword",
        backend::Message::AuthenticationGss => "AuthenticationGss",
        backend::Message::AuthenticationKerberosV5 => "AuthenticationKerberosV5",
        backend::Message::AuthenticationMd5Password(_) => "AuthenticationMd5Password",
        backend::Message::AuthenticationOk => "AuthenticationOk",
        backend::Message::AuthenticationScmCredential => "AuthenticationScmCredential",
        backend::Message::AuthenticationSspi => "AuthenticationSspi",
        backend::Message::AuthenticationGssContinue(_) => "AuthenticationGssContinue",
        backend::Message::AuthenticationSasl(_) => "AuthenticationSasl",
        backend::Message::AuthenticationSaslContinue(_) => "AuthenticationSaslContinue",
        backend::Message::AuthenticationSaslFinal(_) => "AuthenticationSaslFinal",
        backend::Message::BackendKeyData(_) => "BackendKeyData",
        backend::Message::BindComplete => "BindComplete",
        backend::Message::CloseComplete => "CloseComplete",
        backend::Message::CommandComplete(_) => "CommandComplete",
        backend::Message::CopyData(_) => "CopyData",
        backend::Message::CopyDone => "CopyDone",
        backend::Message::CopyInResponse(_) => "CopyInResponse",
        backend::Message::CopyOutResponse(_) => "CopyOutResponse",
        backend::Message::DataRow(_) => "DataRow",
        backend::Message::EmptyQueryResponse => "EmptyQueryResponse",
        backend::Message::ErrorResponse(_) => "ErrorResponse",
        backend::Message::NoData => "NoData",
        backend::Message::NoticeResponse(_) => "NoticeResponse",
        backend::Message::NotificationResponse(_) => "NotificationResponse",
        backend::Message::ParameterDescription(_) => "ParameterDescription",
        backend::Message::ParameterStatus(_) => "ParameterStatus",
        backend::Message::ParseComplete => "ParseComplete",
        backend::Message::PortalSuspended => "PortalSuspended",
        backend::Message::ReadyForQuery(_) => "ReadyForQuery",
        backend::Message::RowDescription(_) => "RowDescription",
        _ => "Unknown",
    }
}

fn io_err(err: impl ToString) -> String {
    err.to_string()
}

fn clear_runtime_buffers() {
    STATE.with(|state| {
        let mut state = state.borrow_mut();
        state.result.clear();
        state.error.clear();
    });
}

fn ensure_info_bytes(state: &mut PluginState) {
    if state.info.is_empty() {
        state.info = serde_json::to_vec(&plugin_info_json()).unwrap_or_else(|_| b"{}".to_vec());
    }
}

fn set_error_and_zero(message: String) -> i32 {
    STATE.with(|state| {
        let mut state = state.borrow_mut();
        state.result.clear();
        state.error = message.into_bytes();
        0
    })
}

unsafe fn read_guest_bytes(ptr: i32, len: i32) -> &'static [u8] {
    if ptr == 0 || len <= 0 {
        &[]
    } else {
        slice::from_raw_parts(ptr as *const u8, len as usize)
    }
}

fn get_gallery_tags(client: &mut PgClient, gid: &str, jpntitle: bool) -> Result<SearchPayload, String> {
    let sql = format!(
        "SELECT gid::text AS gid, token::text AS token, title::text AS title, title_jpn::text AS title_jpn, \
         category::text AS category, uploader::text AS uploader, posted::text AS posted, tags::text AS tags \
         FROM gallery WHERE gid = {} LIMIT 1",
        sql_numeric_literal(gid)?
    );
    let rows = client.query_rows(&sql)?;
    let row = rows
        .into_iter()
        .next()
        .ok_or_else(|| "离线数据库中未找到该画廊 / Gallery not found in database".to_string())?;

    let mut tags = parse_json_string_array(&row_string(&row, "tags"));
    let category = row_string(&row, "category");
    if !category.is_empty() {
        tags.push(format!("category:{}", category.to_ascii_lowercase()));
    }
    let uploader = row_string(&row, "uploader");
    if !uploader.is_empty() {
        tags.push(format!("uploader:{uploader}"));
    }

    let title_jpn = html_unescape(&row_string(&row, "title_jpn"));
    let title = html_unescape(&row_string(&row, "title"));
    let chosen_title = if jpntitle {
        if !title_jpn.is_empty() {
            title_jpn
        } else {
            title
        }
    } else {
        if !title.is_empty() {
            title
        } else {
            title_jpn
        }
    };

    Ok(SearchPayload {
        tags_csv: dedup_join_tags(tags),
        title: chosen_title,
        release_at: normalize_to_epoch_seconds(&row_string(&row, "posted")),
        updated_at: current_utc_timestamp(),
        description: String::new(),
    })
}

fn parse_connection_string(raw: &str) -> Result<PgConfig, String> {
    let url = Url::parse(raw).map_err(|e| format!("无效的数据库连接串 / Invalid connection string: {e}"))?;
    let scheme = url.scheme().to_ascii_lowercase();
    if scheme != "postgres" && scheme != "postgresql" {
        return Err("连接串必须以 postgres:// 或 postgresql:// 开头 / Connection string must use postgres:// or postgresql://".to_string());
    }
    let sslmode = url
        .query_pairs()
        .find(|(key, _)| key.eq_ignore_ascii_case("sslmode"))
        .map(|(_, value)| value.to_ascii_lowercase())
        .unwrap_or_else(|| "disable".to_string());
    if sslmode != "disable" {
        return Err("ehdb-rs 当前仅支持 sslmode=disable / ehdb-rs currently supports sslmode=disable only".to_string());
    }

    let host = url
        .host_str()
        .map(str::to_string)
        .ok_or_else(|| "连接串缺少数据库主机地址 / Connection string host is required".to_string())?;
    let port = url.port().unwrap_or(5432);
    let user = percent_decode(url.username());
    if user.is_empty() {
        return Err("连接串缺少数据库用户名 / Connection string user is required".to_string());
    }
    let password = url.password().map(percent_decode).unwrap_or_default();
    let database = percent_decode(url.path().trim_start_matches('/'));
    if database.is_empty() {
        return Err("连接串缺少数据库名 / Connection string database is required".to_string());
    }
    let connect_timeout_ms = url
        .query_pairs()
        .find(|(key, _)| key.eq_ignore_ascii_case("connect_timeout"))
        .and_then(|(_, value)| value.parse::<i32>().ok())
        .map(|seconds| seconds.saturating_mul(1000))
        .unwrap_or(15_000);
    let application_name = url
        .query_pairs()
        .find(|(key, _)| key.eq_ignore_ascii_case("application_name"))
        .map(|(_, value)| value.into_owned())
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "EhdbPlugin".to_string());

    Ok(PgConfig {
        host,
        port,
        user,
        password,
        database,
        application_name,
        connect_timeout_ms,
    })
}

fn normalized_target_type(target_type: &str, params: &Value) -> String {
    let from_input = target_type.trim().to_ascii_lowercase();
    if !from_input.is_empty() {
        return from_input;
    }
    params
        .get("__target_type")
        .and_then(Value::as_str)
        .unwrap_or("archive")
        .trim()
        .to_ascii_lowercase()
}

fn read_bool_param(params: &Value, key: &str) -> bool {
    read_bool_param_or(params, key, false)
}

fn read_bool_param_or(params: &Value, key: &str, default: bool) -> bool {
    match params.get(key) {
        Some(Value::Bool(v)) => *v,
        Some(Value::Number(v)) => v.as_i64().unwrap_or(0) != 0,
        Some(Value::String(v)) => matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "y" | "on"
        ),
        _ => default,
    }
}

fn read_string_param(params: &Value, key: &str) -> Option<String> {
    params
        .get(key)
        .and_then(|value| match value {
            Value::String(v) => Some(v.trim().to_string()),
            Value::Number(v) => Some(v.to_string()),
            Value::Bool(v) => Some(if *v { "1".to_string() } else { "0".to_string() }),
            _ => None,
        })
        .filter(|value| !value.is_empty())
}

fn ensure_metadata_object(metadata: Value) -> Map<String, Value> {
    match metadata {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

fn metadata_string(metadata: &Map<String, Value>, key: &str) -> String {
    metadata
        .get(key)
        .map(|value| match value {
            Value::String(v) => v.trim().nfc().collect::<String>(),
            Value::Number(v) => v.to_string(),
            Value::Bool(v) => {
                if *v {
                    "true".to_string()
                } else {
                    "false".to_string()
                }
            }
            _ => String::new(),
        })
        .unwrap_or_default()
}

fn metadata_tags_to_csv(tags: Option<&Value>) -> String {
    match tags {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .map(|s| s.nfc().collect::<String>())
            .filter(|tag| !tag.is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        Some(Value::String(v)) => v.trim().nfc().collect::<String>(),
        _ => String::new(),
    }
}

fn metadata_tags_from_csv(csv: &str) -> Vec<String> {
    let mut seen = BTreeSet::<String>::new();
    for tag in csv.split(',') {
        let normalized = tag.trim();
        if !normalized.is_empty() {
            seen.insert(normalized.to_string());
        }
    }
    seen.into_iter().collect()
}

fn dedup_join_tags(tags: Vec<String>) -> String {
    let mut seen = BTreeSet::<String>::new();
    for tag in tags {
        let normalized = tag.trim();
        if !normalized.is_empty() {
            seen.insert(normalized.to_string());
        }
    }
    seen.into_iter().collect::<Vec<_>>().join(", ")
}

fn extract_exact_gallery(oneshot: &str) -> Option<GalleryMatch> {
    let input = oneshot.trim();
    if input.is_empty() {
        return None;
    }
    extract_gallery_from_text(input)
}

fn extract_gallery_from_text(raw: &str) -> Option<GalleryMatch> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let marker = "/g/";
    let lower = trimmed.to_ascii_lowercase();
    if let Some(start) = lower.find(marker) {
        let tail = &trimmed[start + marker.len()..];
        let mut segments = tail.split('/');
        let gid = segments.next()?.trim();
        let token = segments.next()?.trim();
        if !gid.is_empty()
            && !token.is_empty()
            && gid.chars().all(|ch| ch.is_ascii_digit())
            && token.chars().all(|ch| ch.is_ascii_alphanumeric())
        {
            return Some(GalleryMatch {
                gid: gid.to_string(),
                token: token.to_string(),
                ..Default::default()
            });
        }
    }
    let clean = trimmed.trim_matches('/');
    if let Some((gid, token)) = clean.split_once('/') {
        let gid = gid.trim();
        let token = token.trim();
        if !gid.is_empty()
            && !token.is_empty()
            && !token.contains('/')
            && gid.chars().all(|ch| ch.is_ascii_digit())
            && token.chars().all(|ch| ch.is_ascii_alphanumeric())
        {
            return Some(GalleryMatch {
                gid: gid.to_string(),
                token: token.to_string(),
                ..Default::default()
            });
        }
    }
    None
}

#[cfg(test)]
#[path = "ehdb_tests.rs"]
mod ehdb_unit_tests;

#[cfg(test)]
mod cover_verify_tests {
    use super::*;

    fn dummy_candidate(gid: &str, score: i64) -> EhdbCandidate {
        EhdbCandidate {
            gid: gid.to_string(),
            token: "abcdef1234".to_string(),
            title: format!("Title {gid}"),
            title_alt: format!("Alt {gid}"),
            score,
            posted: "2026-01-01".to_string(),
            cover: format!("https://ehgt.org/t/00/00/{gid}.jpg"),
            tags: vec![],
            category: "Doujinshi".to_string(),
            uploader: "tester".to_string(),
        }
    }

    fn dummy_breakdown(score_pct: f32) -> cover_sim::SimilarityBreakdown {
        cover_sim::SimilarityBreakdown {
            score_pct,
            grad_pct: score_pct,
            zncc_y_pct: score_pct,
            chroma_pct: score_pct,
            hash_pct: score_pct,
            used_chroma: true,
            matched_mode: "full",
        }
    }

    #[test]
    fn test_early_stop_on_first_match_preserves_original_title_order() {
        let ranked = vec![
            dummy_candidate("101", 9000), // Double-page spread cover -> 35% (stays at index 0)
            dummy_candidate("102", 8500), // Boundary 60.0% -> not > 60% (stays at index 1)
            dummy_candidate("103", 8000), // Matching cover -> 82.5% (PASS -> early stop, stays at index 2)
            dummy_candidate("104", 7500), // Must NOT be checked due to early stop
            dummy_candidate("105", 7000), // Must NOT be checked due to early stop
            dummy_candidate("106", 6500), // Beyond top-5
        ];
        let mut checked = Vec::new();
        let outcome = filter_top_candidates_by_similarity(ranked, 60.0, 5, |idx, item| {
            checked.push(item.gid.clone());
            match idx {
                0 => Ok(dummy_breakdown(35.0)),
                1 => Ok(dummy_breakdown(60.0)),
                2 => Ok(dummy_breakdown(82.5)),
                _ => panic!("early stop failed: should not evaluate idx={idx}"),
            }
        });

        assert_eq!(checked, vec!["101", "102", "103"]);
        match outcome {
            CoverVerifyOutcome::Passed {
                candidates,
                matched_index,
                compared_count,
                top_n,
            } => {
                assert_eq!(matched_index, 2);
                assert_eq!(compared_count, 3);
                assert_eq!(top_n, 5);
                let gids: Vec<&str> = candidates.iter().map(|v| v.candidate.gid.as_str()).collect();
                assert_eq!(gids, vec!["101", "102", "103", "104", "105", "106"]);
                assert!(candidates[0].similarity.is_some());
                assert!(candidates[1].similarity.is_some());
                assert!(candidates[2].similarity.is_some());
                assert!(candidates[3].similarity.is_none());
                assert!(candidates[4].similarity.is_none());
                assert!(candidates[5].similarity.is_none());
            }
            other => panic!("expected Passed outcome, got {:?}", other),
        }

        // Verify 2/2 case does NOT say "并提前停止", keeps original title ranking order,
        // and defaults to index 0 (highest title/tag score) without promoting index 1.
        let two = vec![dummy_candidate("4113541", 9000), dummy_candidate("4080793", 8500)];
        let out2 = filter_top_candidates_by_similarity(two, 60.0, 3, |idx, _| {
            if idx == 0 {
                Ok(dummy_breakdown(23.8))
            } else {
                Ok(dummy_breakdown(94.7))
            }
        });
        let picked = resolve_selection_from_outcome(out2, "2026-12-01", true, 60.0, |_t, opts, msg, def| {
            assert_eq!(def, 0);
            assert_eq!(opts.len(), 2);
            assert!(opts[0]["label"].as_str().unwrap().contains("⚠️【封面 24% 未达标】"));
            assert!(opts[1]["label"].as_str().unwrap().contains("【封面 95%】"));
            assert!(!msg.contains("并提前停止"));
            assert!(msg.contains("保持原标题权重排序"));
            Ok(0)
        })
        .unwrap();
        assert_eq!(picked.gid, "4113541");
    }

    #[test]
    fn test_audit_fixes_volume_color_date_author_kanji_and_gid_sort() {
        // 1. Volume isolation: 04 == 4, 4c > 4 > 3, unnumbered beats vol 3, 1-3 prefers 1 > 2 > 3 > 4
        assert_eq!(extract_volume_spec_and_base("CL-orz 04").0, VolumeSpec::Single(4, None));
        assert_eq!(extract_volume_spec_and_base("CL-orz 4").0, VolumeSpec::Single(4, None));
        assert_eq!(extract_volume_spec_and_base("Neko Neko Note 4c").0, VolumeSpec::Single(4, Some('c')));
        assert_eq!(extract_volume_spec_and_base("Series 1-3").0, VolumeSpec::Range(1, 3));
        assert_eq!(extract_volume_spec_and_base("Series 1~3").0, VolumeSpec::Range(1, 3));
        assert_eq!(extract_volume_spec_and_base("2000人の彼女").0, VolumeSpec::None);
        assert_eq!(extract_volume_spec_and_base("META陛下のえっちな漫画6p").0, VolumeSpec::None);

        let (s_exact, c_exact) = evaluate_volume_score(&VolumeSpec::Single(4, None), &VolumeSpec::Single(4, None));
        assert!(s_exact > 0 && !c_exact);
        let (s_sub, c_sub) = evaluate_volume_score(&VolumeSpec::Single(4, Some('c')), &VolumeSpec::Single(4, None));
        let (s_wrong, c_wrong) = evaluate_volume_score(&VolumeSpec::Single(4, Some('c')), &VolumeSpec::Single(3, None));
        assert!(c_sub && c_wrong && s_sub > s_wrong);

        let (r1, rc1) = evaluate_volume_score(&VolumeSpec::Range(1, 3), &VolumeSpec::Single(1, None));
        let (r2, _) = evaluate_volume_score(&VolumeSpec::Range(1, 3), &VolumeSpec::Single(2, None));
        let (r3, _) = evaluate_volume_score(&VolumeSpec::Range(1, 3), &VolumeSpec::Single(3, None));
        let (r4, _) = evaluate_volume_score(&VolumeSpec::Range(1, 3), &VolumeSpec::Single(4, None));
        assert!(rc1 && r1 > r2 && r2 > r3 && r3 > r4);

        // Unnumbered Vol 1 must beat Vol 3 even if Vol 3 has extra group tag
        let raw_momi = "[もみ子さん (もみ子)] ちくび当てゲームにハマった幼馴染 [中国翻訳] [DL版]";
        let ctx_momi = preprocess_title(raw_momi);
        let mk_row = |gid: &str, title_jpn: &str, tags: &str| -> QueryRow {
            let mut values = HashMap::new();
            values.insert("gid".into(), gid.into());
            values.insert("token".into(), "tok".into());
            values.insert("title".into(), title_jpn.into());
            values.insert("title_jpn".into(), title_jpn.into());
            values.insert("posted".into(), "2026-01-01".into());
            values.insert("tags".into(), tags.into());
            QueryRow { values }
        };
        let row_v3 = mk_row(
            "4113541",
            "[もみ子さん (もみ子)] ちくび当てゲームにハマった幼馴染3 [中国翻訳]",
            r#"["group:momikosan","artist:momiko","language:chinese"]"#,
        );
        let row_v1 = mk_row(
            "4080793",
            "[もみ子] ちくび当てゲームにハマった幼馴染 [中国翻訳] [DL版]",
            r#"["artist:momiko","language:chinese"]"#,
        );
        let ranked_momi = rank_candidates(vec![row_v3, row_v1], &ctx_momi, raw_momi, ExpectedLang::Chinese);
        assert_eq!(ranked_momi.len(), 2, "Both vol 1 and vol 3 enter candidate pool");
        assert_eq!(ranked_momi[0].gid, "4080793", "Matching vol 1 must rank above vol 3");

        // 2. [Full Color] case-insensitive bracket detection
        for variant in ["[Artist] Work [Full Color]", "[Artist] Work [full color]", "[Artist] Work [FULL COLOR DL版]"] {
            let (_, _, is_col, _, _, _, _) = match_input_secondary_flags(&preprocess_title(variant), variant);
            assert!(is_col, "Must detect colorized in {variant}");
        }

        // 3. Spaced version words + Vol.1_v2 + common-tag-only title
        assert!(!preprocess_title("[Artist] Patreon Vol 2 [2024]").has_real_work);
        assert!(!preprocess_title("[Artist] Fanbox Vol.1_v2").has_real_work);
        assert!(!preprocess_title("[Artist] 中国翻訳").has_real_work);
        assert!(is_version_only("Vol. 2"));
        assert!(is_version_only("Vol.1_v2"));

        // 4. Date fixes: 01-05 is NOT date, (2023-2024) captures both years, compact 20240815 parsed
        assert!(!is_date_token("01-05"));
        assert!(!is_date_token("12~24"));
        assert!(is_date_token("24-08-15"));
        assert!(is_date_token("2024-08"));
        assert_eq!(extract_date_marker("[Artist] Fanbox (2023-2024)").as_deref(), Some("2023 2024"));
        assert!(!has_conflicting_date(Some("2023 2024"), "[Artist] Fanbox 2024"));
        assert!(!has_conflicting_date(Some("2024-08-15"), "[Artist] Fanbox [20240815]"));
        let date_sql = build_sponsored_date_sql("2024-8").unwrap();
        assert!(date_sql.contains("2024[^0-9]{0,2}0?8"));

        // 5. 1-char author safe allowlist (no false positives)
        assert!(text_matches_name("[猫] 作品名", "猫作品名", "猫"));
        assert!(!text_matches_name("[別作者] 子猫の物語", "別作者子猫の物語", "猫"));
        assert!(text_matches_name("[社团 (K)] Title", "社团ktitle", "K"));
        assert!(!text_matches_name("[Other] Kiss of Kindness", "otherkissofkindness", "K"));

        // 6. Pure-Kanji bilingual split (SC vs JP Kanji)
        let ctx_kanji = preprocess_title("[作者] 青梅竹马 | 幼馴染");
        assert_eq!(ctx_kanji.main_title, "幼馴染");
        assert_eq!(ctx_kanji.secondary_title.as_deref(), Some("青梅竹马"));

        // 7. Full-width regex + commercial mag YYYY-MM
        let fw_re = build_punct_tolerant_title_regex("ＡＢＣ２").unwrap();
        assert!(fw_re.starts_with("A(?:"));
        assert!(looks_like_commercial_mag("Comic 2024-08"));

        // 8. Integer GID tie-breaker: 3500000 > 999999
        let row_old = mk_row("999999", "[Author] Same Title", r#"["artist:author"]"#);
        let row_new = mk_row("3500000", "[Author] Same Title", r#"["artist:author"]"#);
        let ctx_same = preprocess_title("[Author] Same Title");
        let ranked_gid = rank_candidates(vec![row_old, row_new], &ctx_same, "[Author] Same Title", ExpectedLang::Japanese);
        assert_eq!(ranked_gid[0].gid, "3500000");
    }

    #[test]
    fn test_default_max_candidates_1_checks_only_first_candidate() {
        let ranked = vec![
            dummy_candidate("501", 9000),
            dummy_candidate("502", 8500),
            dummy_candidate("503", 8000),
        ];
        let mut checked = Vec::new();
        let outcome = filter_top_candidates_by_similarity(ranked, 60.0, 1, |_, item| {
            checked.push(item.gid.clone());
            Ok(dummy_breakdown(45.0))
        });

        assert_eq!(checked, vec!["501"]);
        match outcome {
            CoverVerifyOutcome::RejectedAll {
                top_n,
                compared_count,
                max_sim_pct,
                ..
            } => {
                assert_eq!(top_n, 1);
                assert_eq!(compared_count, 1);
                assert!((max_sim_pct - 45.0).abs() < 1e-3);
            }
            other => panic!("expected RejectedAll outcome, got {:?}", other),
        }
    }

    #[test]
    fn test_max_candidates_and_token_normalization() {
        assert_eq!(parse_cover_verify_max_candidates(None), 1);
        assert_eq!(parse_cover_verify_max_candidates(Some("")), 1);
        assert_eq!(parse_cover_verify_max_candidates(Some("0")), 1);
        assert_eq!(parse_cover_verify_max_candidates(Some("-3")), 1);
        assert_eq!(parse_cover_verify_max_candidates(Some("1")), 1);
        assert_eq!(parse_cover_verify_max_candidates(Some("5")), 5);
        assert_eq!(parse_cover_verify_max_candidates(Some("10")), 10);
        assert_eq!(parse_cover_verify_max_candidates(Some("25")), 10);
        assert_eq!(parse_cover_verify_max_candidates(Some("abc")), 1);

        assert_eq!(normalize_lanlu_api_token("  my_tok  "), "my_tok");
        assert_eq!(normalize_lanlu_api_token("Bearer abc123"), "abc123");
        assert_eq!(normalize_lanlu_api_token("bearer xyz789"), "xyz789");
        assert_eq!(
            normalize_lanlu_api_token("auth_token=tok_cookie; Path=/"),
            "tok_cookie"
        );
    }

    #[test]
    fn test_top5_all_below_threshold_batch_blocks_and_manual_inspects() {
        let ranked = vec![
            dummy_candidate("201", 9000),
            dummy_candidate("202", 8500),
            dummy_candidate("203", 8000),
        ];
        let outcome = filter_top_candidates_by_similarity(ranked, 60.0, 5, |idx, _| {
            Ok(dummy_breakdown(20.0 + idx as f32 * 10.0))
        });

        // 1) Batch / non-interactive mode: Lanlu ui.select auto-returns default_index (0) and blocks.
        let batch_err = resolve_selection_from_outcome(
            outcome.clone(),
            "2026-12-01",
            false,
            60.0,
            |_title, options, message, default_index| {
                assert_eq!(default_index, 0);
                assert_eq!(options.len(), 4); // sentinel + 3 candidates
                assert!(options[0]["label"].as_str().unwrap().contains("放弃本次刮削"));
                assert!(options[1]["label"].as_str().unwrap().contains("未达标"));
                assert!(message.contains("最高 40.0% ≤ 60%"));
                Ok(default_index as usize)
            },
        )
        .expect_err("batch mode must auto-block when all checked candidates <= 60%");
        assert!(batch_err.contains("离线库暂无高置信匹配结果"));
        assert!(batch_err.contains("40.0%"));

        // 2) Manual interactive mode: user inspects popup and manually clicks candidate #2 (option index 2)
        let picked = resolve_selection_from_outcome(
            outcome,
            "2026-12-01",
            false,
            60.0,
            |_title, options, _message, _default_index| {
                assert_eq!(options.len(), 4);
                Ok(2) // Option 2 -> candidates[1] (gid "202")
            },
        )
        .expect("manual mode should allow inspecting and picking candidate");
        assert_eq!(picked.gid, "202");
    }

    #[test]
    fn test_all_thumb_downloads_failed_falls_back_gracefully() {
        let ranked = vec![
            dummy_candidate("301", 9000),
            dummy_candidate("302", 8500),
        ];
        let outcome = filter_top_candidates_by_similarity(ranked, 60.0, 5, |_, _| {
            Err("network timeout".to_string())
        });
        match outcome {
            CoverVerifyOutcome::Skipped(list) => {
                assert_eq!(list.len(), 2);
                assert_eq!(list[0].candidate.gid, "301");
            }
            other => panic!("expected Skipped fallback, got {:?}", other),
        }
    }

    #[test]
    fn test_extract_cover_asset_id_and_wasi_path_mapping() {
        let meta = ensure_metadata_object(json!({
            "title": "demo",
            "assets": [
                {"key": "backdrop", "value": 99},
                {"key": "cover", "value": 12345}
            ]
        }));
        assert_eq!(extract_cover_asset_id(&meta), Some(12345));

        let meta_obj = ensure_metadata_object(json!({
            "title": "demo",
            "assets": {
                "cover": 27456
            }
        }));
        assert_eq!(extract_cover_asset_id(&meta_obj), Some(27456));

        let mapped = host_export_path_to_wasi_candidates(
            "/app/data/cache/plugins/ehdb/cache/arc99/cover_original.webp",
            "arc99",
        );
        assert_eq!(mapped[0], "/plugin/cache/arc99/cover_original.webp");
        assert!(mapped.contains(&"/app/data/cache/plugins/ehdb/cache/arc99/cover_original.webp".to_string()));
    }

    #[test]
    fn test_eh_error_placeholder_detection_and_url_ordering() {
        // 509.gif redirect
        assert!(is_eh_error_placeholder_response(
            "https://ehgt.org/t/ab/cd/test_l.jpg",
            "https://ehgt.org/g/509.gif",
            &[],
            b"\xff\xd8\xff"
        )
        .is_some());

        // Sad Panda GIF89a returned for a .jpg/.webp thumbnail URL
        assert!(is_eh_error_placeholder_response(
            "https://s.exhentai.org/t/ab/cd/test_l.jpg",
            "https://s.exhentai.org/t/ab/cd/test_l.jpg",
            &[("Content-Type".to_string(), "image/gif".to_string())],
            b"GIF89a..."
        )
        .is_some());

        // Real JPEG thumbnail is accepted
        assert!(is_eh_error_placeholder_response(
            "https://ehgt.org/t/ab/cd/test_l.jpg",
            "https://ehgt.org/t/ab/cd/test_l.jpg",
            &[("Content-Type".to_string(), "image/jpeg".to_string())],
            b"\xff\xd8\xff\xe0..."
        )
        .is_none());

        // Without ExHentai auth, s.exhentai.org URL prefers ehgt.org first
        let urls = build_thumb_candidate_urls("https://s.exhentai.org/t/ab/cd/test_l.jpg", false);
        assert_eq!(urls[0], "https://ehgt.org/t/ab/cd/test_l.jpg");
        assert_eq!(urls[1], "https://s.exhentai.org/t/ab/cd/test_l.jpg");

        // ehgt.org URL without /t/ must prepend /t/ when falling back to s.exhentai.org
        let ex_urls = build_thumb_candidate_urls(
            "https://ehgt.org/3a/85/3a85e77d13dbe1221cb9ded710bb080d4db1f30f-2091405-1268-1777-jpg_250.jpg",
            true,
        );
        assert_eq!(
            ex_urls[0],
            "https://ehgt.org/3a/85/3a85e77d13dbe1221cb9ded710bb080d4db1f30f-2091405-1268-1777-jpg_250.jpg"
        );
        assert_eq!(
            ex_urls[1],
            "https://s.exhentai.org/t/3a/85/3a85e77d13dbe1221cb9ded710bb080d4db1f30f-2091405-1268-1777-jpg_250.jpg"
        );
        // Alphanumeric volume token like "4c" is extracted for Tier 1a lookup
        assert_eq!(extract_main_numeric_volume_tokens("Neko Neko Note 4c"), vec!["4c"]);
    }

    #[test]
    fn test_cl_orz_40_numeric_volume_tokens_and_no_cross_volume_fuzzy_match() {
        let raw_title = "(サンクリ65) [クレスタ (呉マサヒロ)] CL-orz 40 (ラブライブ!) [中国翻訳] [無修正]";
        let ctx = preprocess_title(raw_title);
        assert_eq!(ctx.normalized_main_title, "clorz40");
        assert_eq!(extract_main_numeric_volume_tokens(&ctx.main_title), vec!["40"]);

        // Cross-volume numbers must NOT fuzzy-match (40 vs 41 / 49 / 04)
        assert!(fuzzy_match_title_tolerance_with_auth("clorz40", "clorz41", "clorz41", true).is_none());
        assert!(fuzzy_match_title_tolerance_with_auth("clorz40", "clorz49", "clorz49", true).is_none());
        assert!(fuzzy_match_title_tolerance_with_auth("clorz40", "clorz04", "clorz04", true).is_none());

        // Leading-zero equivalence still passes ("04" == "4") and same-volume typo still passes
        assert!(!has_conflicting_numeric_runs("clorz04", "clorz4"));
        assert!(fuzzy_match_title_tolerance_with_auth("clorz40", "clorz40", "clorz40", true).is_some());
        assert!(fuzzy_match_title_tolerance_with_auth("clorz40", "clorx40", "clorx40", true).is_some());
    }

    #[test]
    fn test_http_keep_alive_framing_rules() {
        let cl_headers = vec![
            ("Content-Type".to_string(), "image/jpeg".to_string()),
            ("Content-Length".to_string(), "1024".to_string()),
        ];
        assert!(response_framing_allows_keep_alive("HTTP/1.1", 200, &cl_headers, true));
        assert!(!response_framing_allows_keep_alive("HTTP/1.1", 200, &cl_headers, false));
        assert!(!response_framing_allows_keep_alive("HTTP/1.0", 200, &cl_headers, true));

        let close_headers = vec![
            ("Content-Length".to_string(), "1024".to_string()),
            ("Connection".to_string(), "keep-alive, close".to_string()),
        ];
        assert!(!response_framing_allows_keep_alive("HTTP/1.1", 200, &close_headers, true));

        let chunked_headers = vec![
            ("Transfer-Encoding".to_string(), "chunked".to_string()),
        ];
        assert!(!response_framing_allows_keep_alive("HTTP/1.1", 200, &chunked_headers, true));
    }

    #[test]
    fn test_tls_cert_cache_param_and_fingerprint_and_retry_format() {
        let info = plugin_info_json();
        let params = info.get("parameters").and_then(Value::as_array).unwrap();
        let last = params.last().unwrap();
        assert_eq!(last.get("name").and_then(Value::as_str), Some("debug"));
        assert_eq!(last.get("default_value").and_then(Value::as_bool), Some(false));
        let tls_param = params
            .iter()
            .find(|p| p.get("name").and_then(Value::as_str) == Some("enable_tls_cache"))
            .unwrap();
        assert_eq!(tls_param.get("default_value").and_then(Value::as_bool), Some(true));
        let perms = info.get("permissions").and_then(Value::as_array).unwrap();
        assert!(perms.iter().any(|p| p.as_str() == Some("task_kv.write")));

        let c1 = CertificateDer::from(vec![1u8, 2, 3, 4]);
        let c2 = CertificateDer::from(vec![5u8, 6, 7]);
        let fp1 = compute_cert_chain_fingerprint("ehgt.org", &c1, std::slice::from_ref(&c2));
        let fp2 = compute_cert_chain_fingerprint("ehgt.org", &c1, std::slice::from_ref(&c2));
        let fp3 = compute_cert_chain_fingerprint("exhentai.org", &c1, std::slice::from_ref(&c2));
        assert_eq!(fp1.len(), 64);
        assert_eq!(fp1, fp2);
        assert_ne!(fp1, fp3);

        assert_eq!(format_retry_delay_cn(Duration::from_millis(800)), "800ms");
        assert_eq!(format_retry_delay_cn(Duration::from_millis(2000)), "2 秒");
        assert_eq!(format_retry_delay_cn(Duration::from_millis(1500)), "1.5 秒");
    }

    #[test]
    fn test_foreign_language_badge_and_love_it_one_tier1_recall() {
        // Russian translation must be labeled Russian, never Japanese raw
        let ru_title = "[Horizontal World (またのんき▼)] ラブ・イット・ワン (ブルーアーカイブ) [ロシア翻訳] [無修正] [DL版]";
        let ru_alt = "[Horizontal World (Matanonki)] LOVE IT (Only) ONE | Полюби один раз (Blue Archive) [Russian] [Decensored] [Telegram_COHQTG] [Digital]";
        let ru_combined = format!("{ru_title} {ru_alt}");
        assert_eq!(
            format_candidate_language_badge(&ru_combined, &["language:russian".to_string(), "language:translated".to_string()]),
            "【俄语/Russian】"
        );
        // Even without tags, ロシア翻訳 / [Russian] must be detected
        assert_eq!(format_candidate_language_badge(ru_title, &[]), "【俄语/Russian】");
        assert_eq!(format_candidate_language_badge(ru_alt, &[]), "【俄语/Russian】");
        assert_eq!(format_candidate_language_badge("[Author] Title [フランス翻訳]", &[]), "【法语/French】");
        // Raw Japanese titles containing English words like "French Kiss" or "Russian Roulette" stay Japanese raw
        assert_eq!(format_candidate_language_badge("[Author] French Kiss [DL版]", &[]), "【日文/生肉】");
        assert_eq!(format_candidate_language_badge("[Author] Russian Roulette [DL版]", &[]), "【日文/生肉】");
        // Textless/speechless galleries (even when tagged language:other on E-Hentai) must not show a language badge
        assert_eq!(
            format_candidate_language_badge(
                "[白魚京] 「皆の手」～スズラン～ (アークナイツ) [Textless]",
                &["language:speechless".to_string(), "language:other".to_string()]
            ),
            ""
        );
        assert_eq!(
            format_candidate_language_badge("[Author] Title [Textless]", &[]),
            ""
        );

        // Tier 1 authored keywords for ラブ・イット・ワン must keep 2-char CJK words alongside 3-char trgm anchor
        let query = "(C102) [Horizontal World (またのんき▼)] ラブ・イット・ワン (ブルーアーカイブ) [DL版]";
        let ctx = preprocess_title(query);
        let main_kws = ctx
            .main_title
            .split(|c: char| c.is_whitespace() || matches!(c, '-' | '_' | '～' | '~' | '、' | '，' | '·' | '・' | '／' | '/' | '︱' | '｜' | '|' | '「' | '」' | '『' | '』'))
            .filter(|t| t.chars().count() >= 2 && !is_date_token(t) && !is_generic_platform_term(t))
            .map(str::to_string)
            .collect::<Vec<_>>();
        let trgm_kws: Vec<String> = main_kws.iter().filter(|k| k.chars().count() >= 3).cloned().collect();
        assert_eq!(trgm_kws, vec!["イット"]);
        assert_eq!(build_authored_tier1_keywords(&main_kws, &trgm_kws), vec!["ラブ", "イット", "ワン"]);

        let mk_row = |gid: &str, title: &str, title_jpn: &str, tags: &str, posted: &str| -> PreparedDbRow {
            let mut values = HashMap::new();
            values.insert("gid".to_string(), gid.to_string());
            values.insert("token".to_string(), "abcdef1234".to_string());
            values.insert("title".to_string(), title.to_string());
            values.insert("title_jpn".to_string(), title_jpn.to_string());
            values.insert("category".to_string(), "Doujinshi".to_string());
            values.insert("uploader".to_string(), "up".to_string());
            values.insert("thumb".to_string(), "https://ehgt.org/t/aa/bb/test.jpg".to_string());
            values.insert("posted".to_string(), posted.to_string());
            values.insert("tags".to_string(), tags.to_string());
            PreparedDbRow::from_row(QueryRow { values }).unwrap()
        };

        let sequel_more = mk_row(
            "3020062",
            "[Horizontal World (Matanonki)] Love It One More (Blue Archive) [Digital]",
            "[Horizontal World (またのんき▼)] ラブ・イット・ワン・モア (ブルーアーカイブ) [DL版]",
            r#"["group:horizontal world","artist:matanonki","parody:blue archive"]"#,
            "2024-08-12 15:55:40+00",
        );
        let ru_row = mk_row(
            "3212999",
            ru_alt,
            ru_title,
            r#"["group:horizontal world","artist:matanonki","parody:blue archive","language:russian","language:translated"]"#,
            "2025-01-28 11:43:15+00",
        );
        let zh_row = mk_row(
            "3502351",
            "[Horizontal World (Matanonki)] LOVE IT (Only) ONE (Blue Archive) [Chinese] [Decensored] [Digital]",
            "[Horizontal World (またのんき▼)] ラブ・イット・ワン (ブルーアーカイブ) [中国翻訳] [無修正] [DL版]",
            r#"["group:horizontal world","artist:matanonki","parody:blue archive","language:chinese","language:translated"]"#,
            "2025-08-24 22:12:08+00",
        );
        let jp_orig = mk_row(
            "2642617",
            "[Horizontal World (Matanonki)] LOVE IT (Only) ONE (Blue Archive) [Digital]",
            "[Horizontal World (またのんき▼)] ラブ・イット・ワン (ブルーアーカイブ) [DL版]",
            r#"["group:horizontal world","artist:matanonki","parody:blue archive"]"#,
            "2023-08-14 15:42:05+00",
        );
        let jp_unc = mk_row(
            "2881848",
            "[Horizontal World (Matanonki)] LOVE IT (Only) ONE (Blue Archive) [Decensored] [Digital]",
            "[Horizontal World (またのんき▼)] ラブ・イット・ワン (ブルーアーカイブ) [無修正] [DL版]",
            r#"["group:horizontal world","artist:matanonki","parody:blue archive"]"#,
            "2024-04-07 05:19:39+00",
        );

        // Tier 1 perfect-title gate must NOT short-circuit when only sequel "More" + ZH/RU translations are present
        let partial_batch = vec![sequel_more, ru_row, zh_row];
        assert!(!prepared_rows_have_confident_match_mode(&partial_batch, &ctx, None, query, ExpectedLang::Japanese, true));

        // Once the true Japanese DL original arrives, Tier 1 perfect-title gate succeeds AND ranking puts it #1
        let mut full_batch = partial_batch;
        full_batch.push(jp_orig);
        full_batch.push(jp_unc);
        assert!(prepared_rows_have_confident_match_mode(&full_batch, &ctx, None, query, ExpectedLang::Japanese, true));

        let ranked = rank_prepared_candidates(full_batch, &ctx, query, ExpectedLang::Japanese);
        assert_eq!(ranked[0].gid, "2642617");
        assert_eq!(ranked[1].gid, "2881848");
        assert!(ranked[0].score > ranked[2].score);
    }

    #[test]
    fn test_cancel_and_local_search_failures_are_non_retryable_for_lanlu_host() {
        // 1) Clicking Cancel on Lanlu's ui.select returns "ui.select cancelled by user"
        //    which Lanlu's TaskFailureClassifier previously classified as "unknown" (retryable).
        let cancel_msg = format_ui_select_error("ui.select cancelled by user".to_string());
        assert!(cancel_msg.contains("任务已停止"));
        assert!(cancel_msg.to_ascii_lowercase().contains("task cancelled by user"));
        assert!(!cancel_msg.to_ascii_lowercase().contains("ui.select cancelled"));

        // 2) Timeout on manual ui.select should also stop cleanly without auto-retrying the search
        let timeout_msg = format_ui_select_error("ui.select timeout: no response".to_string());
        assert!(timeout_msg.contains("任务已停止"));
        assert!(timeout_msg.to_ascii_lowercase().contains("task cancelled by user"));

        // 3) Local DB search misses / DB errors must carry the non-retryable stop marker
        //    so Lanlu TaskRetryPolicy does NOT retry the local search task 3 times.
        let miss_msg = ensure_non_retryable_host_error(
            "离线库暂无高置信匹配结果（收录截止: 2026-12-19） / No high-confidence match in EHDB (cutoff: 2026-12-19)".to_string(),
        );
        assert!(miss_msg.contains("任务已停止"));
        assert!(miss_msg.starts_with("离线库暂无高置信匹配结果"));

        // Idempotent: already-marked messages must not duplicate the suffix
        assert_eq!(ensure_non_retryable_host_error(cancel_msg.clone()), cancel_msg);

        // 4) build_result_payload wraps execute_plugin errors with the non-retryable marker
        let payload = build_result_payload(PluginInput {
            plugin_type: "Metadata".to_string(),
            target_type: "archive".to_string(),
            target_id: String::new(),
            oneshot_param: String::new(),
            params: json!({}),
            metadata: json!({}),
        });
        assert_eq!(payload.get("success").and_then(Value::as_bool), Some(false));
        let err_str = payload.get("error").and_then(Value::as_str).unwrap_or("");
        assert!(err_str.contains("任务已停止"), "unexpected error: {err_str}");
    }

    #[test]
    fn test_four_cases_roman_sponsored_edition_and_artist_first() {
        let mk_row = |gid: &str, title: &str, title_jpn: &str, tags: &str, posted: &str| -> PreparedDbRow {
            let mut values = HashMap::new();
            values.insert("gid".to_string(), gid.to_string());
            values.insert("token".to_string(), "tok1234567".to_string());
            values.insert("title".to_string(), title.to_string());
            values.insert("title_jpn".to_string(), title_jpn.to_string());
            values.insert("category".to_string(), "Doujinshi".to_string());
            values.insert("uploader".to_string(), "up".to_string());
            values.insert("thumb".to_string(), "https://ehgt.org/t/aa/bb/test.jpg".to_string());
            values.insert("posted".to_string(), posted.to_string());
            values.insert("tags".to_string(), tags.to_string());
            PreparedDbRow::from_row(QueryRow { values }).unwrap()
        };

        // Case 1: Ⅲ == III, strip variant volume in search, III ranks #1 over I & IV
        let raw1 = "[毛玉牛乳 (玉之けだま)] 全部君のせいだ。 Ⅲ [中国翻訳] [無修正] [DL版]";
        let ctx1 = preprocess_title(raw1);
        assert_eq!(normalize_string("全部君のせいだ。 Ⅲ"), normalize_string("全部君のせいだ。III"));
        assert_eq!(strip_variant_volume_for_search(&ctx1.main_title), "全部君のせいだ");
        assert_eq!(extract_volume_spec_and_base(&ctx1.main_title).0, VolumeSpec::Single(3, None));
        assert_eq!(extract_volume_spec_and_base("全部君のせいだ。III").0, VolumeSpec::Single(3, None));
        assert_eq!(extract_volume_spec_and_base("全部君のせいだ。I").0, VolumeSpec::Single(1, None));
        assert_eq!(extract_volume_spec_and_base("全部君のせいだ。IV").0, VolumeSpec::Single(4, None));

        let c1_i_unc = mk_row(
            "3591779",
            "[Kedama Gyuunyuu (Tamano Kedama)] Zenbu Kimi no Sei da. [Chinese] [無修正]",
            "[毛玉牛乳 (玉之けだま)] 全部君のせいだ。I [中国翻訳] [無修正]",
            r#"["language:chinese","language:translated"]"#,
            "2025-10-18 13:18:24+00",
        );
        let c1_iii = mk_row(
            "3596433",
            "[Kedama Gyuunyuu (Tamano Kedama)] Zenbu Kimi no Sei da. III | 全部都是你的錯。III [Chinese] [Decensored] [Digital]",
            "[毛玉牛乳 (玉之けだま)] 全部君のせいだ。III [中国翻訳] [無修正] [DL版]",
            r#"["language:chinese","language:translated"]"#,
            "2025-10-21 12:18:07+00",
        );
        let c1_iv = mk_row(
            "3182884",
            "[Kedama Milk (Tamano Kedama)] Zenbu Kimi no Sei da. IV [Chinese] [Digital]",
            "[毛玉牛乳 (玉之けだま)] 全部君のせいだ。IV [中国翻訳] [DL版]",
            r#"["language:chinese","language:translated"]"#,
            "2025-01-04 09:29:06+00",
        );
        assert!(!prepared_rows_have_confident_match(&[c1_i_unc.clone(), c1_iv.clone()], &ctx1, None, raw1, ExpectedLang::Chinese));
        assert!(prepared_rows_have_confident_match(&[c1_iii.clone()], &ctx1, None, raw1, ExpectedLang::Chinese));
        let r1 = rank_prepared_candidates(vec![c1_i_unc, c1_iv, c1_iii], &ctx1, raw1, ExpectedLang::Chinese);
        assert_eq!(r1[0].gid, "3596433");
        assert!(r1[0].score > r1[1].score + 5000);

        // Case 2: [ミモネル] Fanbox 2026.05.07 blue archive only [中国翻訳]
        // Correct candidate puts (blue archive only) inside parens; retain it and rank #1.
        let raw2 = "[ミモネル] Fanbox 2026.05.07 blue archive only [中国翻訳]";
        let ctx2 = preprocess_title(raw2);
        let c2_correct = mk_row(
            "4100001",
            "[Fanbox] ミモネル (2026.05.07) (blue archive only) (chinese)",
            "[Fanbox] ミモネル (2026.05.07) (blue archive only) (chinese)",
            r#"["artist:mimonel","parody:blue archive","language:chinese","language:translated"]"#,
            "2026-05-08 00:00:00+00",
        );
        let c2_noise_ba = mk_row(
            "3143954",
            "blue archive",
            "blue archive",
            r#"["parody:blue archive"]"#,
            "2024-12-02 05:14:10+00",
        );
        let c2_noise_girls_only = mk_row(
            "3999000",
            "[Mimonel] Kyoufu! Kaidanya Joshikai no Ranchiki Sawagi | Terror! The Frolic Merrymaking of the Spook Shack's Girls-only",
            "[ミモネル] 恐怖!怪啖屋女子会の乱痴気騒ぎ♥ (ゼンレスゾーンゼロ) [英訳]",
            r#"["artist:mimonel","language:english","language:translated"]"#,
            "2026-01-01 00:00:00+00",
        );
        assert!(prepared_rows_have_confident_match(&[c2_correct.clone()], &ctx2, None, raw2, ExpectedLang::Chinese));
        let r2 = rank_prepared_candidates(vec![c2_noise_ba, c2_noise_girls_only, c2_correct], &ctx2, raw2, ExpectedLang::Chinese);
        assert_eq!(r2[0].gid, "4100001");
        assert!(!r2.iter().any(|c| c.gid == "3999000"), "Girls-only must not falsely match on stopword 'only'");

        // Case 3: デジタル特装版 stripped, [暮想出版] detected as Chinese, "Party" alone must NOT early-exit or beat Corrupted Party
        let raw3 = "[Vパン'sエクスタシー (左藤空気)] Corrupted Party ~堕ちた乙女達~ デジタル特装版 [暮想出版]";
        let ctx3 = preprocess_title(raw3);
        assert!(!ctx3.main_title.contains("デジタル特装版"));
        assert_eq!(detect_title_expected_lang(raw3), ExpectedLang::Chinese);
        let c3_wrong_party = mk_row(
            "1898735",
            "[Vpan's EXTASY (Satou Kuuki)] Netosis After Party [Digital]",
            "[Vパン'sエクスタシー (左藤空気)] ネトシス アフターシンドローム [DL版]",
            r#"["group:vpans extasy","artist:satou kuuki"]"#,
            "2021-04-28 15:31:03+00",
        );
        let c3_correct = mk_row(
            "2999999",
            "[Satou Kuuki] Corrupted party ~Ochita Otome-tachi~ [Chinese] [Digital]",
            "[左藤空気] Corrupted party～堕ちた乙女達～ [中国翻訳] [DL版]",
            r#"["artist:satou kuuki","language:chinese","language:translated"]"#,
            "2024-06-01 00:00:00+00",
        );
        assert!(!prepared_rows_have_confident_match(&[c3_wrong_party.clone()], &ctx3, None, raw3, ExpectedLang::Chinese));
        assert!(prepared_rows_have_confident_match(&[c3_correct.clone()], &ctx3, None, raw3, ExpectedLang::Chinese));
        let r3 = rank_prepared_candidates(vec![c3_wrong_party, c3_correct], &ctx3, raw3, ExpectedLang::Chinese);
        assert_eq!(r3.len(), 1, "Unrelated 'Netosis After Party' must be filtered out");
        assert_eq!(r3[0].gid, "2999999");

        // Case 4: [るなばれ (棗麗)] カヤ (ブルーアーカイブ) [中国翻訳] -> solo [棗麗] カヤ matches cleanly
        let raw4 = "[るなばれ (棗麗)] カヤ (ブルーアーカイブ) [中国翻訳]";
        let ctx4 = preprocess_title(raw4);
        assert_eq!(ctx4.artist, "棗麗");
        assert_eq!(ctx4.group, "るなばれ");
        assert_eq!(ctx4.main_title, "カヤ");
        assert_eq!(ctx4.post_title_parens, vec!["ブルーアーカイブ"]);
        let c4_correct = mk_row(
            "4200001",
            "[Natsume Rei] Kaya (Blue Archive) [Chinese]",
            "[棗麗] カヤ (ブルーアーカイブ) [中国翻訳]",
            r#"["artist:natsume rei","parody:blue archive","language:chinese","language:translated"]"#,
            "2026-04-01 00:00:00+00",
        );
        assert!(prepared_rows_have_confident_match(&[c4_correct.clone()], &ctx4, None, raw4, ExpectedLang::Chinese));
        let r4 = rank_prepared_candidates(vec![c4_correct], &ctx4, raw4, ExpectedLang::Chinese);
        assert_eq!(r4[0].gid, "4200001");
    }
}
