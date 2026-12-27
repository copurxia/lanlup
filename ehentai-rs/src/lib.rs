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
use std::alloc::{alloc, dealloc, Layout};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{self, Read, Write};
use std::slice;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};
use time::macros::format_description;
use time::OffsetDateTime;
use url::Url;
use webpki_roots::TLS_SERVER_ROOTS;
use unicode_normalization::UnicodeNormalization;

#[cfg(all(target_arch = "wasm32", target_os = "wasi"))]
use wasmedge_wasi_socket::{
    nslookup as wasi_nslookup,
    nslookup_with_dns_server as wasi_nslookup_with_dns_server,
    socket::{AddressFamily as WasiAddressFamily, AiFlags as WasiAiFlags, WasiAddrinfo},
    TcpStream as WasiTcpStream,
};
#[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
compile_error!("ehentai-rs requires wasm32-wasip1 (target_os = \"wasi\") for socket support.");

#[cfg(not(target_arch = "wasm32"))]
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};

const USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36";
const EH_API_URL: &str = "https://api.e-hentai.org/api.php";
const EH_IMAGE_LOOKUP_URL: &str = "https://upld.e-hentai.org/image_lookup.php";
const EXH_IMAGE_LOOKUP_URL: &str = "https://exhentai.org/upload/image_lookup.php";
const DEFAULT_TIMEOUT_MS: i32 = 20_000;
const UPLOAD_TIMEOUT_MS: i32 = 45_000;
const COMMENT_TIMEOUT_MS: i32 = 10_000;
const MAX_REDIRECTS: usize = 5;
const MAX_UPLOAD_IMAGE_BYTES: usize = 20 * 1024 * 1024;
const MAX_HOST_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 256 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 64 * 1024 * 1024;
const EH_SEARCH_MIN_INTERVAL: Duration = Duration::from_secs(3);
const AUTH_DATA_KEY: &str = "__lanlu.phase.ehlogin.data";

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

thread_local! {
    static STATE: RefCell<PluginState> = RefCell::new(PluginState::default());
    static LAST_EH_SEARCH: RefCell<Option<Instant>> = RefCell::new(None);
    static CACHED_GMETADATA: RefCell<std::collections::HashMap<String, Value>> = RefCell::new(std::collections::HashMap::new());
    static HTTP_KEEP_ALIVE_POOL: RefCell<HttpKeepAlivePool> = RefCell::new(HttpKeepAlivePool::default());
}

#[derive(Default)]
struct PluginState {
    info: Vec<u8>,
    result: Vec<u8>,
    error: Vec<u8>,
}

#[derive(Debug, Deserialize)]
struct PluginInput {
    #[serde(default)]
    action: String,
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
    #[serde(rename = "extraParams", default)]
    extra_params: Value,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct LoginCookie {
    #[serde(default)]
    name: String,
    #[serde(default)]
    value: String,
    #[serde(default)]
    domain: String,
    #[serde(default)]
    path: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct EhAuthData {
    #[serde(default)]
    ipb_member_id: String,
    #[serde(default)]
    ipb_pass_hash: String,
    #[serde(default)]
    star: String,
    #[serde(default)]
    igneous: String,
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

#[derive(Debug, Deserialize)]
struct HttpResponseData {
    #[serde(default)]
    status: i64,
    #[serde(default)]
    ok: bool,
    #[serde(default, rename = "body_text")]
    text: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    final_url: String,
    #[serde(default)]
    is_image_magic: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExpectedLang {
    Chinese,
    Korean,
    English,
    Japanese,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SearchStage {
    HashLookup,
    SimilarityLookup,
    TitleLookup,
}

#[derive(Clone, Debug, Default)]
#[allow(dead_code)]
struct Settings {
    lang: String,
    usethumbs: bool,
    usesimilarity: bool,
    search_gid: bool,
    enablepanda: bool,
    keep_local_title: bool,
    smart_lang_match: bool,
    jpntitle: bool,
    additionaltags: bool,
    fetch_uploader_comment: bool,
    expunged: bool,
    debug: bool,
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
struct LookupContext {
    archive_id: String,
    archive_title: String,
    existing_tags: String,
    thumbnail_hash: String,
    login_cookies: Vec<LoginCookie>,
    oneshot_param: String,
    debug: bool,
}

#[derive(Clone, Debug)]
struct GalleryMatch {
    gid: String,
    token: String,
}

#[derive(Clone, Debug)]
struct SearchPayload {
    tags_csv: String,
    title: String,
    release_at: String,
    updated_at: String,
    description: String,
}

#[derive(Clone, Debug, Default)]
struct EhCandidatePrep {
    combined_title: String,
    db_combined_norm: String,
    cand_ctx_en: TitleSearchContext,
    cand_ctx_jp: TitleSearchContext,
    sec_flags: (bool, bool, bool, bool, bool, bool, bool),
    lang_flags: (bool, bool, bool, bool),
}

#[derive(Clone, Debug, Default)]
struct EhGalleryCandidate {
    gid: String,
    token: String,
    title: String,
    title_jpn: String,
    tags: Vec<String>,
    posted: String,
    #[allow(dead_code)]
    url: String,
    cover: String,
    score: i64,
    expunged: bool,
    enriched: bool,
    prep: Option<Box<EhCandidatePrep>>,
}

impl EhGalleryCandidate {
    fn build_prep(&self) -> EhCandidatePrep {
        let db_norm_title = normalize_string(&self.title);
        let db_norm_title_jpn = normalize_string(&self.title_jpn);
        let combined_title = format!("{} {}", self.title, self.title_jpn);
        let db_combined_norm = format!("{db_norm_title} {db_norm_title_jpn}");
        let cand_ctx_en = preprocess_title(&self.title);
        let cand_ctx_jp = preprocess_title(&self.title_jpn);
        let sec_flags = match_secondary_flags(&combined_title, &self.tags);
        let lang_flags = match_language_flags(&combined_title, &self.tags);
        EhCandidatePrep {
            combined_title,
            db_combined_norm,
            cand_ctx_en,
            cand_ctx_jp,
            sec_flags,
            lang_flags,
        }
    }

    fn refresh_prep(&mut self) {
        self.prep = Some(Box::new(self.build_prep()));
    }
}

#[derive(Clone, Debug, Default)]
struct TitleSearchContext {
    core: String,
    main_title: String, // 分离出的主标题
    secondary_title: Option<String>, // 低优先级副标题（如双语标题中的次选侧）
    anchor_long_source: String, // 无作者长词锚点判定源：保留截断前的连续标题源
    #[allow(dead_code)]
    keywords: Vec<String>,
    group: String,
    artist: String,
    post_title_parens: Vec<String>,
    raw_tags: Vec<String>,
    normalized_core: String,
    normalized_main_title: String, // 归一化主标题
    has_real_work: bool,
    #[allow(dead_code)]
    platforms: Vec<String>,
    #[allow(dead_code)]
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

// 针对 E-Hentai 搜索语法格式化日期：仅提取 >= 4 位的年份数字（避免产生 03、19 等 < 3 字节短词触发搜索报错并挤占 5 词配额）
fn format_date_for_eh_search(date_str: &str) -> String {
    let mut years = Vec::new();
    for (y, _, _) in parse_date_tuple(date_str) {
        let ys = y.to_string();
        if !years.contains(&ys) {
            years.push(ys);
        }
    }
    if !years.is_empty() {
        return years.join(" ");
    }
    let clean: String = date_str
        .chars()
        .map(|c| if matches!(c, '-' | '.' | '_' | '/' | '年' | '月' | '日') { ' ' } else { c })
        .collect();
    clean
        .split_whitespace()
        .filter(|tok| tok.len() >= 3)
        .collect::<Vec<_>>()
        .join(" ")
}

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
        let mapped = if (0xFF01..=0xFF5E).contains(&code) {
            char::from_u32(code - 0xFEE0).unwrap_or(c)
        } else if code == 0x3000 {
            ' '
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
    if s.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    let chars: Vec<char> = s.chars().collect();
    if chars.len() >= 2
        && chars[..chars.len() - 1].iter().all(|c| c.is_ascii_digit())
        && chars[chars.len() - 1].is_ascii_alphabetic()
    {
        return true;
    }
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

fn split_artist_values(artist: &str) -> Vec<String> {
    artist
        .split(|c| matches!(c, '、' | ',' | '/' | '／' | '&'))
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect()
}

fn looks_like_event(text: &str) -> bool {
    let lower: String = text
        .to_ascii_lowercase()
        .chars()
        .filter(|&c| !matches!(c, '★' | '☆'))
        .collect();
    let trimmed = lower.trim();
    let first_word = trimmed.split_whitespace().next().unwrap_or("");

    if first_word.starts_with('c')
        && first_word.len() > 1
        && first_word.chars().skip(1).all(|c| c.is_ascii_digit())
    {
        return true;
    }

    if (trimmed.starts_with("ff")
        && trimmed.len() >= 4
        && trimmed.chars().skip(2).all(|c| c.is_ascii_digit()))
        || trimmed.contains("fancy frontier")
    {
        return true;
    }

    if (trimmed.starts_with("mbf")
        && trimmed.len() >= 4
        && trimmed.chars().skip(3).all(|c| c.is_ascii_digit()))
        || trimmed.contains("mybestfriends")
        || trimmed.contains("my best friends")
    {
        return true;
    }

    if trimmed.starts_with("comic1") {
        return true;
    }

    if matches!(trimmed, "ac2" | "gw" | "gw同人祭") {
        return true;
    }

    lower.contains("comiket")
        || lower.contains("comicマーケット")
        || lower.contains("コミックマーケット")
        || lower.contains("comic1")
        || lower.contains("サンクリ")
        || lower.contains("例大祭")
        || lower.contains("コミケ")
        || lower.contains("にじそうさく")
        || lower.contains("comitia")
        || lower.contains("コミティア")
        || lower.contains("超同人祭")
        || lower.contains("こみトレ")
        || lower.contains("こみっくトレジャー")
        || lower.contains("コミックトレジャー")
        || lower.contains("comic treasure")
        || lower.contains("せんせいのアーカイ")
        || lower.contains("ねこケット")
        || lower.contains("けもケット")
        || lower.contains("関西けもケット")
        || lower.contains("ふたけっと")
        || lower.contains("エアコミケ")
        || lower.contains("トレ魂")
        || lower.contains("ファータグランデ騎空祭")
        || lower.contains("ブルーマーケット")
        || lower.contains("ボイスコネクト")
        || lower.contains("紅楼夢")
        || lower.contains("サマーフェスタ")
        || lower.contains("cc大阪")
        || lower.contains("僕ラブ")
        || lower.contains("神戸かわさき")
        || lower.contains("蒲田鎮守府")
        || lower.contains("同人誌")
        || lower.contains("同人cg集")
        || lower.contains("成年コミック")
        || lower.contains("学园スターフェスティバル")
        || lower.contains("会場限定")
        || lower.contains("オンリー")
        || lower.contains("査証はおもちですか")
}

static RE_MAG_ISSUE_END: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:20\d{2}\s*(?:年[ ]*\d{1,2}[ ]*月号|[.\-/]\s*\d{1,2})|(?:vol|no)\.?\s*\d+|#\s*\d+)$").unwrap()
});
static RE_MAG_ISSUE_ANY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:20\d{2}\s*年\s*\d{1,2}\s*月号|(?:vol|no)\.?\s*\d+|#\s*\d+)").unwrap()
});

fn looks_like_commercial_mag(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();

    let known_publications = [
        "快楽天", "異世快楽天", "bavel", "comic exe", "コミック エグゼ",
        "コミックエグゼ", "x-eros", "x eros", "アンリアル", "コミックアンリアル",
        "エウロパ", "メガストア", "アンスリウム", "コミックアンスリウム",
        "g-エッヂ", "g-エッジ", "二次元コミックマガジン", "ふたなりフレンズ",
    ];

    if known_publications.iter().any(|name| lower.contains(name)) {
        return true;
    }

    let has_mag_prefix = lower.contains("comic")
        || lower.contains("コミック")
        || lower.contains("weekly")
        || lower.contains("週刊")
        || lower.contains("月刊");

    let has_issue_marker = RE_MAG_ISSUE_END.is_match(lower.trim())
        || RE_MAG_ISSUE_ANY.is_match(lower.trim());

    has_mag_prefix && has_issue_marker
}

fn looks_like_date_marker(text: &str) -> bool {
    is_date_token(text)
}

static RE_DATE_MARKER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:(?:19[7-9]\d|20\d{2})[年._/-](?:0?[1-9]|1[0-2])[月._/-](?:0?[1-9]|[12]\d|3[01])(?:日|\b)|(?:19[7-9]\d|20\d{2})[年._/-](?:0?[1-9]|1[0-2])(?:月|\b)|(?:19[7-9]\d|20\d{2})年|\b(?:19[7-9]\d|20\d{2})(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\b|\b(?:19[7-9]\d|20\d{2})(?:0[1-9]|1[0-2])\b|\b(?:19[7-9]\d|20\d{2})\b)").unwrap()
});

// 提取标题或标签中的全部日期/年份（1970~2099），支持跨年区间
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

// 提取常见的图包/赞助平台标识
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
        if is_valid_year4(parts[0]) {
            match parts.len() {
                2 => return is_valid_month(parts[1]) || is_valid_year4(parts[1]),
                3 => return is_valid_month(parts[1]) && is_valid_day(parts[2]),
                4 => {
                    return is_valid_month(parts[1])
                        && is_valid_year4(parts[2])
                        && is_valid_month(parts[3]);
                }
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
        return false;
    }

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

// 检测是否包含日文假名或 CJK 汉字
fn contains_japanese_or_cjk(s: &str) -> bool {
    s.chars().any(|c| {
        ('\u{3040}'..='\u{309F}').contains(&c)
            || ('\u{30A0}'..='\u{30FF}').contains(&c)
            || ('\u{4E00}'..='\u{9FFF}').contains(&c)
            || ('\u{AC00}'..='\u{D7AF}').contains(&c)
    })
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

// 剥除日期、平台词与常见修饰标签，提取纯作品名
fn extract_pure_work_title(text: &str) -> String {
    let mut words = Vec::new();
    for raw_word in text.split(|c: char| c.is_whitespace() || matches!(c, '[' | ']' | '【' | '】' | '(' | ')' | '（' | '）' | '「' | '」' | '『' | '』' | '︱' | '｜' | '|')) {
        let stripped = strip_leading_date_prefix(raw_word);
        let w = stripped.trim();
        if w.is_empty() {
            continue;
        }
        if !is_version_only(w) && (is_common_tag(w) || is_generic_platform_term(w) || is_date_token(w)) {
            continue;
        }
        words.push(w);
    }
    words.join(" ")
}

fn match_language_flags(combined_title: &str, tags: &[String]) -> (bool, bool, bool, bool) {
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
    let (_, is_textless, _, _, _, _, _) = match_secondary_flags(combined_title, tags);
    if is_textless {
        return "";
    }
    let (is_zh, is_ko, is_en, _is_ja_raw) = match_language_flags(combined_title, tags);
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

fn detect_title_expected_lang(raw: &str) -> ExpectedLang {
    let (is_zh, is_ko, is_en, _) = match_language_flags(raw, &[]);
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
    // 对 <= 3 字符的纯 ASCII 名称启用词边界检测，避免 ai、kei、in 误伤长单词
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
            if matches_norm(&normalize_string(&content)) {
                return true;
            }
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

fn match_secondary_flags(combined_title: &str, tags: &[String]) -> (bool, bool, bool, bool, bool, bool, bool) {
    // 直接遍历传入的 tags 切片，无需解析 JSON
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
            current_digits = 0;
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
        .map(|token| {
            token.trim_matches(|c: char| matches!(
                c, '[' | ']' | '【' | '】' | '(' | ')' | '（' | '）'
            ))
        })
        .filter(|trimmed| !trimmed.is_empty() && !is_date_token(trimmed))
        .collect::<Vec<_>>()
        .join(" ")
}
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
                        && !looks_like_date_marker(content)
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
                && !looks_like_date_marker(content)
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
                if !clean.is_empty() && artist.is_empty() && group.is_empty() && title_parts.is_empty() && !is_common_tag(clean) {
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
                && !looks_like_date_marker(&content)
                && !is_gid_num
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
            if looks_like_event(&content) || looks_like_commercial_mag(&content) || is_common_tag(&content) || looks_like_date_marker(&content) {
                // 忽略展会、杂志、日期等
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

    let keywords = core
        .split(|c: char| {
            c.is_whitespace() || matches!(c, '-' | '_' | '～' | '~' | '、' | '，' | '·' | '・' | '／' | '/' | '︱' | '｜' | '|')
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
    let clean_sec = sec_title.trim().trim_matches(|c: char| matches!(c, '-' | '「' | '」' | '『' | '』' | '_' | '～' | '~' | '—' | '·' | '・' | '?' | ',' | '"' | '\'' | '♡' | '♥' | '❤' | '★' | '☆' | '♪' | '[' | ']' | '【' | '】' | '(' | ')' | '（' | '）')).trim().to_string();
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

fn collapse_spaces(input: &str) -> String {
    input.split_whitespace().collect::<Vec<_>>().join(" ")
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

fn contains_japanese_kana(s: &str) -> bool {

    s.chars().any(|c| ('\u{3040}'..='\u{309F}').contains(&c) || ('\u{30A0}'..='\u{30FF}').contains(&c))

}



const SLICE_STOPWORDS_RAW: &[&str] = &[
    "えっちな漫画", "同人cg集", "成年コミック", "イラスト集",
    "オリジナル", "ちゃんと", "総集編", "最終話", "番外編", "完全版", "新装版", "修正版",
    "ちゃん", "ちやん", "同人誌", "おまけ", "cg集", "前編", "後編", "再録", "見本", "漫画",
    "sample", "only", "くん", "さん", "さま", "先生", "様",
];

static NORM_SLICE_STOPWORDS: LazyLock<HashSet<String>> = LazyLock::new(|| {
    SLICE_STOPWORDS_RAW.iter().map(|s| normalize_string(s)).collect()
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
    let mut any_valid_slice = false;
    let mut slice_has_cjk = false;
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
    let mut kw_match_count = 0usize;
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
                kw_match_count += 1;
            }
        }
    }

    let main_len = context.normalized_main_title.chars().count().max(1);
    let best_cov = matched_chars.max(kw_matched_chars);
    let is_cjk_main = contains_japanese_or_cjk(&context.normalized_main_title);
    let min_unauth_chars = if is_cjk_main { 5 } else { 8 };

    // 作者已命中时同样要求基本覆盖度/词长/多词命中，防止仅凭 "Party" / "only" 等单个短词误判强匹配并提前截断
    let strong_allowed = if author_matched {
        let slice_min = if slice_has_cjk { 5 } else { 8 };
        let kw_min = if kw_has_cjk { 5 } else { 8 };
        let high_slice = any_valid_slice
            && (matched_chars >= slice_min || (matched_chars * 100 / main_len) >= 35);
        let high_kw = partial_kw_match
            && (kw_match_count >= 2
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

    // 1. Western words (strictly >= 3 bytes/chars to satisfy E-Hentai minimum term length)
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

    // 2. Continuous CJK chunks (strictly >= 3 chars)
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
    Regex::new(r"(?i)(?:^|[\s\-_~～〜・·/／。.,，「」『』\[\]()（）])(?:(?:vol\.?|volume|part|ch\.?|chapter|ep\.?|episode|no\.?|#)\s{0,2}|第\s?)(XII|XI|IX|VIII|VII|VI|IV|III|II|X|V|I)(?:\s*(?:巻|卷|話|话|章|部|集))?(?:$|[\s\-_~～〜・·/／。.,，「」『』\[\]()（）!！?？])").unwrap()
});

static RE_VOL_ROMAN_TRAILING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(XII|XI|IX|VIII|VII|VI|IV|III|II|X|V|I)\s*(?:巻|卷|話|话|章|部|集)?\s*$").unwrap()
});

fn parse_roman_numeral_value(token: &str) -> Option<u32> {
    match token.to_ascii_uppercase().as_str() {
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

fn is_circled_num_char(c: char) -> bool {
    ('\u{2460}'..='\u{2473}').contains(&c)
}

fn normalize_raw_variant_numerals(raw: &str) -> (String, bool) {
    let mut out = String::with_capacity(raw.len() + 8);
    let mut had_unicode_variant = false;
    for c in raw.chars() {
        if is_unicode_roman_char(c) {
            had_unicode_variant = true;
            if let Some(exp) = expand_variant_numeral_char(c) {
                if !out.is_empty() && !out.ends_with(' ') {
                    out.push(' ');
                }
                out.push_str(&exp.to_ascii_uppercase());
            }
        } else if is_circled_num_char(c) {
            had_unicode_variant = true;
            if let Some(exp) = expand_variant_numeral_char(c) {
                if !out.is_empty() && !out.ends_with(' ') {
                    out.push(' ');
                }
                out.push_str(exp);
            }
        } else if ('０'..='９').contains(&c) {
            let ascii_digit = char::from_u32((c as u32) - 0xFEE0).unwrap_or(c);
            out.push(ascii_digit);
        } else {
            out.push(c);
        }
    }
    (out, had_unicode_variant)
}

/// 检索前先剥离存在多写法的集数/卷号（如 Ⅲ/III、Ⅱ/II、①/1、全角数字末尾卷号），
/// 让所有不同写法的同系列分卷进入候选池，再按 Ⅲ==III==3 精准打分排序。
fn strip_variant_volume_for_search(title: &str) -> String {
    let trimmed = title.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let has_unicode_variant = trimmed
        .chars()
        .any(|c| is_unicode_roman_char(c) || is_circled_num_char(c) || ('０'..='９').contains(&c));
    let (prepped, _) = normalize_raw_variant_numerals(trimmed);
    let clean_tail = prepped
        .trim()
        .trim_end_matches(|c: char| matches!(c, '!' | '！' | '?' | '？' | '♡' | '♥' | '★' | '☆' | '♪'));

    let mut candidate_stripped: Option<String> = None;

    if let Some(caps) = RE_VOL_ROMAN_EXPLICIT.captures(clean_tail) {
        let full = caps.get(0).unwrap();
        let mut s = String::with_capacity(clean_tail.len());
        s.push_str(&clean_tail[..full.start()]);
        s.push(' ');
        s.push_str(&clean_tail[full.end()..]);
        candidate_stripped = Some(collapse_spaces(&s));
    } else if let Some(caps) = RE_VOL_ROMAN_TRAILING.captures(clean_tail) {
        let full = caps.get(0).unwrap();
        let roman = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let before = &clean_tail[..full.start()];
        let prev_char = before.chars().next_back();
        let boundary_ok = match prev_char {
            None => false,
            Some(c) => !c.is_ascii_alphanumeric(),
        };
        let roman_ok = has_unicode_variant
            || roman.len() >= 2
            || (roman == "I" && boundary_ok);
        if boundary_ok && roman_ok && !before.trim().is_empty() {
            candidate_stripped = Some(before.trim().to_string());
        }
    } else if has_unicode_variant {
        if let Some(caps) = RE_VOL_TRAILING.captures(clean_tail) {
            let full = caps.get(0).unwrap();
            let before = clean_tail[..full.start()].trim();
            if !before.is_empty() {
                candidate_stripped = Some(before.to_string());
            }
        }
    }

    if let Some(stripped) = candidate_stripped {
        let cleaned = stripped
            .trim()
            .trim_end_matches(|c: char| matches!(c, '。' | '.' | '-' | '_' | '～' | '~' | '・' | '·'))
            .trim()
            .to_string();
        let norm = normalize_string(&cleaned);
        let len = norm.chars().count();
        let ok = if contains_japanese_or_cjk(&norm) { len >= 2 } else { len >= 4 };
        if ok {
            return cleaned;
        }
    }
    trimmed.to_string()
}

fn extract_volume_spec_and_base(raw_title: &str) -> (VolumeSpec, String) {
    let raw_trimmed = raw_title.trim();
    if raw_trimmed.is_empty() {
        return (VolumeSpec::None, String::new());
    }
    let (prepped_owned, had_unicode_variant) = normalize_raw_variant_numerals(raw_trimmed);
    let trimmed = prepped_owned.trim();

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
        let roman = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        if let Some(num) = parse_roman_numeral_value(roman) {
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

    if let Some(caps) = RE_VOL_ROMAN_TRAILING.captures(clean_tail) {
        let full = caps.get(0).unwrap();
        let roman = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let before = &clean_tail[..full.start()];
        let prev_char = before.chars().next_back();
        let boundary_ok = match prev_char {
            None => false,
            Some(c) => !c.is_ascii_alphanumeric(),
        };
        let single_safe = roman.len() >= 2
            || had_unicode_variant
            || (roman == "I" && boundary_ok);
        if boundary_ok && single_safe && !before.trim().is_empty() {
            if let Some(num) = parse_roman_numeral_value(roman) {
                let base_norm = normalize_string(before);
                if base_norm.chars().count() >= 2 {
                    return (VolumeSpec::Single(num, None), base_norm);
                }
            }
        }
    }

    (VolumeSpec::None, normalize_string(trimmed))
}

fn evaluate_volume_score(input_vol: &VolumeSpec, cand_vol: &VolumeSpec) -> (i64, bool) {
    match (input_vol, cand_vol) {
        (VolumeSpec::None, VolumeSpec::None) => (0, false),
        (VolumeSpec::Single(a, sa), VolumeSpec::Single(b, sb)) => {
            if a == b && sa == sb {
                (2500, false)
            } else if a == b {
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
                (1200, true)
            } else if v >= s && v <= e {
                let offset = (*v - *s) as i64;
                let sub_penalty = if sub.is_some() { 50 } else { 0 };
                ((900 - offset * 100 - sub_penalty).max(200), true)
            } else {
                (-3500, true)
            }
        }
        (VolumeSpec::Range(s, _), VolumeSpec::None) => {
            if *s == 1 {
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
        _ => (-3500, true),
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
    if n == 0 || n + 3 < m {
        return m;
    }
    let mut prev = vec![0usize; n + 1];
    let mut curr = vec![0usize; n + 1];
    for i in 1..=m {
        curr[0] = i;
        let q_char = q[i - 1];
        for j in 1..=n {
            let cost = usize::from(q_char != t[j - 1]);
            curr[j] = (prev[j] + 1).min(curr[j - 1] + 1).min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev.into_iter().min().unwrap_or(m)
}

fn extract_numeric_runs_no_leading_zeros(norm: &str) -> Vec<String> {
    let mut runs = Vec::new();
    let mut cur = String::new();
    for c in norm.chars() {
        if c.is_ascii_digit() {
            cur.push(c);
        } else if !cur.is_empty() {
            let trimmed = cur.trim_start_matches('0');
            runs.push(if trimmed.is_empty() { "0".to_string() } else { trimmed.to_string() });
            cur.clear();
        }
    }
    if !cur.is_empty() {
        let trimmed = cur.trim_start_matches('0');
        runs.push(if trimmed.is_empty() { "0".to_string() } else { trimmed.to_string() });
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

fn extract_volume_runs_norm(s: &str) -> Vec<String> {
    let chars: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i].is_ascii_digit() {
            let start = i;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
            let num_raw: String = chars[start..i].iter().collect();
            let trimmed = num_raw.trim_start_matches('0');
            let mut token = if trimmed.is_empty() {
                "0".to_string()
            } else {
                trimmed.to_string()
            };
            // Preserve a trailing single volume sub-letter (e.g. "4c", "2b") when at token end.
            if i < chars.len()
                && chars[i].is_ascii_alphabetic()
                && (i + 1 == chars.len() || !chars[i + 1].is_ascii_alphabetic())
            {
                token.push(chars[i].to_ascii_lowercase());
                i += 1;
            }
            out.push(token);
        } else {
            i += 1;
        }
    }
    out
}

fn has_conflicting_volume_runs(query_norm: &str, cand_norm: &str) -> bool {
    let q_runs = extract_volume_runs_norm(query_norm);
    let c_runs = extract_volume_runs_norm(cand_norm);
    if q_runs.is_empty() && c_runs.is_empty() {
        return false;
    }
    if !q_runs.is_empty() && c_runs.is_empty() {
        // Query specifies a non-vol-1 number/sub-volume (e.g. "4c", "40", "2") while candidate has none.
        return q_runs.iter().any(|r| r != "1");
    }
    if q_runs.is_empty() && !c_runs.is_empty() {
        // Query has no volume number (e.g. Vol 1) while candidate is a higher/sub-volume sequel.
        return c_runs.iter().any(|r| r != "1");
    }
    q_runs.iter().any(|qr| !c_runs.iter().any(|cr| cr == qr))
}

fn extract_volume_phrase_queries(main_title: &str) -> Vec<String> {
    let raw_tokens: Vec<&str> = main_title
        .split(|c: char| {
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
        })
        .filter(|t| !t.is_empty())
        .collect();

    let mut out = Vec::new();
    for (idx, token) in raw_tokens.iter().enumerate() {
        let len = token.len();
        let is_pure_num = (1..=4).contains(&len)
            && token.chars().all(|c| c.is_ascii_digit())
            && !looks_like_date_marker(token);
        let is_num_letter_vol = (2..=4).contains(&len) && {
            let bytes = token.as_bytes();
            bytes[..len - 1].iter().all(|b| b.is_ascii_digit())
                && bytes[len - 1].is_ascii_alphabetic()
        };
        if !(is_pure_num || is_num_letter_vol) {
            continue;
        }
        // 无论卷号是 1~2 位（如 40、4c）还是 3~4 位（如 100、123），只要前面有作品词，
        // 统一与前一个作品词拼成带引号短语（如 `"Note 4c"` / `"Series 100"`），既规避 E 站短词报错，又避免发出不含作品名的裸数字查询。
        let phrase = if idx > 0 {
            let prev = raw_tokens[idx - 1].trim_matches('"');
            if !prev.is_empty() && prev.len() + 1 + token.len() >= 3 {
                format!("\"{} {}\"", prev, token)
            } else if token.len() >= 3 {
                (*token).to_string()
            } else {
                continue;
            }
        } else if token.len() >= 3 {
            (*token).to_string()
        } else {
            continue;
        };
        if !out.contains(&phrase) {
            out.push(phrase);
        }
    }
    out
}

fn evaluate_single_work_title_match_eh(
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

    let jp_vol_conflict = !cand_core_jp.is_empty() && has_conflicting_volume_runs(input_norm_title, cand_core_jp);
    let en_vol_conflict = !cand_core_en.is_empty() && has_conflicting_volume_runs(input_norm_title, cand_core_en);

    if cand_core_jp == input_norm_title
        || cand_core_en == input_norm_title
        || cand_main_jp == input_norm_title
        || cand_main_en == input_norm_title
    {
        score = 8000;
        perfect = true;
        strong = true;
    } else if !cand_core_jp.is_empty()
        && !vol_conflict
        && !jp_vol_conflict
        && ((cand_core_jp.contains(input_norm_title) && forward_contain_ok)
            || (input_norm_title.contains(cand_core_jp) && valid_reverse_contain(cand_core_jp)))
    {
        score = 6500;
        strong = true;
    } else if !cand_core_en.is_empty()
        && !vol_conflict
        && !en_vol_conflict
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

        if cand_main_jp == input_norm_main || cand_main_en == input_norm_main {
            score = 4500;
            perfect = true;
            strong = true;
        } else if base_exact_hit {
            score = 4500;
            if !vol_conflict {
                perfect = true;
            }
            strong = true;
        } else if !vol_conflict
            && (cand_core_jp.contains(input_norm_main)
                || cand_core_en.contains(input_norm_main)
                || any_slice_matches)
        {
            score = 3500;
            let main_len = input_norm_main.chars().count();
            let is_cjk = contains_japanese_or_cjk(input_norm_main);
            if cand_core_jp.contains(input_norm_main) || cand_core_en.contains(input_norm_main) {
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

        // 作者已命中时，兼容候选画廊把副标题/合集主题放在圆括号内的写法（如 [Fanbox] ミモネル (2026.05.07) (blue archive only) (chinese)）
        if author_matched && !strong {
            let main_len = input_norm_main.chars().count().max(1);
            let mut paren_exact = false;
            let mut paren_contain = false;
            for p_raw in cand_parens_en.iter().chain(cand_parens_jp.iter()) {
                let pn = normalize_string(p_raw);
                let pn_len = pn.chars().count();
                if pn_len < 3 {
                    continue;
                }
                if pn == *input_norm_main {
                    paren_exact = true;
                    break;
                }
                if pn.contains(input_norm_main.as_str())
                    || (input_norm_main.contains(&pn) && pn_len * 100 / main_len >= 50)
                {
                    paren_contain = true;
                }
            }
            if paren_exact {
                score = score.max(4500);
                strong = true;
                if !vol_conflict {
                    perfect = true;
                }
            } else if paren_contain {
                score = score.max(3500);
                strong = true;
            }
        }
    } else {
        score = calculate_similarity(&ctx.core, cand_title, cand_title_jpn) * 10;
    }

    (score, strong, perfect, fuzzy_high, vol_score, vol_conflict)
}

fn evaluate_combined_work_title_match_eh(
    context: &TitleSearchContext,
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
    let p_match = evaluate_single_work_title_match_eh(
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
    if let Some(ref sec) = context.secondary_title {
        let sec_ctx = build_secondary_context(context, sec);
        let s_match = evaluate_single_work_title_match_eh(
            &sec_ctx,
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
        let (vol_score, vol_conflict) = if s_match.0 > p_match.0 {
            (s_match.4, s_match.5)
        } else {
            (p_match.4, p_match.5)
        };
        (
            p_match.0.max(s_match.0),
            p_match.1 || s_match.1,
            p_match.2 || s_match.2,
            p_match.3 || s_match.3,
            vol_score,
            vol_conflict,
        )
    } else {
        p_match
    }
}

fn candidate_matches_input_author(candidate: &EhGalleryCandidate, context: &TitleSearchContext) -> bool {
    let temp;
    let prep = match candidate.prep.as_deref() {
        Some(p) => p,
        None => {
            temp = candidate.build_prep();
            &temp
        }
    };
    let input_norm_group = normalize_string(&context.group);
    let input_artist_parts = split_artist_values(&context.artist);
    let artist_hit = input_artist_parts.iter().any(|artist| {
        let normalized = normalize_string(artist);
        (!normalized.is_empty()
            && (tag_value_matches(&candidate.tags, "artist", &normalized)
                || (input_norm_group.is_empty() && tag_value_matches(&candidate.tags, "group", &normalized))))
            || text_matches_name(&prep.combined_title, &prep.db_combined_norm, artist)
    });
    let group_hit = !input_norm_group.is_empty()
        && (tag_value_matches(&candidate.tags, "group", &input_norm_group)
            || text_matches_name(&prep.combined_title, &prep.db_combined_norm, &context.group));
    artist_hit || group_hit
}

fn score_eh_candidate(
    candidate: &EhGalleryCandidate,
    context: &TitleSearchContext,
    orig_title: &str,
    expected_lang: ExpectedLang,
    settings: &Settings,
) -> i64 {
    score_eh_candidate_core(candidate, context, orig_title, expected_lang, settings, true)
}

fn score_eh_candidate_core(
    candidate: &EhGalleryCandidate,
    context: &TitleSearchContext,
    orig_title: &str,
    expected_lang: ExpectedLang,
    settings: &Settings,
    enforce_hard_reject: bool,
) -> i64 {
    let temp_prep;
    let prep = match candidate.prep.as_deref() {
        Some(p) => p,
        None => {
            temp_prep = candidate.build_prep();
            &temp_prep
        }
    };

    let input_norm_group = normalize_string(&context.group);
    let combined_title = &prep.combined_title;
    let db_combined_norm = &prep.db_combined_norm;
    let db_tags = &candidate.tags;

    let input_artist_parts = split_artist_values(&context.artist);
    let artist_tag_match = input_artist_parts.iter().any(|artist| {
        let normalized = normalize_string(artist);
        if normalized.is_empty() {
            return false;
        }
        tag_value_matches(db_tags, "artist", &normalized)
            || (input_norm_group.is_empty() && tag_value_matches(db_tags, "group", &normalized))
    });
    let artist_text_match = input_artist_parts
        .iter()
        .any(|artist| text_matches_name(combined_title, db_combined_norm, artist));
    let group_tag_match = !input_norm_group.is_empty()
        && tag_value_matches(db_tags, "group", &input_norm_group);
    let group_text_match = !input_norm_group.is_empty()
        && text_matches_name(combined_title, db_combined_norm, &context.group);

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

    let input_norm_main = &context.normalized_main_title;
    let cand_core_en = &prep.cand_ctx_en.normalized_core;
    let cand_core_jp = &prep.cand_ctx_jp.normalized_core;
    let cand_main_en = &prep.cand_ctx_en.normalized_main_title;
    let cand_main_jp = &prep.cand_ctx_jp.normalized_main_title;

    let (title_score, mut title_matched_strongly, title_matched_perfectly, fuzzy_passed_high, vol_score, _vol_conflict) =
        evaluate_combined_work_title_match_eh(
            context,
            cand_core_en,
            cand_core_jp,
            cand_main_en,
            cand_main_jp,
            &prep.cand_ctx_en.main_title,
            &prep.cand_ctx_jp.main_title,
            &prep.cand_ctx_en.post_title_parens,
            &prep.cand_ctx_jp.post_title_parens,
            &candidate.title,
            &candidate.title_jpn,
            author_matched,
        );
    score += title_score + vol_score;

    if context.is_platform_bracket_pack {
        let plat_lower = context.platform_bracket_name.to_ascii_lowercase();
        let cand_lower = db_combined_norm.to_ascii_lowercase();
        let plat_hit = cand_lower.contains(&plat_lower) || db_tags.iter().any(|t| t.to_ascii_lowercase().contains(&plat_lower));
        let title_or_author_hit = (!context.normalized_main_title.is_empty() && cand_lower.contains(&context.normalized_main_title))
            || (!context.normalized_core.is_empty() && cand_lower.contains(&context.normalized_core))
            || db_tags.iter().any(|t| {
                let tl = t.to_ascii_lowercase();
                (!context.normalized_main_title.is_empty() && tl.contains(&context.normalized_main_title))
                    || (!context.normalized_core.is_empty() && tl.contains(&context.normalized_core))
            });
        if plat_hit && title_or_author_hit {
            score += 4000;
            title_matched_strongly = true;
        }
    }

    let cand_combined_lower = combined_title.to_ascii_lowercase();
    let mut platform_matched_count = 0;
    if !context.platforms.is_empty() {
        for plat in &context.platforms {
            let plat_lower = plat.to_ascii_lowercase();
            let in_cand_title = cand_combined_lower.contains(&plat_lower);
            let in_cand_tags = db_tags.iter().any(|t| t.to_ascii_lowercase().contains(&plat_lower));
            if in_cand_title || in_cand_tags {
                platform_matched_count += 1;
            }
        }
        if platform_matched_count > 0 {
            score += if platform_matched_count >= 2 { 5500 } else { 4000 };
        }
    }

    let date_bonus = evaluate_date_bonus(context.date_marker.as_deref(), combined_title, context.has_real_work);
    score += date_bonus;

    let date_conflict = has_conflicting_date(context.date_marker.as_deref(), combined_title);
    if date_conflict {
        score -= 500;
    }

    // 带副标题的赞助图包：作者 + 平台 + 日期均精确命中且无日期冲突时允许入池
    if context.has_real_work
        && author_matched
        && !title_matched_strongly
        && platform_matched_count > 0
        && date_bonus > 0
        && !date_conflict
    {
        title_matched_strongly = true;
    }

    let mut parody_char_score = 0i64;
    for paren in &context.post_title_parens {
        let norm = normalize_string(paren);
        if norm.chars().count() < 2 {
            continue;
        }
        let hit_parody = tag_value_matches(db_tags, "parody", &norm) || db_combined_norm.contains(&norm);
        let hit_character = tag_value_matches(db_tags, "character", &norm);
        if hit_parody {
            parody_char_score = parody_char_score.max(500);
        } else if hit_character {
            parody_char_score = parody_char_score.max(250);
        }
    }
    score += parody_char_score;

    let norm_raw_tags: Vec<String> = context.raw_tags.iter().map(|t| normalize_string(t)).collect();
    let cand_norm_tags: Vec<String> = db_tags.iter().map(|t| normalize_string(t)).collect();
    for group_norms in NORM_EXTRA_TOKEN_GROUPS.iter() {
        let input_has = group_norms.iter().any(|nt| !nt.is_empty() && norm_raw_tags.iter().any(|rt| rt.contains(nt)));
        if input_has {
            let cand_has = group_norms.iter().any(|nt| {
                !nt.is_empty() && (db_combined_norm.contains(nt) || cand_norm_tags.iter().any(|ct| ct.contains(nt)))
            });
            if cand_has {
                score += 500;
            }
        }
    }

    let (expects_uncensored, expects_textless, expects_colorized, expects_sample, expects_ongoing, expects_incomplete, expects_ai_generated) =
        match_input_secondary_flags(context, orig_title);
    let (is_cand_uncensored, is_cand_textless, is_cand_colorized, is_cand_sample, is_cand_ongoing, is_cand_incomplete, is_cand_ai_generated) =
        prep.sec_flags;
    let (is_zh, is_ko, is_en, _is_ja_raw) = prep.lang_flags;
    let lower_comb = &cand_combined_lower;

    let is_other_foreign = !is_cand_textless
        && (is_ko
            || is_en
            || detect_other_foreign_language_label(&combined_title, db_tags, is_zh, is_ko, is_en).is_some());

    let is_pure_raw = (!is_zh && !is_other_foreign) || is_cand_textless;

    let cand_is_dl = contains_ascii_word(lower_comb, "dl")
        || lower_comb.contains("digital")
        || db_tags.iter().any(|t| {
            let tl = t.to_ascii_lowercase();
            tl == "dl" || tl == "digital" || tl.contains("dl版")
        });

    if cand_is_dl {
        let is_other_lang = match expected_lang {
            ExpectedLang::Japanese => !is_pure_raw && !is_cand_textless,
            ExpectedLang::Chinese => !is_zh && !is_pure_raw,
            ExpectedLang::English => !is_en && !is_pure_raw,
            ExpectedLang::Korean => !is_ko && !is_pure_raw,
        };
        if !is_other_lang {
            if is_pure_raw || is_cand_textless {
                score += 500;
            } else if (expected_lang == ExpectedLang::Chinese && is_zh)
                || (expected_lang == ExpectedLang::English && is_en)
                || (expected_lang == ExpectedLang::Korean && is_ko)
            {
                score += 500;
            }
        }
    }

    if settings.smart_lang_match {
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
                if is_pure_raw || is_cand_textless { score += 2000; } else { score -= 1500; }
            }
        }
    }

    if expects_uncensored { if is_cand_uncensored { score += 300; } } else if !is_cand_uncensored { score += 100; }
    if expects_textless { if is_cand_textless { score += 1000; } } else if !is_cand_textless { score += 100; }
    if expects_colorized { if is_cand_colorized { score += 300; } } else if !is_cand_colorized { score += 100; }
    if expects_sample { if is_cand_sample { score += 300; } } else if !is_cand_sample { score += 100; } else { score -= 300; }
    if expects_ongoing { if is_cand_ongoing { score += 300; } } else if !is_cand_ongoing { score += 100; }
    if expects_incomplete { if is_cand_incomplete { score += 300; } } else if !is_cand_incomplete { score += 100; } else { score -= 300; }
    if expects_ai_generated { if is_cand_ai_generated { score += 300; } } else if is_cand_ai_generated { score -= 300; }

    if !enforce_hard_reject {
        return score;
    }

    if context.is_platform_bracket_pack || !context.has_real_work {
        let has_input_author = !context.artist.is_empty() || !context.group.is_empty();
        if has_input_author && !author_matched {
            return -99999;
        }
    } else {
        if !author_matched {
            if !title_matched_strongly {
                return -99999;
            }
            let is_pure_numbers = input_norm_main.chars().all(|c| c.is_ascii_digit() || c.is_whitespace() || c == '-' || c == '_');
            if is_pure_numbers && !title_matched_perfectly {
                return -99999;
            }
        } else {
            // 仅允许标题强匹配（含剥离卷号后的同系列基础书名强匹配与模糊容错）进入候选池
            if !title_matched_strongly && !title_matched_perfectly {
                return -99999;
            }
        }

        let has_input_author = !context.artist.is_empty() || !context.group.is_empty();
        let db_has_author_tags = db_tags.iter().any(|t| t.starts_with("artist:") || t.starts_with("group:"));
        if has_input_author && db_has_author_tags && !author_matched {
            if !title_matched_perfectly && !fuzzy_passed_high {
                return -99999;
            }
            score -= 1500;
        }
    }

    score
}

// --- 宿主通信与业务执行 ---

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
        let req = json!({
            "method": method,
            "params": params,
        });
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
        if len as usize > MAX_HOST_RESPONSE_BYTES {
            return Err(format!(
                "host response too large: {} bytes (max {})",
                len, MAX_HOST_RESPONSE_BYTES
            ));
        }
        let mut buf = vec![0u8; len as usize];
        let read = unsafe { host_response_read(buf.as_mut_ptr() as i32, len) };
        if read < 0 || read > len {
            return Err("host_response_read returned invalid length".to_string());
        }
        serde_json::from_slice(&buf[..read as usize]).map_err(|e| e.to_string())
    }

    fn read_error() -> String {
        let len = unsafe { host_last_error_len() };
        if len <= 0 {
            return "host call failed".to_string();
        }
        if len as usize > MAX_HOST_RESPONSE_BYTES {
            return "host call failed: oversized error response".to_string();
        }
        let mut buf = vec![0u8; len as usize];
        let read = unsafe { host_last_error_read(buf.as_mut_ptr() as i32, len) };
        if read <= 0 || read > len {
            return "host call failed".to_string();
        }
        String::from_utf8_lossy(&buf[..read as usize]).to_string()
    }

    fn task_kv_get(key: &str) -> Result<Option<Value>, String> {
        let response = Self::call("task_kv.get", json!({ "key": key }))?;
        let found = response
            .get("found")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !found {
            return Ok(None);
        }
        Ok(response.get("value").cloned())
    }

    fn task_kv_set(key: &str, value: Value) -> Result<(), String> {
        Self::call("task_kv.set", json!({ "key": key, "value": value }))?;
        Ok(())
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

    fn install_asset(
        guest_path: &str,
        original_filename: &str,
        content_type: &str,
    ) -> Result<i64, String> {
        let resp = Self::call(
            "asset.install_from_file",
            json!({
                "guest_path": guest_path,
                "original_filename": original_filename,
                "content_type": content_type,
            }),
        )?;
        resp.get("asset_id")
            .and_then(Value::as_i64)
            .ok_or_else(|| "no asset_id in response".to_string())
    }

    fn http_fetch(
        method: &str,
        url: &str,
        body_text: Option<String>,
        cookies: &[LoginCookie],
        extra_headers: &[(&str, String)],
    ) -> Result<HttpResponseData, String> {
        let headers = extra_headers
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect::<Vec<_>>();
        let response = http_request_text_follow_redirects(
            method,
            url,
            body_text.as_deref().map(str::as_bytes),
            None,
            cookies,
            &headers,
        )?;
        Ok(HttpResponseData {
            status: response.status as i64,
            ok: (200..300).contains(&response.status),
            text: response.text,
            headers: response.headers,
            final_url: response.final_url,
            is_image_magic: response.is_image_magic,
        })
    }

    fn export_cover_for_search(archive_id: &str) -> Result<CoverExportResponse, String> {
        Self::call_typed(
            "archive.export_cover_for_search",
            json!({
                "archive_id": archive_id,
                "export_jpeg": true,
                "max_side": 1280,
                "jpeg_quality": 85,
            }),
        )
    }

    fn get_archive_metadata(archive_id: &str) -> Result<Value, String> {
        let response: ArchiveMetadataResponse =
            Self::call_typed("archive.get_metadata", json!({ "archive_id": archive_id }))?;
        let _ = response.archive_id;
        Ok(response.metadata)
    }

    fn list_tankoubon_archives(tankoubon_id: &str) -> Result<Vec<String>, String> {
        let response: TankoubonArchivesResponse =
            Self::call_typed("tankoubon.list_archives", json!({ "tankoubon_id": tankoubon_id }))?;
        Ok(response.archive_ids)
    }

    fn select_index(
        title: &str,
        options: Vec<Value>,
        message: &str,
        default_index: i32,
        timeout_seconds: i32,
    ) -> Result<usize, String> {
        let value = Self::call(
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
        let index = value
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

fn ensure_non_retryable_host_error(error: String) -> String {
    let trimmed = error.trim();
    if trimmed.is_empty() {
        return "任务已停止 / task cancelled by user".to_string();
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("task cancelled by user") || trimmed.contains("任务已停止") {
        return trimmed.to_string();
    }
    format!("{trimmed}（任务已停止）")
}

/// 针对 Lanlu 宿主 TaskRetryPolicy：
/// - 用户取消/超时、确定性未命中、缺少凭据、IP 临时封禁等不应让宿主反复重试（附带 "任务已停止" 标记立即终止）；
/// - 真正的临时性网络/HTTP 异常保持原样，允许宿主按需重试。
fn format_host_error_for_retry_policy(error: String) -> String {
    let trimmed = error.trim();
    if trimmed.is_empty() {
        return "E-Hentai 检索未命中，任务已停止 / task cancelled by user".to_string();
    }
    let lower = trimmed.to_ascii_lowercase();
    let is_deterministic = lower.contains("task cancelled by user")
        || trimmed.contains("任务已停止")
        || is_cookie_expired_error(trimmed)
        || lower.contains("no gallery found in search results")
        || trimmed.contains("搜索结果为空")
        || lower.contains("minimum match threshold")
        || trimmed.contains("未找到符合最低匹配标准的结果")
        || lower.contains("no matching gallery found")
        || trimmed.contains("未找到匹配的赞助图包画廊")
        || lower.contains("gallery not found by gid")
        || trimmed.contains("未找到画廊")
        || lower.contains("missing e-hentai auth data")
        || lower.contains("invalid e-hentai auth data")
        || trimmed.contains("缺少 E-Hentai 登录凭据")
        || lower.contains("temporarily banned")
        || trimmed.contains("临时封禁")
        || lower.contains("missing tankoubon target id")
        || trimmed.contains("未找到成员档案");
    if is_deterministic {
        ensure_non_retryable_host_error(trimmed.to_string())
    } else {
        trimmed.to_string()
    }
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
        Ok(value) => value,
        Err(err) => return set_error_and_zero(format!("invalid plugin input: {err}")),
    };
    set_tls_cert_cache_enabled(param_bool_or(&input.params, "enable_tls_cache", true));

    let payload = if input.action.trim() == "resolve_cover" {
        resolve_cover_action(&input)
    } else if input.action.trim() == "resolve_metadata"
        && normalize_target_type(&input.target_type, &input.params) == "source"
    {
        resolve_source_metadata(&input)
    } else {
        build_result_payload(input)
    };
    clear_http_keep_alive_pool();
    let result = match serde_json::to_vec(&payload) {
        Ok(bytes) => bytes,
        Err(err) => return set_error_and_zero(format!("failed to encode result: {err}")),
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

fn resolve_cover_action(input: &PluginInput) -> Value {
    let asset_id = input.extra_params.get("asset_id").and_then(Value::as_i64).unwrap_or(0);
    if asset_id <= 0 {
        return json!({"success": false, "error": "missing asset_id in extraParams"});
    }

    let target_id = if input.target_id.trim().is_empty() {
        param_string(&input.params, "__target_id")
    } else {
        input.target_id.trim().to_string()
    };

    let gallery_url = match extract_remote_id_from_source_id(&target_id) {
        Some(v) if !v.is_empty() => v,
        _ => return json!({"success": false, "error": format!("invalid sourceId: {target_id}")}),
    };
    let gallery = match parse_oneshot_gallery(&gallery_url) {
        Some(g) => g,
        None => return json!({"success": false, "error": format!("cannot parse gallery url: {gallery_url}")}),
    };

    HostBridge::progress(10, "加载登录态...");
    let login_cookies = match load_eh_auth() {
        Ok(auth) => build_eh_login_cookies(&auth),
        Err(error) => return json!({"success": false, "error": error}),
    };

    HostBridge::progress(30, "获取封面 URL...");
    let gdata = match fetch_gallery_gdata(&gallery.gid, &gallery.token) {
        Ok(v) => v,
        Err(error) => return json!({"success": false, "error": error}),
    };
    let thumb = gdata.get("thumb").and_then(value_to_string).unwrap_or_default();
    let cover = normalize_cover_url(&thumb, "https://e-hentai.org/");
    if cover.trim().is_empty() {
        return json!({"success": false, "error": "no cover URL found"});
    }

    HostBridge::progress(60, "下载封面...");
    let ext = if cover.to_ascii_lowercase().ends_with(".png") { "png" }
        else if cover.to_ascii_lowercase().ends_with(".gif") { "gif" }
        else if cover.to_ascii_lowercase().ends_with(".webp") { "webp" }
        else { "jpg" };
    let guest_path = format!("/plugin/ehentai_cover_{}_{}.{ext}", gallery.gid, gallery.token);

    let resp_body = match download_cover_bytes_with_fallback(&cover, &login_cookies) {
        Ok(v) => v,
        Err(e) => return json!({"success": false, "error": format!("cover download failed: {e}")}),
    };
    if let Err(e) = fs::write(&guest_path, &resp_body) {
        return json!({"success": false, "error": format!("cover write failed: {e}")});
    }

    HostBridge::progress(90, "安装封面...");
    match HostBridge::call("asset.install_into", json!({
        "asset_id": asset_id,
        "guest_path": guest_path,
    })) {
        Ok(_) => {
            HostBridge::progress(100, "封面安装完成");
            json!({"success": true})
        }
        Err(e) => json!({"success": false, "error": format!("asset.install_into failed: {e}")}),
    }
}

fn resolve_source_metadata(input: &PluginInput) -> Value {
    HostBridge::progress(5, "解析 sourceId...");
    let settings = settings_from_params(&input.params);
    let target_id = if input.target_id.trim().is_empty() {
        param_string(&input.params, "__target_id")
    } else {
        input.target_id.trim().to_string()
    };

    let gallery_url = match extract_remote_id_from_source_id(&target_id) {
        Some(v) if !v.is_empty() => v,
        _ => return json!({ "success": false, "error": format!("invalid sourceId: {target_id}") }),
    };
    let gallery = match parse_oneshot_gallery(&gallery_url) {
        Some(g) => g,
        None => return json!({ "success": false, "error": format!("cannot parse gallery url: {gallery_url}") }),
    };

    HostBridge::progress(20, "加载登录态...");
    let login_cookies = match load_eh_auth() {
        Ok(auth) => build_eh_login_cookies(&auth),
        Err(error) => return json!({ "success": false, "error": error }),
    };

    HostBridge::progress(40, "获取画廊元数据...");
    let gdata = match fetch_gallery_gdata(&gallery.gid, &gallery.token) {
        Ok(v) => v,
        Err(error) => return json!({ "success": false, "error": error }),
    };

    let title = gdata.get("title").and_then(value_to_string).unwrap_or_default();
    let title_jpn = gdata.get("title_jpn").and_then(value_to_string).unwrap_or_default();
    let category = gdata.get("category").and_then(value_to_string).unwrap_or_default();
    let uploader = gdata.get("uploader").and_then(value_to_string).unwrap_or_default();
    let posted = gdata.get("posted").and_then(value_to_string).unwrap_or_default();
    let filecount = gdata.get("filecount").and_then(value_to_string).unwrap_or("0".to_string());
    let thumb = gdata.get("thumb").and_then(value_to_string).unwrap_or_default();
    let filesize = gdata.get("filesize").and_then(value_to_string).unwrap_or_default();
    let rating = gdata
        .get("rating")
        .and_then(value_to_string)
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(0.0);

    let mut tags: Vec<String> = gdata
        .get("tags")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(value_to_string).filter(|v| !v.trim().is_empty()).collect())
        .unwrap_or_default();
    if !category.is_empty() {
        tags.push(format!("category:{}", category.to_ascii_lowercase()));
    }
    if !uploader.is_empty() {
        tags.push(format!("uploader:{}", uploader));
    }
    if rating > 0.0 {
        tags.push(format!("star:{:.2}", rating));
    }

    let mut description = String::new();
    let display_title_raw = if settings.jpntitle && !title_jpn.is_empty() {
        title_jpn.as_str()
    } else {
        title.as_str()
    };
    let display_title = if display_title_raw.trim().is_empty() {
        "Untitled".to_string()
    } else {
        html_unescape(display_title_raw.trim())
    };
    if !title_jpn.is_empty() && title_jpn != title {
        description.push_str(&html_unescape(&title_jpn));
    }
    if !category.is_empty() {
        if !description.is_empty() { description.push('\n'); }
        description.push_str(&format!("Category: {}", category));
    }
    if !uploader.is_empty() {
        if !description.is_empty() { description.push('\n'); }
        description.push_str(&format!("Uploader: {}", uploader));
    }
    if !posted.is_empty() {
        if !description.is_empty() { description.push('\n'); }
        description.push_str(&format!("Posted: {}", posted));
    }
    if !filecount.is_empty() && filecount != "0" {
        if !description.is_empty() { description.push('\n'); }
        description.push_str(&format!("Pages: {}", filecount));
    }
    if !filesize.is_empty() {
        if !description.is_empty() { description.push('\n'); }
        description.push_str(&format!("Size: {}", filesize));
    }
    if rating > 0.0 {
        if !description.is_empty() { description.push('\n'); }
        description.push_str(&format!("Rating: {:.2}", rating));
    }

    let cover = normalize_cover_url(&thumb, "https://e-hentai.org/");
    let cover_asset_id = resolve_cover_asset(&cover, &gallery.gid, &login_cookies);

    HostBridge::progress(70, "枚举页面...");
    let domain = if settings.enablepanda { "https://exhentai.org" } else { "https://e-hentai.org" };
    let gallery_page_url = format!("{domain}/g/{}/{}", gallery.gid, gallery.token);
    let page_count = filecount.parse::<u64>().unwrap_or(0);
    let children = match fetch_gallery_html_showpages(&gallery_page_url, &gallery.gid, &login_cookies) {
        Ok(showpages) => {
            let count = if showpages.is_empty() { page_count } else { showpages.len() as u64 };
            let mut arr = Vec::with_capacity(count as usize);
            for n in 1..=count {
                let path = format!("{}/{}/{n}", gallery.gid, gallery.token);
                arr.push(json!({
                    "entity_type": "page",
                    "entity_id": format!("source:ehentaisource:{}#page:{n}", gallery_url),
                    "title": "",
                    "sort_order": n,
                    "path": path,
                    "media_type": "image",
                }));
            }
            arr
        }
        Err(error) => {
            HostBridge::log(2, &format!("ehentai showpage fetch failed, fallback to filecount: {error}"));
            let mut arr = Vec::with_capacity(page_count as usize);
            for n in 1..=page_count {
                let path = format!("{}/{}/{n}", gallery.gid, gallery.token);
                arr.push(json!({
                    "entity_type": "page",
                    "entity_id": format!("source:ehentaisource:{}#page:{n}", gallery_url),
                    "title": "",
                    "sort_order": n,
                    "path": path,
                    "media_type": "image",
                }));
            }
            arr
        }
    };

    HostBridge::progress(100, "元数据获取完成");
    let mut data = json!({
        "title": display_title,
        "description": description,
        "cover": cover,
        "tags": tags,
        "children": children,
    });
    if let Some(release_at) = epoch_seconds_to_utc_timestamp(posted.trim()) {
        data["release_at"] = json!(release_at);
    }
    let updated_at = current_utc_timestamp();
    if !updated_at.is_empty() {
        data["updated_at"] = json!(updated_at);
    }
    if cover_asset_id > 0 {
        data["cover_asset_id"] = json!(cover_asset_id);
    }
    json!({
        "success": true,
        "data": data,
    })
}

fn build_cover_candidate_urls(raw: &str, has_ex_auth: bool) -> Vec<String> {
    let primary = normalize_cover_url(raw, "https://e-hentai.org/");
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

fn download_cover_bytes_with_fallback(
    cover_url: &str,
    cookies: &[LoginCookie],
) -> Result<Vec<u8>, String> {
    let has_ex_auth = cookies.iter().any(|c| {
        c.name == "igneous"
            && !c.value.trim().is_empty()
            && !c.value.trim().eq_ignore_ascii_case("mystery")
    });
    let urls = build_cover_candidate_urls(cover_url, has_ex_auth);
    if urls.is_empty() {
        return Err("empty cover URL".to_string());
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
        match http_request_bytes_follow_redirects("GET", &url, None, Some(referer), cookies, &headers) {
            Ok(resp) if (200..300).contains(&resp.status) && !resp.body.is_empty() => {
                return Ok(resp.body);
            }
            Ok(resp) => {
                last_err = format!("HTTP {} from {url}", resp.status);
            }
            Err(e) => {
                last_err = format!("fetch {url} failed: {e}");
            }
        }
    }
    Err(last_err)
}

fn resolve_cover_asset(cover_url: &str, gallery_id: &str, cookies: &[LoginCookie]) -> i64 {
    if cover_url.trim().is_empty() {
        return 0;
    }

    let cache_key = format!("ehentai_cover_{gallery_id}");
    if let Ok(Some(cached)) = HostBridge::task_kv_get(&cache_key) {
        if let Some(id) = cached.as_i64() {
            if id > 0 {
                return id;
            }
        }
    }

    let ext = if cover_url.to_ascii_lowercase().ends_with(".png") { "png" }
        else if cover_url.to_ascii_lowercase().ends_with(".gif") { "gif" }
        else if cover_url.to_ascii_lowercase().ends_with(".webp") { "webp" }
        else { "jpg" };
    let content_type = match ext {
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        _ => "image/jpeg",
    };
    let guest_path = format!("/plugin/ehentai_cover_{gallery_id}.{ext}");
    let original_filename = format!("cover_{gallery_id}.{ext}");

    let resp_body = match download_cover_bytes_with_fallback(cover_url, cookies) {
        Ok(v) => v,
        Err(e) => {
            HostBridge::log(2, &format!("ehentai cover download failed for {gallery_id}: {e}"));
            return 0;
        }
    };
    if let Err(e) = fs::write(&guest_path, &resp_body) {
        HostBridge::log(2, &format!("ehentai cover write failed for {gallery_id}: {e}"));
        return 0;
    }
    match HostBridge::install_asset(&guest_path, &original_filename, content_type) {
        Ok(asset_id) => {
            let _ = HostBridge::task_kv_set(&cache_key, json!(asset_id));
            asset_id
        }
        Err(e) => {
            HostBridge::log(2, &format!("ehentai cover install failed for {gallery_id}: {e}"));
            0
        }
    }
}

fn extract_remote_id_from_source_id(source_id: &str) -> Option<String> {
    let normalized = source_id.trim();
    let prefix = "source:ehentaisource:";
    let rest = normalized.strip_prefix(prefix)?;
    if rest.is_empty() { return None; }
    Some(rest.to_string())
}

fn fetch_gallery_gdata(gid: &str, token: &str) -> Result<Value, String> {
    let gid_value = gid.parse::<i64>().map_err(|_| "invalid gid".to_string())?;
    let body = json!({
        "method": "gdata",
        "gidlist": [[gid_value, token]],
        "namespace": 1,
    })
    .to_string();
    let auth = load_eh_auth()?;
    let cookies = build_eh_login_cookies(&auth);
    let response = HostBridge::http_fetch("POST", EH_API_URL, Some(body), &cookies, &[("Content-Type", "application/json".to_string())])?;
    if !is_http_success(&response) {
        return Err(format!("gdata 接口请求失败 (HTTP {}) / gdata API HTTP {}", response.status, response.status));
    }
    let parsed: Value = serde_json::from_str(&response.text).map_err(|e| e.to_string())?;
    if let Some(error) = parsed.get("error").and_then(value_to_string) {
        if !error.trim().is_empty() { return Err(error); }
    }
    let metadata = parsed
        .get("gmetadata")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .cloned()
        .ok_or_else(|| "gdata 接口未返回画廊元数据 / No gmetadata returned".to_string())?;

    if let Some(error) = metadata.get("error").and_then(value_to_string) {
        if !error.trim().is_empty() {
            return Err(format!("gdata 接口返回错误 / gdata error: {error}"));
        }
    }

    Ok(metadata)
}

fn fetch_gallery_html_showpages(
    gallery_page_url: &str,
    gid: &str,
    cookies: &[LoginCookie],
) -> Result<Vec<String>, String> {
    let response = HostBridge::http_fetch("GET", gallery_page_url, None, cookies, &[])?;
    if !is_http_success(&response) {
        return Err(format!("画廊页面请求失败 (HTTP {}) / Gallery page HTTP {}", response.status, response.status));
    }
    let domain = Url::parse(gallery_page_url)
        .ok()
        .and_then(|u| {
            let host = u.host_str()?;
            if u.scheme().is_empty() { None } else { Some(format!("{}://{}", u.scheme(), host)) }
        })
        .unwrap_or_else(|| "https://e-hentai.org".to_string());
    Ok(parse_image_page_links(&response.text, gid, &domain))
}

static RE_SHOWPAGE_LINK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"href=["']([^"']*/s/[0-9a-fA-F]+/(\d+)-\d+/?)["']"#).unwrap()
});

fn parse_image_page_links(html: &str, gid: &str, domain: &str) -> Vec<String> {
    let mut urls = Vec::new();
    let mut seen = HashSet::new();
    for caps in RE_SHOWPAGE_LINK.captures_iter(html) {
        if caps.get(2).map(|m| m.as_str()) != Some(gid) {
            continue;
        }
        let raw = caps.get(1).unwrap().as_str();
        let url = if raw.starts_with("http://") || raw.starts_with("https://") {
            raw.to_string()
        } else if raw.starts_with('/') {
            format!("{domain}{raw}")
        } else {
            format!("{domain}/{raw}")
        }
        ;
        if seen.insert(url.clone()) {
            urls.push(url);
        }
    }
    urls
}

fn plugin_info_json() -> Value {
    json!({
        "name": "E-Hentai",
        "type": "metadata",
        "namespace": "ehentai",
        "source_id_regex": "^source:ehentaisource:.*$",
        "pre": ["ehlogin"],
        "author": "Difegue and others, Gemini, 沐沐沐白",
        "version": "2.6.3",
        "description": "搜索 E-Hentai 匹配画册元数据与标签（支持封面哈希识图、内容相似度上传识图与多级智能标题匹配） / Searches E-Hentai with cover hash, content visual similarity, and smart title lookup.",
        "parameters": [
            {"name": "lang", "type": "string", "desc": "【强制搜索语言 / Forced search language】限制搜索语言，如 chinese、english（具有最高优先级）"},
            {"name": "smart_lang_match", "type": "bool", "desc": "【按原标题匹配语言 / Match language by title】根据标题中的汉化/英文/DL 等关键字，优先选择对应语言版本的画廊"},
            {"name": "keep_local_title", "type": "bool", "desc": "【保留本地压缩包原名 / Keep archive filename】开启后不覆盖本地原标题，仅抓取标签、画师、评分等元数据"},
            {"name": "usethumbs", "type": "bool", "desc": "【哈希识图 / Fetch using cover SHA-1 hash first】优先使用封面 SHA-1 哈希精确搜图，未命中时按顺序进入下一级检索"},
            {"name": "usesimilarity", "type": "bool", "default_value": false, "desc": "【内容相似度识图 / Content visual similarity search】哈希识图 未命中/未开启 时，对封面使用相似图接口匹配画廊封面及全部内页；结果沿用标题相似度权重排序，未命中自动回退标题搜索"},
            {"name": "search_gid", "type": "bool", "desc": "【从标题提取 GID 搜索 / Search using gID from title】自动识别压缩包标题中的 [123456] 形式画廊 ID 进行精准搜索"},
            {"name": "enablepanda", "type": "bool", "desc": "【启用里站 ExHentai / Use ExHentai】使用里站线路检索（需配合登录态）"},
            {"name": "jpntitle", "type": "bool", "default_value": false, "desc": "【优先使用日文原名 / Japanese Title】开启：候选列表与覆盖标题使用日文原名；关闭：使用英文/罗马音标题"},
            {"name": "additionaltags", "type": "bool", "desc": "【附加元数据 / Fetch additional tags】额外拉取上传者等元数据标签"},
            {"name": "fetch_uploader_comment", "type": "bool", "default_value": false, "desc": "【拉取上传者评论摘要 / Fetch uploader comment as summary】抓取画廊中上传者发表的说明评论，写入档案摘要"},
            {"name": "expunged", "type": "bool", "desc": "【搜索下架画廊 / Search expunged galleries】开启后若普通画廊未找到高置信结果，将补充检索下架画廊"},
            {"name": "enable_tls_cache", "type": "bool", "default_value": true, "desc": "【启用 TLS 证书校验缓存 / Enable TLS cert cache】默认开启；缓存已通过校验的站点证书指纹 6 小时，跳过重复证书链验签以加快连接速度，异常时自动回退完整校验"},
            {"name": "debug", "type": "bool", "default_value": false, "desc": "【调试日志 / Debug mode】开启后打印本子原名、检索解析摘要、查询语句与识图上传等详细调试参数；关闭时仅输出是否有高置信结果等简要信息"},
        ],
        "oneshot_arg": "E-H Gallery URL (输入画廊完整链接，直接将该本子元数据精准绑定到当前画册)",
        "cooldown": 4,
        "permissions": [
            "net=e-hentai.org",
            "net=exhentai.org",
            "net=api.e-hentai.org",
            "net=upld.e-hentai.org",
            "net=ehgt.org",
            "net=s.exhentai.org",
            "metadata.read_input",
            "archive.get_metadata",
            "tankoubon.list_archives",
            "ui.select",
            "archive.export_cover_for_search",
            "tcp.connect",
            "log.write",
            "progress.report",
            "task_kv.read",
            "task_kv.write",
            "asset.install_from_file"
        ],
        "icon": "https://e-hentai.org/favicon.ico",
        "update_url": "https://git.copur.xyz/copur/lanlup/raw/branch/master/Metadata/EHentai.ts",
        "runtime": if cfg!(all(target_arch = "wasm32", target_os = "wasi")) { "wasmedge" } else { "wamr" },
        "abi_version": 1
    })
}

fn build_result_payload(input: PluginInput) -> Value {
    let _ = &input.plugin_type;
    let settings = settings_from_params(&input.params);
    let target_type = normalize_target_type(&input.target_type, &input.params);
    let target_id = if input.target_id.trim().is_empty() {
        param_string(&input.params, "__target_id")
    } else {
        input.target_id.trim().to_string()
    };

    HostBridge::progress(5, "初始化元数据搜索...");
    let auth = match load_eh_auth() {
        Ok(v) => v,
        Err(error) => {
            return json!({ "success": false, "error": format_host_error_for_retry_policy(error) })
        }
    };
    let login_cookies = build_eh_login_cookies(&auth);

    if is_collection_target_type(&target_type) {
        match process_collection(&input.metadata, &target_id, &settings, &login_cookies) {
            Ok(data) => {
                HostBridge::progress(100, "元数据获取完成");
                json!({ "success": true, "data": data })
            }
            Err(error) => {
                json!({ "success": false, "error": format_host_error_for_retry_policy(error) })
            }
        }
    } else {
        match process_archive(&input, &target_id, &settings, &login_cookies) {
            Ok(data) => {
                HostBridge::progress(100, "元数据获取完成");
                json!({ "success": true, "data": data })
            }
            Err(error) => {
                json!({ "success": false, "error": format_host_error_for_retry_policy(error) })
            }
        }
    }
}

fn load_eh_auth() -> Result<EhAuthData, String> {
    let Some(value) = HostBridge::task_kv_get(AUTH_DATA_KEY)? else {
        return Err("缺少 E-Hentai 登录凭据，请确保已启用 ehlogin 前置插件 / Missing E-Hentai auth data in task KV. Ensure ehlogin ran as a pre hook.".to_string());
    };
    serde_json::from_value(value).map_err(|e| format!("E-Hentai 登录凭据格式无效 / Invalid E-Hentai auth data in task KV: {e}"))
}

fn build_eh_login_cookies(auth: &EhAuthData) -> Vec<LoginCookie> {
    let member_id = auth.ipb_member_id.trim();
    let pass_hash = auth.ipb_pass_hash.trim();

    let mut cookies = Vec::new();
    for domain in ["e-hentai.org", "exhentai.org"] {
        cookies.push(LoginCookie {
            name: "nw".to_string(),
            value: "1".to_string(),
            domain: domain.to_string(),
            path: "/".to_string(),
        });
        if !member_id.is_empty() && !pass_hash.is_empty() {
            cookies.push(LoginCookie {
                name: "ipb_member_id".to_string(),
                value: member_id.to_string(),
                domain: domain.to_string(),
                path: "/".to_string(),
            });
            cookies.push(LoginCookie {
                name: "ipb_pass_hash".to_string(),
                value: pass_hash.to_string(),
                domain: domain.to_string(),
                path: "/".to_string(),
            });
        }
        if !auth.star.trim().is_empty() {
            cookies.push(LoginCookie {
                name: "star".to_string(),
                value: auth.star.trim().to_string(),
                domain: domain.to_string(),
                path: "/".to_string(),
            });
        }
        if !auth.igneous.trim().is_empty() {
            cookies.push(LoginCookie {
                name: "igneous".to_string(),
                value: auth.igneous.trim().to_string(),
                domain: domain.to_string(),
                path: "/".to_string(),
            });
        }
    }
    cookies
}

fn process_archive(
    input: &PluginInput,
    target_id: &str,
    settings: &Settings,
    login_cookies: &[LoginCookie],
) -> Result<Value, String> {
    HostBridge::progress(10, "准备搜索参数...");
    let orig_title = metadata_title(&input.metadata);
    let lookup = LookupContext {
        archive_id: target_id.trim().to_string(),
        archive_title: orig_title.clone(),
        existing_tags: metadata_tags_csv(&input.metadata),
        thumbnail_hash: metadata_thumbnail_hash(&input.metadata),
        login_cookies: login_cookies.to_vec(),
        oneshot_param: input.oneshot_param.trim().to_string(),
        debug: settings.debug,
    };

    HostBridge::progress(20, "开始搜索 E-Hentai...");
    let payload = get_tags(&lookup, settings)?;

    let mut next = metadata_object_clone(&input.metadata);
    if settings.keep_local_title {
        next.remove("title");
    } else {
        let title = if payload.title.trim().is_empty() {
            orig_title
        } else {
            payload.title
        };
        next.insert("title".to_string(), Value::String(title));
    }
    next.insert("tags".to_string(), tags_array_from_csv(&payload.tags_csv));
    if !payload.release_at.trim().is_empty() {
        next.insert(
            "release_at".to_string(),
            Value::String(payload.release_at.trim().to_string()),
        );
    }
    if !payload.updated_at.trim().is_empty() {
        next.insert(
            "updated_at".to_string(),
            Value::String(payload.updated_at.trim().to_string()),
        );
    }
    if !payload.description.trim().is_empty() {
        next.insert(
            "description".to_string(),
            Value::String(payload.description.trim().to_string()),
        );
    }
    next.insert("children".to_string(), Value::Array(Vec::new()));
    next.remove("archive");
    next.remove("archive_id");
    Ok(Value::Object(next))
}

fn process_collection(
    root_metadata: &Value,
    tankoubon_id: &str,
    settings: &Settings,
    login_cookies: &[LoginCookie],
) -> Result<Value, String> {
    if tankoubon_id.trim().is_empty() {
        return Err("缺少合集目标 ID / Missing tankoubon target id".to_string());
    }

    let archive_ids = HostBridge::list_tankoubon_archives(tankoubon_id)?
        .into_iter()
        .filter(|value| !value.trim().is_empty())
        .collect::<Vec<_>>();
    if archive_ids.is_empty() {
        return Err(format!(
            "合集 {} 中未找到成员档案 / No member archives found in collection {}",
            tankoubon_id, tankoubon_id
        ));
    }

    let mut patches = Vec::<Value>::with_capacity(archive_ids.len());

    for (index, archive_id) in archive_ids.iter().enumerate() {
        let percent = (10 + (((index + 1) * 80) / archive_ids.len())) as i32;
        HostBridge::progress(
            percent.clamp(10, 95),
            &format!("处理合集成员 {}/{}", index + 1, archive_ids.len()),
        );

        let archive_metadata = HostBridge::get_archive_metadata(archive_id)?;
        let orig_title = metadata_title(&archive_metadata);
        let lookup = LookupContext {
            archive_id: archive_id.clone(),
            archive_title: orig_title.clone(),
            existing_tags: metadata_tags_csv(&archive_metadata),
            thumbnail_hash: metadata_thumbnail_hash(&archive_metadata),
            login_cookies: login_cookies.to_vec(),
            oneshot_param: String::new(),
            debug: settings.debug,
        };

        let payload = get_tags(&lookup, settings)?;
        let mut patch = json!({
            "type": 0,
            "description": if !payload.description.trim().is_empty() { payload.description.clone() } else { metadata_description(&archive_metadata) },
            "tags": tags_array_from_csv(&payload.tags_csv),
            "release_at": if payload.release_at.trim().is_empty() { Value::Null } else { Value::String(payload.release_at.clone()) },
            "updated_at": if payload.updated_at.trim().is_empty() { Value::Null } else { Value::String(payload.updated_at.clone()) },
            "assets": metadata_assets_array(&archive_metadata),
            "volume_no": (index + 1) as i64,
            "entity_id": archive_id,
            "locator": {
                "entity_type": "archive",
                "entity_id": archive_id,
                "volume_no": (index + 1) as i64,
            }
        });
        if !settings.keep_local_title {
            let title = if payload.title.trim().is_empty() {
                orig_title
            } else {
                payload.title
            };
            patch["title"] = Value::String(title);
        }
        patches.push(patch);
    }

    let mut next = metadata_object_clone(root_metadata);
    next.insert("children".to_string(), Value::Array(patches));
    next.remove("archive");
    next.remove("archive_id");
    Ok(Value::Object(next))
}

fn get_tags(lookup: &LookupContext, settings: &Settings) -> Result<SearchPayload, String> {
    let domain = if settings.enablepanda {
        "https://exhentai.org"
    } else {
        "https://e-hentai.org"
    };

    debug_log(
        lookup.debug,
        "getTags:context",
        json!({
            "archiveId": lookup.archive_id,
            "domain": domain,
            "title": truncate_for_log(&lookup.archive_title, 200),
            "thumbhash": abbreviate_value(&lookup.thumbnail_hash, 8),
            "cookie_count": lookup.login_cookies.len(),
        }),
    );

    let mut gallery = parse_oneshot_gallery(&lookup.oneshot_param).inspect(|gallery| {
        debug_log(
            lookup.debug,
            "getTags:use_oneshot",
            json!({
                "gID": gallery.gid,
                "gToken": abbreviate_value(&gallery.token, 6),
            }),
        );
    });

    if gallery.is_none() {
        gallery = Some(lookup_gallery(lookup, settings, domain)?);
    }

    let gallery = gallery.ok_or_else(|| "未找到匹配的 E-Hentai 画廊 / No matching EH Gallery Found!".to_string())?;
    debug_log(
        lookup.debug,
        "getTags:lookup_success",
        json!({
            "gID": gallery.gid,
            "gToken": abbreviate_value(&gallery.token, 6),
        }),
    );
    let mut payload = get_tags_from_eh(&gallery.gid, &gallery.token, settings, &lookup.login_cookies)?;
    if !payload.tags_csv.trim().is_empty() {
        payload.tags_csv.push_str(&format!(
            ", source:https://exhentai.org/g/{}/{}, source:https://e-hentai.org/g/{}/{}",
            gallery.gid, gallery.token, gallery.gid, gallery.token
        ));
    }
    Ok(payload)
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

fn lookup_gallery(
    lookup: &LookupContext,
    settings: &Settings,
    domain: &str,
) -> Result<GalleryMatch, String> {
    let archive_title_nfc: String = lookup.archive_title.nfc().collect();
    let mut lookup_clean;
    let lookup = if lookup.archive_title == archive_title_nfc {
        lookup
    } else {
        lookup_clean = lookup.clone();
        lookup_clean.archive_title = archive_title_nfc;
        &lookup_clean
    };
    let context = preprocess_title(&lookup.archive_title);
    let expected_lang = detect_title_expected_lang(&lookup.archive_title);
    if lookup.debug {
        HostBridge::log(
            1,
            &format!(
                "[E-Hentai] 开始检索 archive={} title={} (社团={} 画师={} 主标题={})",
                lookup.archive_id, lookup.archive_title, context.group, context.artist, context.main_title
            ),
        );
    }

    // 1. 优先以图搜本：严格按 哈希识图 > 内容相似度识图 > GID / 标题搜索 顺序短路执行
    //    - 批量模式（ui.select 自动取 default_index=0）下，谁先命中就直接取最优结果写入，避免多余上传与检索
    //    - 交互模式下，点击弹窗「放弃/取消」直接终止任务；点击底部切换选项卡才进入下一阶段
    if (settings.usethumbs || settings.usesimilarity) && !lookup.archive_id.trim().is_empty() {
        match HostBridge::export_cover_for_search(&lookup.archive_id) {
            Ok(cover) => {
                let _ = (&cover.archive_id, &cover.entry_name, &cover.upload_sha1);
                let mut skip_to_title = false;

                // 1a. 哈希识图（零上传流量，秒查）
                if settings.usethumbs && !cover.original_sha1.trim().is_empty() {
                    HostBridge::progress(15, "正在进行哈希识图...");
                    let mut url = format!(
                        "{}?f_shash={}&fs_similar=on&fs_covers=on",
                        domain, cover.original_sha1.trim()
                    );
                    if settings.expunged {
                        url.push_str("&fs_exp=on");
                    }
                    match ehentai_parse(
                        &url,
                        &lookup.login_cookies,
                        &context,
                        &lookup.archive_title,
                        settings,
                        SearchStage::HashLookup,
                    ) {
                        Ok(found) => return Ok(found),
                        Err(e) if e == "FALLBACK_TO_SIMILARITY" => {
                            // 用户在哈希识图候选池底部点击了「继续以内容相似度识图」
                        }
                        Err(e) if e == "FALLBACK_TO_TITLE" => {
                            // 未开启相似度识图，用户在哈希识图候选池底部点击了「继续以标题搜索」
                            skip_to_title = true;
                        }
                        Err(err) if is_user_select_cancelled(&err) => {
                            // 用户主动点击「放弃/取消」或弹窗超时，直接终止任务
                            return Err(err);
                        }
                        Err(err) => {
                            if err.contains("Temporarily banned") || is_cookie_expired_error(&err) {
                                return Err(err);
                            }
                            if err.contains("连接失败") || err.contains("os error") {
                                HostBridge::log(2, &format!("封面哈希识图请求异常，继续后续检索: {err}"));
                            }
                            debug_log(
                                lookup.debug,
                                "lookup:hash_miss",
                                json!({ "sha1": cover.original_sha1, "reason": err }),
                            );
                        }
                    }
                }

                // 1b. 内容相似度识图（上传封面至 image_lookup.php，不限封面，匹配 E 站画廊封面与全部内页）
                if settings.usesimilarity && !skip_to_title {
                    HostBridge::progress(25, "正在上传封面进行内容相似度识图...");
                    match fetch_candidates_by_similarity_upload(
                        &cover,
                        &lookup.archive_id,
                        domain,
                        &lookup.login_cookies,
                        settings,
                        lookup.debug,
                    ) {
                        Ok(mut sim_candidates) if !sim_candidates.is_empty() => {
                            match process_and_select_candidates(
                                &mut sim_candidates,
                                &lookup.login_cookies,
                                &context,
                                &lookup.archive_title,
                                settings,
                                SearchStage::SimilarityLookup,
                            ) {
                                Ok(found) => return Ok(found),
                                Err(e) if e == "FALLBACK_TO_TITLE" => {
                                    // 用户在内容相似度候选池底部点击了「继续以标题搜索」，自动进入标题搜索
                                }
                                Err(err) if is_user_select_cancelled(&err) => {
                                    // 用户主动点击「放弃/取消」或弹窗超时，直接终止任务
                                    return Err(err);
                                }
                                Err(err) => {
                                    HostBridge::log(2, &format!("内容相似度候选确认异常，自动回退标题搜索: {err}"));
                                }
                            }
                        }
                        Ok(_) => {
                            HostBridge::log(1, "内容相似度识图未命中候选，自动回退至标题搜索");
                            debug_log(
                                lookup.debug,
                                "lookup:similarity_empty",
                                json!({ "upload_path": cover.upload_path, "original_path": cover.original_path }),
                            );
                        }
                        Err(err) => {
                            if err.contains("Temporarily banned") || is_cookie_expired_error(&err) {
                                return Err(err);
                            }
                            HostBridge::log(2, &format!("内容相似度识图失败，自动回退标题搜索: {err}"));
                        }
                    }
                }
            }
            Err(err) => {
                HostBridge::log(2, &format!("导出封面失败，跳过识图并回退标题搜索: {err}"));
            }
        }
    }

    // 2. 从标题提取 GID 搜索 (根据控制面板开关 settings.search_gid 决定是否启用；仅识别 5~10 位纯数字 [GID] / 【GID】)
    let mut effective_lookup_holder: Option<LookupContext> = None;
    let mut effective_ctx_holder: Option<TitleSearchContext> = None;
    if settings.search_gid {
        if let Some(gid) = extract_bracket_gid(&lookup.archive_title) {
            let url = format!("{}?advsearch=1&f_sh=on&f_search=gid:{}", domain, gid);
            match ehentai_parse(
                &url,
                &lookup.login_cookies,
                &context,
                &lookup.archive_title,
                settings,
                SearchStage::TitleLookup,
            ) {
                Ok(found) => return Ok(found),
                Err(err)
                    if is_user_select_cancelled(&err)
                        || err.contains("Temporarily banned")
                        || is_cookie_expired_error(&err) =>
                {
                    return Err(err);
                }
                Err(_) => {}
            }

            let title_without_gid = lookup
                .archive_title
                .replace(&format!("[{gid}]"), "")
                .replace(&format!("【{gid}】"), "");
            let stripped_ctx = preprocess_title(&title_without_gid);
            let has_other_content = !stripped_ctx.artist.is_empty()
                || !stripped_ctx.group.is_empty()
                || stripped_ctx.has_real_work
                || title_without_gid.trim().chars().count() >= 2;

            if !has_other_content {
                if lookup.debug {
                    HostBridge::log(
                        2,
                        &format!(
                            "[E-Hentai] 检索失败（按 GID [{gid}] 未找到画廊且无其他有效标题词） archive={} title={}",
                            lookup.archive_id, lookup.archive_title
                        ),
                    );
                } else {
                    HostBridge::log(2, &format!("[E-Hentai] 暂无高置信匹配结果（未找到 GID [{gid}] 对应画廊）"));
                }
                return Err(format!("按 GID [{gid}] 未找到画廊且缺少其他搜索条件 / Gallery not found by GID [{gid}] and no other search criteria available"));
            }
            let mut next_lookup = lookup.clone();
            next_lookup.archive_title = title_without_gid;
            effective_lookup_holder = Some(next_lookup);
            effective_ctx_holder = Some(stripped_ctx);
        }
    }

    let lookup = effective_lookup_holder.as_ref().unwrap_or(lookup);
    let context = effective_ctx_holder.as_ref().unwrap_or(&context);

    // 3. 标题搜索（分级 Fallback 机制）
    let primary_term = if context.core.chars().count() >= 2 {
        context.core.clone()
    } else {
        lookup.archive_title.replace(['"', '\'', '“', '”', '‘', '’'], " ")
    };

    search_eh_with_fallback(
        &primary_term,
        context,
        lookup,
        settings,
        domain,
        expected_lang,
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

fn tokenize_eh_terms(query: &str) -> Vec<String> {
    let mut terms = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;

    for c in query.chars() {
        if c == '"' {
            in_quotes = !in_quotes;
            current.push(c);
        } else if c.is_whitespace() && !in_quotes {
            if !current.is_empty() {
                terms.push(std::mem::take(&mut current));
            }
        } else {
            current.push(c);
        }
    }

    if !current.is_empty() {
        terms.push(current);
    }
    terms
}

fn is_eh_short_or_nonindexable(word: &str) -> bool {
    if word.starts_with('"') || word.contains(':') {
        return false;
    }
    if word.len() < 3 {
        return true;
    }
    // 单字符 Unicode 罗马数字/带圈数字不单独作为 E 站搜索词
    let mut chars = word.chars();
    if let (Some(c), None) = (chars.next(), chars.next()) {
        if is_unicode_roman_char(c) || is_circled_num_char(c) {
            return true;
        }
    }
    matches!(
        word.to_ascii_lowercase().as_str(),
        "the" | "and" | "for" | "small" | "big" | "huge" | "gigantic"
    )
}

/// 严格遵循 EHWiki: Gallery Searching 短词/非索引词自动合并规则：
/// 1. 后面紧跟非限定普通词 → 向后合并为引号短语（如 `a dick in a box` -> `"a dick" "in a box"`）；
/// 2. 尾部残留短词且前面有非限定普通词 → 向前合并为引号短语（如 `novel ai` -> `"novel ai"`）；
/// 3. 连续全是多个短词 → 合并为 1 个引号短语（如 `ex on the ox` -> `"ex on the ox"`）；
/// 4. 仅剩单个孤立短词（或夹在限定词之间，如 `9s artist:a 2b`）→ 丢弃以避免 E 站强转 `tag:9s$` 并报错告警。
fn merge_eh_unqualified_run(run: &[String], out: &mut Vec<String>, fallback_shorts: &mut Vec<String>) {
    if run.is_empty() {
        return;
    }
    if run.iter().all(|w| is_eh_short_or_nonindexable(w)) {
        if run.len() >= 2 {
            out.push(format!("\"{}\"", run.join(" ")));
        } else {
            fallback_shorts.push(run[0].clone());
        }
        return;
    }

    let mut groups: Vec<Vec<String>> = Vec::new();
    let mut pending_shorts: Vec<String> = Vec::new();

    for word in run {
        if is_eh_short_or_nonindexable(word) {
            pending_shorts.push(word.clone());
        } else {
            let mut g = std::mem::take(&mut pending_shorts);
            g.push(word.clone());
            groups.push(g);
        }
    }

    // 规则 2：尾部残留短词向前合并到前一个非限定普通词组
    if !pending_shorts.is_empty() {
        if let Some(last) = groups.last_mut() {
            last.extend(pending_shorts);
        } else if pending_shorts.len() >= 2 {
            groups.push(pending_shorts);
        } else {
            fallback_shorts.extend(pending_shorts);
        }
    }

    for g in groups {
        if g.len() == 1 {
            out.push(g[0].clone());
        } else {
            out.push(format!("\"{}\"", g.join(" ")));
        }
    }
}

fn build_safe_eh_query(terms: &[String]) -> String {
    let mut raw_positives = Vec::new();
    let mut exclusions = Vec::new();

    for term in terms {
        for part in tokenize_eh_terms(term.trim()) {
            if part.is_empty() {
                continue;
            }
            if part.starts_with('-') {
                if exclusions.len() < 10 {
                    exclusions.push(part);
                }
            } else {
                raw_positives.push(part);
            }
        }
    }

    // 将非限定且未加引号的连续词段按 EHWiki 短词合并规则处理，带引号或命名空间限定词作为天然边界保留
    let mut valid_inclusions = Vec::new();
    let mut short_fallback_inclusions = Vec::new();
    let mut unqual_run: Vec<String> = Vec::new();

    for part in raw_positives {
        if part.starts_with('"') || part.contains(':') {
            merge_eh_unqualified_run(&unqual_run, &mut valid_inclusions, &mut short_fallback_inclusions);
            unqual_run.clear();
            valid_inclusions.push(part);
        } else {
            unqual_run.push(part);
        }
    }
    merge_eh_unqualified_run(&unqual_run, &mut valid_inclusions, &mut short_fallback_inclusions);

    valid_inclusions.truncate(5);
    short_fallback_inclusions.truncate(5);

    let inclusions = if valid_inclusions.is_empty() {
        short_fallback_inclusions
    } else {
        valid_inclusions
    };

    let mut output = String::new();
    for part in inclusions.into_iter().chain(exclusions.into_iter()) {
        let extra = if output.is_empty() { 0 } else { 1 };
        let part_len = part.chars().count();
        if !output.is_empty() && output.chars().count() + extra + part_len > 200 {
            break;
        }

        if output.is_empty() && part_len > 200 {
            let stripped = part.trim_matches('"');
            let truncated = stripped.chars().take(200).collect::<String>();
            output.push_str(&truncated);
            break;
        }

        if !output.is_empty() {
            output.push(' ');
        }
        output.push_str(&part);
    }

    output
}

// 仅从当前标题解析画师名，不混入已有标签或社团名
fn resolve_search_artist(_existing_tags: &str, context: &TitleSearchContext) -> Option<String> {
    for part in split_artist_values(&context.artist) {
        let trimmed = part.trim();
        if !trimmed.is_empty() && trimmed.is_ascii() {
            return Some(trimmed.to_string());
        }
    }
    None
}

#[derive(Debug, Clone)]
struct EhTierQueries {
    is_sponsored: bool,
    tier1_queries: Vec<String>,
    tier1_group_fallback_queries: Vec<String>,
    tier2_queries: Vec<String>,
    tier2_group_fallback_queries: Vec<String>,
    tier2_shard_queries: Vec<String>,
    tier3_queries: Vec<String>,
    sponsored_fallback_queries: Vec<String>,
    group_tier1_queries: Vec<String>,
    group_tier2_queries: Vec<String>,
    group_tier3_queries: Vec<String>,
    tier4_queries: Vec<String>,
    has_anchor_title: bool,
}

fn clean_for_eh_query(s: &str) -> String {
    s.replace(
        &['"', '\'', '“', '”', '‘', '’', '「', '」', '【', '】', '（', '）', '(', ')', '-', '_', '～', '~', '—', '·', '・', '、', '。', '！', '？', '!', '?', '︱', '｜', '|', '♡', '♥', '★', '☆', '♪', '+', '&'][..],
        " ",
    )
    .split_whitespace()
    .collect::<Vec<_>>()
    .join(" ")
}

fn build_eh_tier_queries(target_ctx: &TitleSearchContext) -> EhTierQueries {
    let platforms = &target_ctx.platforms;
    let eh_date = target_ctx
        .date_marker
        .as_deref()
        .map(format_date_for_eh_search)
        .unwrap_or_default();

    // 检索前先剥离存在多写法的卷号/集数（如 Ⅲ/III、①），让所有不同写法分卷进入候选池再按 Ⅲ==III 精排
    let search_main_title = strip_variant_volume_for_search(&target_ctx.main_title);
    let primary_work = if !search_main_title.is_empty() {
        clean_for_eh_query(&search_main_title)
    } else {
        clean_for_eh_query(&extract_pure_work_title(&target_ctx.core))
    };

    // 与 preprocess_title 保持一致的实质作品名判断口径
    let has_real_work = target_ctx.has_real_work && !primary_work.is_empty();

    // 仅使用当前标题解析出的作者与社团构造查询，不混入 Lanlu 已有标签
    let mut search_authors = Vec::new();
    if let Some(artist_from_title) = resolve_search_artist("", target_ctx) {
        let cleaned = clean_for_eh_query(&artist_from_title);
        if !cleaned.is_empty() {
            search_authors.push(cleaned);
        }
    }
    for part in split_artist_values(&target_ctx.artist) {
        let cleaned = clean_for_eh_query(&part);
        if !cleaned.is_empty() && !search_authors.contains(&cleaned) {
            search_authors.push(cleaned);
        }
    }

    let cleaned_group = clean_for_eh_query(&target_ctx.group);

    // 单方括号 [ASCIIName] 歧义标记：无嵌套社团时，首选搜 artist:"Name"，仅在作者 0 命中时按需补查全域 "Name" / group:"Name"
    let is_ambiguous_single_ascii_author = cleaned_group.is_empty()
        && search_authors.len() == 1
        && search_authors[0].is_ascii();

    let valid_tokens: Vec<&str> = primary_work
        .split_whitespace()
        .map(|w| w.trim_matches(|c: char| matches!(c, '-' | '_' | '～' | '~' | '—' | '·' | '・' | ',' | '"' | '\'')))
        .filter(|k| {
            let lower = k.to_ascii_lowercase();
            let trimmed = lower.trim();
            !trimmed.is_empty()
                && !trimmed.chars().all(|c| c.is_ascii_digit())
                && !is_version_only(trimmed)
                && !looks_like_date_marker(trimmed)
                && !is_generic_platform_term(trimmed)
        })
        .collect();

    let mut cjk_lens = Vec::new();
    let mut western_lens = Vec::new();
    for k in valid_tokens.iter() {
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

    let has_author = !search_authors.is_empty() || !cleaned_group.is_empty();
    let format_non_ascii_or_tag = |name: &str, ns: &str| -> String {
        if name.is_ascii() {
            format!("{ns}:\"{name}\"")
        } else if name.contains(' ') {
            format!("\"{name}\"")
        } else {
            name.to_string()
        }
    };

    let mut tier1_queries = Vec::new();
    let mut tier1_group_fallback_queries = Vec::new();
    let mut tier2_queries = Vec::new();
    let mut tier2_group_fallback_queries = Vec::new();
    let mut tier2_shard_queries = Vec::new();
    let mut tier3_queries = Vec::new();
    let mut sponsored_fallback_queries = Vec::new();
    let mut group_tier1_queries = Vec::new();
    let mut group_tier2_queries = Vec::new();
    let mut group_tier3_queries = Vec::new();
    let mut tier4_queries = Vec::new();

    let main_keywords = search_main_title
        .split(|c: char| c.is_whitespace() || matches!(c, '-' | '_' | '～' | '~' | '、' | '，' | '。' | '·' | '・' | '／' | '/' | '︱' | '｜' | '|' | '「' | '」' | '『' | '』'))
        .filter(|token| token.chars().count() >= 2 && !looks_like_date_marker(token) && !is_generic_platform_term(token))
        .map(str::to_string)
        .collect::<Vec<_>>();

    if target_ctx.is_platform_bracket_pack {
        let plat = &target_ctx.platform_bracket_name;
        let clean_core = clean_for_eh_query(&target_ctx.core);
        if !clean_core.is_empty() {
            let q1 = format!("{} {}", plat, clean_core);
            let safe_q1 = build_safe_eh_query(&[q1]);
            if !safe_q1.is_empty() {
                tier1_queries.push(safe_q1);
            }
        }
        let clean_main = clean_for_eh_query(&search_main_title);
        if !clean_main.is_empty() && clean_main != clean_core {
            let q2 = format!("{} {}", plat, clean_main);
            let safe_q2 = build_safe_eh_query(&[q2]);
            if !safe_q2.is_empty() && !tier1_queries.contains(&safe_q2) {
                tier1_queries.push(safe_q2);
            }
        }
        if !clean_core.is_empty() {
            let safe_q3 = build_safe_eh_query(&[clean_core]);
            if !safe_q3.is_empty() && !tier1_queries.contains(&safe_q3) {
                tier2_queries.push(safe_q3);
            }
        }
    } else if has_author {
        if has_real_work {
            let slices: Vec<String> = select_ordered_longest_slices(&search_main_title, 4)
                .into_iter()
                .map(|s| clean_for_eh_query(&s))
                .filter(|s| !s.is_empty())
                .collect();
            let quoted_slices: Vec<String> = slices
                .iter()
                .map(|s| {
                    if s.contains(' ') && !s.starts_with('"') {
                        format!("\"{}\"", s.trim_matches('"'))
                    } else {
                        s.clone()
                    }
                })
                .collect();
            let sliced_query_title = quoted_slices.join(" ");
            let primary_word_count = primary_work.split_whitespace().count();
            let vol_phrases = extract_volume_phrase_queries(&search_main_title);

            // 同时存在画师与社团时：主链路（tier1/2/3）先专注画师，社团归入 group_tier1/2/3 兜底；
            // 若仅有社团无画师，社团直接作为主链路执行。
            let has_artist = !search_authors.is_empty();
            let push_tier1_for_creator = |creator_q: &str, out: &mut Vec<String>| {
                if slices.len() > 1 && !sliced_query_title.is_empty() {
                    let q = format!("{} {}", creator_q, sliced_query_title);
                    if !out.contains(&q) {
                        out.push(q);
                    }
                }
                if primary_work.contains(' ') && !primary_work.starts_with('"') {
                    let q = format!("{} \"{}\"", creator_q, primary_work);
                    if !out.contains(&q) {
                        out.push(q);
                    }
                    for vp in &vol_phrases {
                        let vq = format!("{} {}", creator_q, vp);
                        if !out.contains(&vq) {
                            out.push(vq);
                        }
                    }
                    if primary_word_count <= 4 {
                        let q2 = format!("{} {}", creator_q, primary_work);
                        if !out.contains(&q2) {
                            out.push(q2);
                        }
                    }
                } else {
                    let q = format!("{} {}", creator_q, primary_work);
                    if !out.contains(&q) {
                        out.push(q);
                    }
                }
            };

            for author in &search_authors {
                let author_q = format_non_ascii_or_tag(author, "artist");
                push_tier1_for_creator(&author_q, &mut tier1_queries);
            }
            if !cleaned_group.is_empty() {
                let group_q = format_non_ascii_or_tag(&cleaned_group, "group");
                if has_artist {
                    push_tier1_for_creator(&group_q, &mut group_tier1_queries);
                } else {
                    push_tier1_for_creator(&group_q, &mut tier1_queries);
                }
            }

            if is_ambiguous_single_ascii_author {
                let single = &search_authors[0];
                let fb_author_q = if single.len() >= 3 {
                    format!("\"{}\"", single)
                } else {
                    format!("group:\"{}\"", single)
                };
                let work_part = if primary_work.contains(' ') && !primary_work.starts_with('"') {
                    format!("\"{}\"", primary_work)
                } else {
                    primary_work.clone()
                };
                tier1_group_fallback_queries.push(format!("{} {}", fb_author_q, work_part));
            }

            // Tier 2: 主标题优先 + 最长关键词前 50%
            if !main_keywords.is_empty() {
                let take_count = ((main_keywords.len() as f64) * 0.5).ceil() as usize;
                let take_count = take_count.max(1).min(main_keywords.len());
                let has_sub_marker = search_main_title.contains('「')
                    || search_main_title.contains('『')
                    || search_main_title.contains('～')
                    || search_main_title.contains('~')
                    || search_main_title.contains('-');

                let mut truncated_kws = if has_sub_marker && main_keywords.len() >= 2 {
                    let mut selected = vec![main_keywords[0].clone()];
                    if take_count > 1 {
                        let mut rest: Vec<String> = main_keywords[1..].to_vec();
                        rest.sort_by(|a, b| b.chars().count().cmp(&a.chars().count()));
                        selected.extend(rest.into_iter().take(take_count - 1));
                    }
                    selected
                } else {
                    let mut sorted_kws = main_keywords.clone();
                    sorted_kws.sort_by(|a, b| b.chars().count().cmp(&a.chars().count()));
                    sorted_kws[..take_count].to_vec()
                };
                truncated_kws.sort_by_key(|kw| main_keywords.iter().position(|k| k == kw).unwrap_or(0));
                let truncated_title = clean_for_eh_query(&truncated_kws.join(" "));

                if !truncated_title.is_empty() {
                    let vol_suffix = vol_phrases.first().cloned().unwrap_or_default();
                    let push_tier2_for_creator = |creator_q: &str, out: &mut Vec<String>| {
                        if !vol_suffix.is_empty() {
                            let vq = format!("{} {} {}", creator_q, truncated_title, vol_suffix);
                            if !out.contains(&vq) {
                                out.push(vq);
                            }
                        }
                        let q = format!("{} {}", creator_q, truncated_title);
                        if !out.contains(&q) {
                            out.push(q);
                        }
                    };
                    for author in &search_authors {
                        let author_q = format_non_ascii_or_tag(author, "artist");
                        push_tier2_for_creator(&author_q, &mut tier2_queries);
                    }
                    if !cleaned_group.is_empty() {
                        let group_q = format_non_ascii_or_tag(&cleaned_group, "group");
                        if has_artist {
                            push_tier2_for_creator(&group_q, &mut group_tier2_queries);
                        } else {
                            push_tier2_for_creator(&group_q, &mut tier2_queries);
                        }
                    }
                    if is_ambiguous_single_ascii_author {
                        let single = &search_authors[0];
                        let fb_author_q = if single.len() >= 3 {
                            format!("\"{}\"", single)
                        } else {
                            format!("group:\"{}\"", single)
                        };
                        tier2_group_fallback_queries.push(format!("{} {}", fb_author_q, truncated_title));
                    }
                }
            }

            // Tier 2 补充特征分片保底 (Top 1~2 shards, 均已保证 >= 3 字节；先画师后社团兜底)
            let shards = generate_title_shards(&primary_work);
            for (shard_idx, shard) in shards.iter().take(2).enumerate() {
                if shard.trim().is_empty() || is_stopword_or_version_slice(shard) {
                    continue;
                }
                for author in &search_authors {
                    let author_q = format_non_ascii_or_tag(author, "artist");
                    let q = format!("{} {}", author_q, shard);
                    if !tier2_queries.contains(&q) {
                        tier2_queries.push(q.clone());
                    }
                    if !tier2_shard_queries.contains(&q) {
                        tier2_shard_queries.push(q);
                    }
                }
                if !cleaned_group.is_empty() && (!has_artist || shard_idx == 0) {
                    let group_q = format_non_ascii_or_tag(&cleaned_group, "group");
                    let q = format!("{} {}", group_q, shard);
                    if has_artist {
                        if !group_tier2_queries.contains(&q) {
                            group_tier2_queries.push(q);
                        }
                    } else {
                        if !tier2_queries.contains(&q) {
                            tier2_queries.push(q.clone());
                        }
                        if !tier2_shard_queries.contains(&q) {
                            tier2_shard_queries.push(q);
                        }
                    }
                }
            }

            // Tier 3：作者 + 原作(parody)（社团归入 group_tier3 兜底）
            if !target_ctx.post_title_parens.is_empty() {
                for parody in &target_ctx.post_title_parens {
                    let trimmed_parody = clean_for_eh_query(parody);
                    if trimmed_parody.is_empty() {
                        continue;
                    }
                    let parody_q = if trimmed_parody.contains(' ') {
                        format!("\"{}\"", trimmed_parody)
                    } else {
                        trimmed_parody
                    };
                    for author in &search_authors {
                        let author_q = format_non_ascii_or_tag(author, "artist");
                        let q = format!("{} {}", author_q, parody_q);
                        if !tier3_queries.contains(&q) {
                            tier3_queries.push(q);
                        }
                    }
                    if !cleaned_group.is_empty() {
                        let group_q = format_non_ascii_or_tag(&cleaned_group, "group");
                        let q = format!("{} {}", group_q, parody_q);
                        if has_artist {
                            if !group_tier3_queries.contains(&q) {
                                group_tier3_queries.push(q);
                            }
                        } else if !tier3_queries.contains(&q) {
                            tier3_queries.push(q);
                        }
                    }
                }
            }

            // 带副标题的赞助图包（如 [ミモネル] Fanbox 2026.05.07 blue archive only）：
            // 补充「作者 + 平台 + 年份」「作者 + 平台」查询，在脱离作者的 Tier 4 之前执行
            if !platforms.is_empty() {
                let creators: Vec<(String, bool)> = if has_artist {
                    search_authors.iter().map(|a| (a.clone(), true)).collect()
                } else if !cleaned_group.is_empty() {
                    vec![(cleaned_group.clone(), false)]
                } else {
                    Vec::new()
                };
                for (creator, _) in &creators {
                    let plain_c = if creator.contains(' ') { format!("\"{creator}\"") } else { creator.clone() };
                    for plat in platforms {
                        let plat_lower = plat.to_ascii_lowercase();
                        if !eh_date.is_empty() {
                            let q1 = format!("{plain_c} {plat_lower} {eh_date}");
                            if !sponsored_fallback_queries.contains(&q1) {
                                sponsored_fallback_queries.push(q1);
                            }
                        }
                        let q2 = format!("{plain_c} {plat_lower}");
                        if !sponsored_fallback_queries.contains(&q2) {
                            sponsored_fallback_queries.push(q2);
                        }
                    }
                }
            }

            // Tier 4：脱离作者的纯标题兜底
            if has_anchor_title {
                tier4_queries.push(format!("title:\"{}\"", primary_work));
                if primary_work.split_whitespace().count() <= 5 {
                    tier4_queries.push(primary_work.clone());
                }
            }
        } else {
            // --- 赞助图包分支（无独立作品名） ---
            let mut sponsor_creators: Vec<(String, bool)> = search_authors
                .iter()
                .map(|a| (a.clone(), true))
                .collect();
            if sponsor_creators.is_empty() && !cleaned_group.is_empty() {
                sponsor_creators.push((cleaned_group.clone(), false));
            }

            // Tier 1: 作者 + 平台 + 年份/日期
            if !platforms.is_empty() && !eh_date.is_empty() {
                for (creator, is_art) in &sponsor_creators {
                    let ns = if *is_art { "artist" } else { "group" };
                    for plat in platforms {
                        let plat_lower = plat.to_ascii_lowercase();
                        if creator.is_ascii() {
                            tier1_queries.push(format!("{ns}:\"{creator}\" {plat_lower} {eh_date}"));
                        }
                        let plain_c = if creator.contains(' ') { format!("\"{creator}\"") } else { creator.clone() };
                        tier1_queries.push(format!("{plain_c} {plat_lower} {eh_date}"));
                    }
                }
            }

            // Tier 2: 作者 + 平台（跨年全召回）
            if !platforms.is_empty() {
                for (creator, is_art) in &sponsor_creators {
                    let ns = if *is_art { "artist" } else { "group" };
                    for plat in platforms {
                        let plat_lower = plat.to_ascii_lowercase();
                        if creator.is_ascii() {
                            tier2_queries.push(format!("{ns}:\"{creator}\" {plat_lower}"));
                        }
                        let plain_c = if creator.contains(' ') { format!("\"{creator}\"") } else { creator.clone() };
                        tier2_queries.push(format!("{plain_c} {plat_lower}"));
                    }
                    if platforms.len() >= 2 {
                        let plain_c = if creator.contains(' ') { format!("\"{creator}\"") } else { creator.clone() };
                        tier2_queries.push(format!("{plain_c} patreon fanbox"));
                    }
                }
            }

            // Tier 3: 作者 + 年份/日期
            if !eh_date.is_empty() {
                for (creator, is_art) in &sponsor_creators {
                    let ns = if *is_art { "artist" } else { "group" };
                    if creator.is_ascii() {
                        tier3_queries.push(format!("{ns}:\"{creator}\" {eh_date}"));
                    }
                    let plain_c = if creator.contains(' ') { format!("\"{creator}\"") } else { creator.clone() };
                    tier3_queries.push(format!("{plain_c} {eh_date}"));
                }
            }

            // Tier 4: 仅在未指定任何具体平台时，才兜底搜泛用 fanbox / patreon
            if platforms.is_empty() {
                for (creator, _) in &sponsor_creators {
                    let plain_c = if creator.contains(' ') { format!("\"{creator}\"") } else { creator.clone() };
                    tier4_queries.push(format!("{plain_c} fanbox"));
                    tier4_queries.push(format!("{plain_c} patreon"));
                }
            }
        }
    } else if has_anchor_title {
        let slices = select_ordered_longest_slices(&search_main_title, 5);
        if slices.len() > 1 {
            let quoted_slices: Vec<String> = slices
                .iter()
                .map(|s| {
                    if s.contains(' ') && !s.starts_with('"') {
                        format!("\"{}\"", s.trim_matches('"'))
                    } else {
                        s.clone()
                    }
                })
                .collect();
            tier1_queries.push(quoted_slices.join(" "));
        }
        if primary_work.contains(' ') && !primary_work.starts_with('"') {
            tier1_queries.push(format!("\"{}\"", primary_work));
        }
        tier1_queries.push(format!("title:\"{}\"", primary_work));
        if primary_work.split_whitespace().count() <= 5 {
            tier1_queries.push(primary_work.clone());
        }
    }

    let is_sponsored = target_ctx.is_platform_bracket_pack || !target_ctx.has_real_work;
    EhTierQueries {
        is_sponsored,
        tier1_queries,
        tier1_group_fallback_queries,
        tier2_queries,
        tier2_group_fallback_queries,
        tier2_shard_queries,
        tier3_queries,
        sponsored_fallback_queries,
        group_tier1_queries,
        group_tier2_queries,
        group_tier3_queries,
        tier4_queries,
        has_anchor_title,
    }
}

fn search_eh_with_fallback(
    _query_title: &str,
    context: &TitleSearchContext,
    lookup: &LookupContext,
    settings: &Settings,
    domain: &str,
    _expected_lang: ExpectedLang,
) -> Result<GalleryMatch, String> {
    let build_tier_queries = build_eh_tier_queries;

    let mut last_err = "E-Hentai 搜索结果为空，未找到匹配画廊 / No gallery found in search results".to_string();
    let mut tried_queries = BTreeSet::new();
    let mut all_candidates = Vec::new();
    let mut seen_gids = HashSet::new();

    let execute_search_cycle = |
        target_ctx: &TitleSearchContext,
        tier_q: &EhTierQueries,
        cands: &mut Vec<EhGalleryCandidate>,
        seen: &mut HashSet<String>,
        tried: &mut BTreeSet<String>,
        err: &mut String,
    | -> bool {
        let mut confident_hit = eh_candidates_have_confident_match(cands, target_ctx, &lookup.archive_title, _expected_lang, settings);
        if confident_hit {
            return true;
        }

        let execute_tier = |
            queries: &[String],
            cands: &mut Vec<EhGalleryCandidate>,
            seen: &mut HashSet<String>,
            tried: &mut BTreeSet<String>,
            tried_exp: &mut BTreeSet<String>,
            err: &mut String,
            confident: &mut bool,
        | {
            for base_query in queries {
                if *confident || is_cookie_expired_error(err) || err.contains("Temporarily banned") {
                    break;
                }
                // 在线查询不再直接提交 language:... / 无修正 / 全彩 / 见本等限制词，
                // 让多语种与各版本全部召回，统一交由内存打分排序与下架属性补偿判定
                let safe_query = build_safe_eh_query(&[base_query.clone()]);
                if safe_query.trim().is_empty() || !tried.insert(safe_query.clone()) {
                    continue;
                }
                debug_log(lookup.debug, "search_eh:attempt", json!({ "query": safe_query }));

                let normal_url = format!(
                    "{}/?advsearch=1&f_sname=on&f_stags=on&f_sfu=on&f_sft=on&f_sfl=on&f_cats=0&f_search={}",
                    domain,
                    urlencoding::encode(safe_query.trim())
                );

                let mut new_cands = match fetch_candidates_from_url(&normal_url, &lookup.login_cookies) {
                    Ok(c) => c,
                    Err(e) => {
                        let fatal_net = e.contains("Temporarily banned")
                            || is_cookie_expired_error(&e)
                            || e.contains("os error 83")
                            || e.contains("os error 84")
                            || e.contains("os error 85");
                        *err = e;
                        if fatal_net {
                            break;
                        }
                        Vec::new()
                    }
                };

                let prev_len = cands.len();
                if !new_cands.is_empty() {
                    if let Err(api_err) = enrich_candidates_with_api_metadata(&mut new_cands, &lookup.login_cookies, settings) {
                        HostBridge::log(2, &format!("E-Hentai gdata 元数据补充失败 ({api_err})，暂用页面标题参与初筛"));
                    }
                    for mut c in new_cands {
                        if seen.insert(c.gid.clone()) {
                            c.refresh_prep();
                            cands.push(c);
                        }
                    }
                }

                if eh_candidates_have_confident_match(&cands[prev_len..], target_ctx, &lookup.archive_title, _expected_lang, settings) {
                    *confident = true;
                    break;
                }

                let should_supplement_expunged = settings.expunged
                    && has_work_match_with_attribute_mismatch(&cands[prev_len..], target_ctx, &lookup.archive_title, _expected_lang, settings);

                if should_supplement_expunged && tried_exp.insert(safe_query.clone()) {
                    let expunged_url = format!("{}&f_sh=on", normal_url);
                    match fetch_candidates_from_url(&expunged_url, &lookup.login_cookies) {
                        Ok(exp_cands) => {
                            let mut unvisited: Vec<EhGalleryCandidate> = exp_cands.into_iter().filter(|c| !seen.contains(&c.gid)).collect();
                            if !unvisited.is_empty() {
                                let exp_start = cands.len();
                                if let Err(api_err) = enrich_candidates_with_api_metadata(&mut unvisited, &lookup.login_cookies, settings) {
                                    HostBridge::log(2, &format!("E-Hentai 下架候选 gdata 补充失败 ({api_err})"));
                                }
                                for mut c in unvisited {
                                    if seen.insert(c.gid.clone()) {
                                        c.refresh_prep();
                                        cands.push(c);
                                    }
                                }
                                if eh_candidates_have_confident_match(&cands[exp_start..], target_ctx, &lookup.archive_title, _expected_lang, settings) {
                                    *confident = true;
                                    break;
                                }
                            }
                        }
                        Err(e) if is_cookie_expired_error(&e) || e.contains("Temporarily banned") => {
                            *err = e;
                            break;
                        }
                        Err(_) => {}
                    }
                }
            }
        };

        let mut tried_expunged = BTreeSet::new();

        if target_ctx.is_platform_bracket_pack {
            execute_tier(&tier_q.tier1_queries, cands, seen, tried, &mut tried_expunged, err, &mut confident_hit);
            if !confident_hit && !tier_q.tier2_queries.is_empty() {
                execute_tier(&tier_q.tier2_queries, cands, seen, tried, &mut tried_expunged, err, &mut confident_hit);
            }

            if !confident_hit && settings.expunged && !is_cookie_expired_error(err) && !err.contains("Temporarily banned") {
                let mut compact_pack_queries = Vec::new();
                if let Some(q1) = tier_q.tier1_queries.first() {
                    compact_pack_queries.push(q1.clone());
                }
                if let Some(q2) = tier_q.tier2_queries.first() {
                    compact_pack_queries.push(q2.clone());
                }

                for base_query in &compact_pack_queries {
                    let safe_query = build_safe_eh_query(&[base_query.clone()]);
                    if safe_query.trim().is_empty() || !tried_expunged.insert(safe_query.clone()) {
                        continue;
                    }
                    debug_log(lookup.debug, "search_eh:attempt_platform_bracket_expunged", json!({ "query": safe_query }));
                    let expunged_url = format!(
                        "{}/?advsearch=1&f_sname=on&f_stags=on&f_sfu=on&f_sft=on&f_sfl=on&f_cats=0&f_search={}&f_sh=on",
                        domain,
                        urlencoding::encode(safe_query.trim())
                    );
                    let mut new_cands = match fetch_candidates_from_url(&expunged_url, &lookup.login_cookies) {
                        Ok(c) => c,
                        Err(e) => { *err = e; Vec::new() }
                    };
                    if !new_cands.is_empty() {
                        let start = cands.len();
                        let _ = enrich_candidates_with_api_metadata(&mut new_cands, &lookup.login_cookies, settings);
                        for mut c in new_cands {
                            if seen.insert(c.gid.clone()) {
                                c.refresh_prep();
                                cands.push(c);
                            }
                        }
                        if eh_candidates_have_confident_match(&cands[start..], target_ctx, &lookup.archive_title, _expected_lang, settings) {
                            confident_hit = true;
                            break;
                        }
                    }
                }
            }

            if !confident_hit {
                cands.clear();
                seen.clear();
                return false;
            }
            return true;
        }

        let mut modifier_pruned = false;

        if tier_q.is_sponsored {
            execute_tier(&tier_q.tier1_queries, cands, seen, tried, &mut tried_expunged, err, &mut confident_hit);
            if !confident_hit {
                execute_tier(&tier_q.tier2_queries, cands, seen, tried, &mut tried_expunged, err, &mut confident_hit);
            }
            if !confident_hit {
                execute_tier(&tier_q.tier3_queries, cands, seen, tried, &mut tried_expunged, err, &mut confident_hit);
            }
            if !confident_hit {
                execute_tier(&tier_q.tier4_queries, cands, seen, tried, &mut tried_expunged, err, &mut confident_hit);
            }

            if settings.expunged && !confident_hit && !is_cookie_expired_error(err) && !err.contains("Temporarily banned") {
                let mut sponsored_exp_queries = Vec::new();
                if let Some(q) = tier_q.tier1_queries.first().or_else(|| tier_q.tier2_queries.first()) {
                    sponsored_exp_queries.push(q.clone());
                }
                for base_query in &sponsored_exp_queries {
                    let safe_query = build_safe_eh_query(&[base_query.clone()]);
                    if safe_query.trim().is_empty() || !tried_expunged.insert(safe_query.clone()) {
                        continue;
                    }
                    debug_log(lookup.debug, "search_eh:attempt_sponsored_expunged", json!({ "query": safe_query }));
                    let expunged_url = format!(
                        "{}/?advsearch=1&f_sname=on&f_stags=on&f_sfu=on&f_sft=on&f_sfl=on&f_cats=0&f_search={}&f_sh=on",
                        domain,
                        urlencoding::encode(safe_query.trim())
                    );
                    let mut new_cands = match fetch_candidates_from_url(&expunged_url, &lookup.login_cookies) {
                        Ok(c) => c,
                        Err(e) => { *err = e; Vec::new() }
                    };
                    if !new_cands.is_empty() {
                        let start = cands.len();
                        let _ = enrich_candidates_with_api_metadata(&mut new_cands, &lookup.login_cookies, settings);
                        for mut c in new_cands {
                            if seen.insert(c.gid.clone()) {
                                c.refresh_prep();
                                cands.push(c);
                            }
                        }
                        if eh_candidates_have_confident_match(&cands[start..], target_ctx, &lookup.archive_title, _expected_lang, settings) {
                            confident_hit = true;
                            break;
                        }
                    }
                }
            }
        } else {
            let mut attr_mismatch_tier_idx: Option<usize> = None;

            // Tier 1 (idx = 0) + 单方括号纯社团零结果按需补查
            execute_tier(&tier_q.tier1_queries, cands, seen, tried, &mut tried_expunged, err, &mut confident_hit);
            if !confident_hit
                && !tier_q.tier1_group_fallback_queries.is_empty()
                && !cands.iter().any(|c| candidate_matches_input_author(c, target_ctx))
            {
                execute_tier(&tier_q.tier1_group_fallback_queries, cands, seen, tried, &mut tried_expunged, err, &mut confident_hit);
            }
            if settings.expunged && attr_mismatch_tier_idx.is_none() && has_work_match_with_attribute_mismatch(cands, target_ctx, &lookup.archive_title, _expected_lang, settings) {
                attr_mismatch_tier_idx = Some(0);
            }

            // Tier 2 (idx = 1) - 核心词 50% 智能截断 + 单方括号按需补查
            if !confident_hit {
                execute_tier(&tier_q.tier2_queries, cands, seen, tried, &mut tried_expunged, err, &mut confident_hit);
                if !confident_hit
                    && !tier_q.tier2_group_fallback_queries.is_empty()
                    && !cands.iter().any(|c| candidate_matches_input_author(c, target_ctx))
                {
                    execute_tier(&tier_q.tier2_group_fallback_queries, cands, seen, tried, &mut tried_expunged, err, &mut confident_hit);
                }
                if settings.expunged && attr_mismatch_tier_idx.is_none() && has_work_match_with_attribute_mismatch(cands, target_ctx, &lookup.archive_title, _expected_lang, settings) {
                    attr_mismatch_tier_idx = Some(1);
                }
            }

            // 黄金临界熔断点 (Tier 2 结算)：
            // 若在 Tier 1/2 命中了同作品但所有候选均缺失明确要求的属性（无字/无修正/全彩/AI），
            // 先确保对 Tier 2 核心查询也执行一次下架补查（防止 Tier 1 去重后漏掉 Tier 2 短词才能命中的下架版），再熔断跳过 Tier 3/4
            if !confident_hit
                && has_work_match_with_attribute_mismatch(cands, target_ctx, &lookup.archive_title, _expected_lang, settings)
            {
                if settings.expunged {
                    for base_query in tier_q.tier2_queries.iter().take(2) {
                        if confident_hit {
                            break;
                        }
                        let safe_query = build_safe_eh_query(&[base_query.clone()]);
                        if safe_query.trim().is_empty() || !tried_expunged.insert(safe_query.clone()) {
                            continue;
                        }
                        debug_log(lookup.debug, "search_eh:attempt_tier2_attr_expunged", json!({ "query": safe_query }));
                        let expunged_url = format!(
                            "{}/?advsearch=1&f_sname=on&f_stags=on&f_sfu=on&f_sft=on&f_sfl=on&f_cats=0&f_search={}&f_sh=on",
                            domain,
                            urlencoding::encode(safe_query.trim())
                        );
                        let mut new_cands = match fetch_candidates_from_url(&expunged_url, &lookup.login_cookies) {
                            Ok(c) => c,
                            Err(e) => { *err = e; Vec::new() }
                        };
                        if !new_cands.is_empty() {
                            let start = cands.len();
                            let _ = enrich_candidates_with_api_metadata(&mut new_cands, &lookup.login_cookies, settings);
                            for mut c in new_cands {
                                if seen.insert(c.gid.clone()) {
                                    c.refresh_prep();
                                    cands.push(c);
                                }
                            }
                            if eh_candidates_have_confident_match(&cands[start..], target_ctx, &lookup.archive_title, _expected_lang, settings) {
                                confident_hit = true;
                                break;
                            }
                        }
                    }
                }
                if !confident_hit {
                    modifier_pruned = true;
                }
            }

            // Tier 3 (idx = 2) - 画师 + 圆括号原作 (Parody) + 带副标题赞助图包兜底
            if !modifier_pruned && !confident_hit {
                execute_tier(&tier_q.tier3_queries, cands, seen, tried, &mut tried_expunged, err, &mut confident_hit);
                if !confident_hit && !tier_q.sponsored_fallback_queries.is_empty() {
                    execute_tier(&tier_q.sponsored_fallback_queries, cands, seen, tried, &mut tried_expunged, err, &mut confident_hit);
                }
                if settings.expunged && attr_mismatch_tier_idx.is_none() && has_work_match_with_attribute_mismatch(cands, target_ctx, &lookup.archive_title, _expected_lang, settings) {
                    attr_mismatch_tier_idx = Some(2);
                }
            }

            // 社团兜底链路（严格在画师 Tier 1→2→3 全部未达高置信后才执行，避免无 group 标签画廊被社团查询干扰）
            if !modifier_pruned && !confident_hit {
                if !tier_q.group_tier1_queries.is_empty() {
                    execute_tier(&tier_q.group_tier1_queries, cands, seen, tried, &mut tried_expunged, err, &mut confident_hit);
                }
                if !confident_hit && !tier_q.group_tier2_queries.is_empty() {
                    execute_tier(&tier_q.group_tier2_queries, cands, seen, tried, &mut tried_expunged, err, &mut confident_hit);
                }
                if !confident_hit && !tier_q.group_tier3_queries.is_empty() {
                    execute_tier(&tier_q.group_tier3_queries, cands, seen, tried, &mut tried_expunged, err, &mut confident_hit);
                }
            }

            // Tier 4 (idx = 3) - 脱离作者的纯标题兜底
            if !modifier_pruned && tier_q.has_anchor_title && !confident_hit {
                execute_tier(&tier_q.tier4_queries, cands, seen, tried, &mut tried_expunged, err, &mut confident_hit);
                if settings.expunged && attr_mismatch_tier_idx.is_none() && has_work_match_with_attribute_mismatch(cands, target_ctx, &lookup.archive_title, _expected_lang, settings) {
                    attr_mismatch_tier_idx = Some(3);
                }
            }

            // 第二轮：精简高价值下架补查（最多精选 4 条核心查询：Tier1 / Tier2 / Top1分片 / Tier3原作或赞助，防止下架本漏检）
            if !modifier_pruned && settings.expunged && !confident_hit && !is_cookie_expired_error(err) && !err.contains("Temporarily banned") {
                let should_run_tier = |idx: usize| attr_mismatch_tier_idx.map_or(true, |m| idx < m);
                let mut compact_exp_queries: Vec<String> = Vec::new();
                let any_author_hit = cands.iter().any(|c| candidate_matches_input_author(c, target_ctx));

                if should_run_tier(0) {
                    if let Some(q1) = tier_q.tier1_queries.first() {
                        compact_exp_queries.push(q1.clone());
                    }
                    if !any_author_hit {
                        if let Some(fb1) = tier_q.tier1_group_fallback_queries.first() {
                            if !compact_exp_queries.contains(fb1) {
                                compact_exp_queries.push(fb1.clone());
                            }
                        }
                    }
                }
                if should_run_tier(1) {
                    if let Some(q2) = tier_q.tier2_queries.first() {
                        if !compact_exp_queries.contains(q2) {
                            compact_exp_queries.push(q2.clone());
                        }
                    }
                    if let Some(qs) = tier_q.tier2_shard_queries.first() {
                        if !compact_exp_queries.contains(qs) {
                            compact_exp_queries.push(qs.clone());
                        }
                    }
                }
                if should_run_tier(2) {
                    if let Some(q3) = tier_q.tier3_queries.first().or_else(|| tier_q.sponsored_fallback_queries.first()) {
                        if !compact_exp_queries.contains(q3) {
                            compact_exp_queries.push(q3.clone());
                        }
                    }
                }
                if compact_exp_queries.is_empty() && tier_q.has_anchor_title && should_run_tier(3) {
                    if let Some(q4) = tier_q.tier4_queries.first() {
                        compact_exp_queries.push(q4.clone());
                    }
                }
                compact_exp_queries.truncate(4);

                for base_query in &compact_exp_queries {
                    if confident_hit {
                        break;
                    }
                    let safe_query = build_safe_eh_query(&[base_query.clone()]);
                    if safe_query.trim().is_empty() || !tried_expunged.insert(safe_query.clone()) {
                        continue;
                    }
                    debug_log(lookup.debug, "search_eh:attempt_expunged_fallback", json!({ "query": safe_query }));
                    let expunged_url = format!(
                        "{}/?advsearch=1&f_sname=on&f_stags=on&f_sfu=on&f_sft=on&f_sfl=on&f_cats=0&f_search={}&f_sh=on",
                        domain,
                        urlencoding::encode(safe_query.trim())
                    );
                    let mut new_cands = match fetch_candidates_from_url(&expunged_url, &lookup.login_cookies) {
                        Ok(c) => c,
                        Err(e) => { *err = e; Vec::new() }
                    };
                    if !new_cands.is_empty() {
                        let start = cands.len();
                        let _ = enrich_candidates_with_api_metadata(&mut new_cands, &lookup.login_cookies, settings);
                        for mut c in new_cands {
                            if seen.insert(c.gid.clone()) {
                                c.refresh_prep();
                                cands.push(c);
                            }
                        }
                        if eh_candidates_have_confident_match(&cands[start..], target_ctx, &lookup.archive_title, _expected_lang, settings) {
                            confident_hit = true;
                            break;
                        }
                    }
                }
            }
        }

        confident_hit
    };

    let primary_tier_q = build_tier_queries(context);
    let primary_confident = execute_search_cycle(
        context,
        &primary_tier_q,
        &mut all_candidates,
        &mut seen_gids,
        &mut tried_queries,
        &mut last_err,
    );

    if !primary_confident {
        if is_cookie_expired_error(&last_err) || last_err.contains("Temporarily banned") {
            return Err(last_err);
        }
        if context.is_platform_bracket_pack {
            if has_member_auth_cookies(&lookup.login_cookies) {
                if let Some(cookie_err) = probe_cookie_expiry_after_empty_search(domain, &lookup.login_cookies) {
                    HostBridge::log(2, &format!("[E-Hentai] {cookie_err}"));
                    return Err(cookie_err);
                }
            }
            if lookup.debug {
                HostBridge::log(
                    2,
                    &format!(
                        "[E-Hentai] 检索失败（未找到高置信赞助图包画廊） archive={} title={} (详情: {})",
                        lookup.archive_id, lookup.archive_title, last_err
                    ),
                );
            } else {
                HostBridge::log(2, "[E-Hentai] 暂无高置信匹配结果（赞助图包未命中）");
            }
            return Err(if !last_err.is_empty() {
                last_err
            } else {
                format!(
                    "未找到匹配的赞助图包画廊 [{}] / No matching gallery found for sponsored pack [{}]",
                    lookup.archive_title, lookup.archive_title
                )
            });
        }
        if let Some(ref sec_title) = context.secondary_title {
            let sec_context = build_secondary_context(context, sec_title);
            let sec_tier_q = build_tier_queries(&sec_context);
            execute_search_cycle(
                &sec_context,
                &sec_tier_q,
                &mut all_candidates,
                &mut seen_gids,
                &mut tried_queries,
                &mut last_err,
            );
        }
    }
    if all_candidates.is_empty() {
        if is_cookie_expired_error(&last_err) || last_err.contains("Temporarily banned") {
            return Err(last_err);
        }
        if has_member_auth_cookies(&lookup.login_cookies) {
            if let Some(cookie_err) = probe_cookie_expiry_after_empty_search(domain, &lookup.login_cookies) {
                HostBridge::log(2, &format!("[E-Hentai] {cookie_err}"));
                return Err(cookie_err);
            }
        }
        if lookup.debug {
            HostBridge::log(
                2,
                &format!(
                    "[E-Hentai] 检索失败（在线搜索召回 0 条候选） archive={} title={} (详情: {})",
                    lookup.archive_id, lookup.archive_title, last_err
                ),
            );
        } else {
            HostBridge::log(2, "[E-Hentai] 暂无高置信匹配结果（在线召回 0 条）");
        }
        return Err(last_err);
    }

    process_and_select_candidates(
        &mut all_candidates,
        &lookup.login_cookies,
        context,
        &lookup.archive_title,
        settings,
        SearchStage::TitleLookup,
    )
}

fn has_work_match_with_attribute_mismatch(
    candidates: &[EhGalleryCandidate],
    context: &TitleSearchContext,
    orig_title: &str,
    expected_lang: ExpectedLang,
    settings: &Settings,
) -> bool {
    // 只有用户在标题中明确指定了 [Textless](无字)、[無修正](无修)、[全彩/Full Color] 或 [AI生成] 时，
    // 且当前已命中同作品（标题强匹配且无分卷冲突）但候选缺失对应属性，才触发下架补偿搜索
    let (expects_uncensored, expects_textless, expects_colorized, _expects_sample, _expects_ongoing, _expects_incomplete, expects_ai_generated) =
        match_input_secondary_flags(context, orig_title);

    let has_special_req = expects_textless || expects_uncensored || expects_colorized || expects_ai_generated;
    if !has_special_req {
        return false;
    }

    candidates.iter().any(|candidate| {
        let temp;
        let prep = match candidate.prep.as_deref() {
            Some(p) => p,
            None => {
                temp = candidate.build_prep();
                &temp
            }
        };
        let (is_cand_uncensored, is_cand_textless, is_cand_colorized, _, _, _, is_cand_ai_generated) = prep.sec_flags;
        let is_mismatch = (expects_textless && !is_cand_textless)
            || (expects_uncensored && !is_cand_uncensored)
            || (expects_colorized && !is_cand_colorized)
            || (expects_ai_generated && !is_cand_ai_generated);
        if !is_mismatch {
            return false;
        }

        if context.is_platform_bracket_pack || !context.has_real_work {
            return score_eh_candidate(candidate, context, orig_title, expected_lang, settings) >= 5000;
        }

        let author_matched = candidate_matches_input_author(candidate, context);
        let (_, title_matched_strongly, _, _, _, vol_conflict) = evaluate_combined_work_title_match_eh(
            context,
            &prep.cand_ctx_en.normalized_core,
            &prep.cand_ctx_jp.normalized_core,
            &prep.cand_ctx_en.normalized_main_title,
            &prep.cand_ctx_jp.normalized_main_title,
            &prep.cand_ctx_en.main_title,
            &prep.cand_ctx_jp.main_title,
            &prep.cand_ctx_en.post_title_parens,
            &prep.cand_ctx_jp.post_title_parens,
            &candidate.title,
            &candidate.title_jpn,
            author_matched,
        );
        if !title_matched_strongly || vol_conflict {
            return false;
        }
        score_eh_candidate(candidate, context, orig_title, expected_lang, settings) > -90000
    })
}

fn eh_candidates_have_confident_match(
    candidates: &[EhGalleryCandidate],
    context: &TitleSearchContext,
    orig_title: &str,
    expected_lang: ExpectedLang,
    settings: &Settings,
) -> bool {
    let (expects_uncensored, expects_textless, expects_colorized, expects_sample, _expects_ongoing, expects_incomplete, expects_ai_generated) =
        match_input_secondary_flags(context, orig_title);

    candidates.iter().any(|candidate| {
        let temp;
        let prep = match candidate.prep.as_deref() {
            Some(p) => p,
            None => {
                temp = candidate.build_prep();
                &temp
            }
        };
        let combined_title = &prep.combined_title;
        if has_conflicting_date(context.date_marker.as_deref(), combined_title) {
            return false;
        }
        let (is_cand_uncensored, is_cand_textless, is_cand_colorized, is_cand_sample, _is_cand_ongoing, is_cand_incomplete, is_cand_ai_generated) =
            prep.sec_flags;

        if !expects_sample && is_cand_sample {
            return false;
        }
        if !expects_incomplete && is_cand_incomplete {
            return false;
        }
        if !expects_ai_generated && is_cand_ai_generated {
            return false;
        }
        if expects_textless && !is_cand_textless {
            return false;
        }
        if expects_uncensored && !is_cand_uncensored {
            return false;
        }
        if expects_colorized && !is_cand_colorized {
            return false;
        }

        if settings.smart_lang_match {
            let (is_zh, is_ko, is_en, _) = prep.lang_flags;
            let is_other_foreign = !is_cand_textless
                && (is_ko
                    || is_en
                    || detect_other_foreign_language_label(&combined_title, &candidate.tags, is_zh, is_ko, is_en).is_some());
            let is_pure_raw = (!is_zh && !is_other_foreign) || is_cand_textless;

            match expected_lang {
                ExpectedLang::Chinese => { if !is_zh { return false; } }
                ExpectedLang::Japanese => { if !is_pure_raw && !is_cand_textless { return false; } }
                ExpectedLang::English => { if !is_en { return false; } }
                ExpectedLang::Korean => { if !is_ko { return false; } }
            }
        }

        let score = score_eh_candidate(candidate, context, orig_title, expected_lang, settings);
        if context.is_platform_bracket_pack || !context.has_real_work {
            score >= 5000
        } else {
            // 仅在标题强匹配且无分卷冲突时触发高置信截断，避免仅凭作者与语种高分误截断
            let author_matched = candidate_matches_input_author(candidate, context);
            let (title_score, mut title_matched_strongly, title_matched_perfectly, fuzzy_passed_high, _, vol_conflict) = evaluate_combined_work_title_match_eh(
                context,
                &prep.cand_ctx_en.normalized_core,
                &prep.cand_ctx_jp.normalized_core,
                &prep.cand_ctx_en.normalized_main_title,
                &prep.cand_ctx_jp.normalized_main_title,
                &prep.cand_ctx_en.main_title,
                &prep.cand_ctx_jp.main_title,
                &prep.cand_ctx_en.post_title_parens,
                &prep.cand_ctx_jp.post_title_parens,
                &candidate.title,
                &candidate.title_jpn,
                author_matched,
            );
            let mut sponsored_date_hit = false;
            if author_matched && !title_matched_strongly && !context.platforms.is_empty() {
                let cand_lower = combined_title.to_ascii_lowercase();
                let plat_hit = context.platforms.iter().any(|plat| {
                    let pl = plat.to_ascii_lowercase();
                    cand_lower.contains(&pl) || candidate.tags.iter().any(|t| t.to_ascii_lowercase().contains(&pl))
                });
                let date_hit = evaluate_date_bonus(context.date_marker.as_deref(), combined_title, false) > 0;
                if plat_hit && date_hit {
                    title_matched_strongly = true;
                    sponsored_date_hit = true;
                }
            }
            let title_quality_ok = title_matched_perfectly || fuzzy_passed_high || title_score >= 2900 || sponsored_date_hit;
            title_matched_strongly && title_quality_ok && !vol_conflict && score >= 7000
        }
    })
}

fn throttle_eh_search(url: &str) {
    let Ok(parsed) = Url::parse(url) else { return; };
    let Some(host) = parsed.host_str() else { return; };
    if !matches!(
        host,
        "e-hentai.org"
            | "exhentai.org"
            | "www.e-hentai.org"
            | "www.exhentai.org"
            | "upld.e-hentai.org"
    ) {
        return;
    }

    let is_search = parsed.query_pairs().any(|(key, _)| key == "f_search" || key == "f_shash")
        || parsed.path().ends_with("image_lookup.php");
    if !is_search {
        return;
    }

    LAST_EH_SEARCH.with(|last| {
        let mut last = last.borrow_mut();
        if let Some(previous) = *last {
            let elapsed = previous.elapsed();
            if elapsed < EH_SEARCH_MIN_INTERVAL {
                std::thread::sleep(EH_SEARCH_MIN_INTERVAL - elapsed);
            }
        }
        *last = Some(Instant::now());
    });
}

fn fetch_candidates_from_url(
    url: &str,
    cookies: &[LoginCookie],
) -> Result<Vec<EhGalleryCandidate>, String> {
    throttle_eh_search(url);
    let response = match HostBridge::http_fetch("GET", url, None, cookies, &[]) {
        Ok(resp) => resp,
        Err(err) => {
            if let Some(rest) = url.strip_prefix("https://exhentai.org") {
                let fallback_url = format!("https://e-hentai.org{rest}");
                HostBridge::log(
                    2,
                    &format!("ExHentai 连接失败 ({err})，自动回退至表站 e-hentai.org 检索"),
                );
                HostBridge::http_fetch("GET", &fallback_url, None, cookies, &[])
                    .map_err(|fb_err| format!("里站 ExHentai 连接失败 ({err})，回退表站 E-Hentai 也失败 ({fb_err}) / ExHentai failed ({err}), fallback to E-Hentai also failed ({fb_err})"))?
            } else {
                return Err(err);
            }
        }
    };
    if is_ip_banned_body(&response.text) {
        let ban_err = format_ip_banned_error(&response.text);
        HostBridge::log(2, &format!("[E-Hentai] {ban_err}"));
        return Err(ban_err);
    }
    if let Some(cookie_err) = detect_cookie_expired_reason(
        url,
        &response.final_url,
        response.status as u16,
        &response.headers,
        &response.text,
        response.is_image_magic,
        cookies,
    ) {
        HostBridge::log(2, &format!("[E-Hentai] {cookie_err}"));
        return Err(cookie_err);
    }
    if !is_http_success(&response) {
        return Err(format!("E-Hentai 搜索请求失败 (HTTP {}) / HTTP {}: search failed", response.status, response.status));
    }

    let mut candidates = extract_gallery_candidates(&response.text);
    if candidates.is_empty() {
        if let Some(direct) = extract_direct_gallery(&response.text) {
            candidates.push(EhGalleryCandidate {
                gid: direct.gid,
                token: direct.token,
                ..Default::default()
            });
        }
    }
    if candidates.is_empty() {
        let trimmed = response.text.trim();
        let lower_head = trimmed
            .chars()
            .take(128)
            .collect::<String>()
            .to_ascii_lowercase();
        let looks_like_html = lower_head.contains("<!doctype") || lower_head.contains("<html");
        if !trimmed.is_empty() && !looks_like_html {
            let preview: String = trimmed
                .replace(['\r', '\n'], " ")
                .chars()
                .take(240)
                .collect();
            HostBridge::log(
                2,
                &format!(
                    "[E-Hentai] 搜索返回非 HTML 响应 (HTTP {}, {} bytes): {}",
                    response.status,
                    response.text.len(),
                    preview
                ),
            );
        }
    }
    Ok(candidates)
}

fn detect_image_filename_and_mime(path: &str, bytes: &[u8]) -> (String, &'static str) {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return ("cover.png".to_string(), "image/png");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return ("cover.gif".to_string(), "image/gif");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return ("cover.webp".to_string(), "image/webp");
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return ("cover.jpg".to_string(), "image/jpeg");
    }

    let lower = path.trim().to_ascii_lowercase();
    if lower.ends_with(".png") {
        ("cover.png".to_string(), "image/png")
    } else if lower.ends_with(".gif") {
        ("cover.gif".to_string(), "image/gif")
    } else if lower.ends_with(".webp") {
        ("cover.webp".to_string(), "image/webp")
    } else {
        ("cover.jpg".to_string(), "image/jpeg")
    }
}

fn host_export_path_to_wasi_candidates(raw_path: &str, archive_id: &str) -> Vec<String> {
    let mut out = Vec::new();
    let trimmed = raw_path.trim().replace('\\', "/");
    if trimmed.is_empty() {
        return out;
    }
    // Lanlu 在 WASI 沙盒中将插件目录挂载到 `/plugin`，但 export_cover_for_search 返回的是宿主机绝对路径
    // （如 `/app/data/cache/plugins/ehentai/cache/<archive_id>/cover_upload.jpg`），
    // 需要映射为 `/plugin/cache/...` 才能被 WASI fs::read 正常读取。
    if let Some(pos) = trimmed.rfind("/cache/") {
        let guest = format!("/plugin{}", &trimmed[pos..]);
        if !out.contains(&guest) {
            out.push(guest);
        }
    }
    let clean_archive_id = archive_id.trim();
    if !clean_archive_id.is_empty() {
        if let Some(file_name) = trimmed.rsplit('/').next().filter(|s| !s.is_empty()) {
            let guest = format!("/plugin/cache/{clean_archive_id}/{file_name}");
            if !out.contains(&guest) {
                out.push(guest);
            }
        }
    }
    if !out.contains(&trimmed) {
        out.push(trimmed);
    }
    out
}

fn read_cover_bytes_for_upload(
    cover: &CoverExportResponse,
    archive_id: &str,
) -> Result<(Vec<u8>, String, &'static str, String), String> {
    let effective_archive_id = if !cover.archive_id.trim().is_empty() {
        cover.archive_id.trim()
    } else {
        archive_id.trim()
    };

    let mut candidate_paths = Vec::new();
    for raw in [cover.upload_path.as_str(), cover.original_path.as_str()] {
        for mapped in host_export_path_to_wasi_candidates(raw, effective_archive_id) {
            if !candidate_paths.contains(&mapped) {
                candidate_paths.push(mapped);
            }
        }
    }
    if candidate_paths.is_empty() {
        return Err("宿主未返回可用的封面文件路径 (upload_path / original_path 均为空)".to_string());
    }

    let mut last_err = String::new();
    for path in candidate_paths {
        match fs::read(&path) {
            Ok(bytes) if bytes.is_empty() => {
                last_err = format!("封面文件为空: {path}");
            }
            Ok(bytes) if bytes.len() > MAX_UPLOAD_IMAGE_BYTES => {
                last_err = format!("封面文件过大 ({} bytes > {}): {path}", bytes.len(), MAX_UPLOAD_IMAGE_BYTES);
            }
            Ok(bytes) => {
                let (filename, mime) = detect_image_filename_and_mime(&path, &bytes);
                return Ok((bytes, filename, mime, path));
            }
            Err(err) => {
                last_err = format!("读取封面文件 {path} 失败: {err}");
            }
        }
    }
    Err(last_err)
}

fn build_image_lookup_multipart(
    boundary: &str,
    filename: &str,
    mime: &str,
    image_bytes: &[u8],
    covers_only: bool,
    include_expunged: bool,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(image_bytes.len() + 1024);

    // 1. 图片文件字段 sfile
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(
        format!("Content-Disposition: form-data; name=\"sfile\"; filename=\"{filename}\"\r\n").as_bytes(),
    );
    body.extend_from_slice(format!("Content-Type: {mime}\r\n\r\n").as_bytes());
    body.extend_from_slice(image_bytes);
    body.extend_from_slice(b"\r\n");

    // 2. 提交按钮 f_sfile
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(b"Content-Disposition: form-data; name=\"f_sfile\"\r\n\r\nFile Search\r\n");

    // 3. 启用视觉相似度扫描 fs_similar=on
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(b"Content-Disposition: form-data; name=\"fs_similar\"\r\n\r\non\r\n");

    // 4. 仅搜索封面 fs_covers=on（关闭 similar_all_pages 时启用）
    if covers_only {
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(b"Content-Disposition: form-data; name=\"fs_covers\"\r\n\r\non\r\n");
    }

    // 5. 包含已下架画廊 fs_exp=on
    if include_expunged {
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(b"Content-Disposition: form-data; name=\"fs_exp\"\r\n\r\non\r\n");
    }

    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    body
}

fn extract_valid_shash_redirect_url(base_url: &str, location: &str) -> Option<String> {
    let base = Url::parse(base_url).ok()?;
    let resolved = base.join(location.trim()).ok()?;
    let has_valid_shash = resolved.query_pairs().any(|(key, val)| {
        if key != "f_shash" {
            return false;
        }
        let v = val.trim();
        v.len() >= 10 && v.chars().all(|c| c.is_ascii_hexdigit())
    });
    if has_valid_shash {
        Some(resolved.to_string())
    } else {
        None
    }
}

fn post_image_lookup_once_with_retry(
    upload_url: &str,
    referer: &str,
    multipart_body: &[u8],
    content_type: &str,
    cookies: &[LoginCookie],
) -> Result<RawHttpResponse, String> {
    throttle_eh_search(upload_url);
    let headers = vec![("Content-Type".to_string(), content_type.to_string())];
    let mut attempt = 0usize;
    loop {
        match http_request_once(
            "POST",
            upload_url,
            Some(multipart_body),
            Some(referer),
            cookies,
            &headers,
            UPLOAD_TIMEOUT_MS,
        ) {
            Ok(resp) => {
                if is_transient_network_error(resp.status, &resp.body)
                    && attempt < COMMENT_RETRY_DELAYS.len()
                {
                    let delay = COMMENT_RETRY_DELAYS[attempt];
                    attempt += 1;
                    HostBridge::log(
                        2,
                        &format!(
                            "E-Hentai 相似图上传响应异常 (HTTP {})，将在 {} 后重试...",
                            resp.status,
                            format_retry_delay_cn(delay)
                        ),
                    );
                    std::thread::sleep(delay);
                    continue;
                }
                return Ok(resp);
            }
            Err(err) => {
                if !is_non_retryable_network_error(&err) && attempt < COMMENT_RETRY_DELAYS.len() {
                    let delay = COMMENT_RETRY_DELAYS[attempt];
                    attempt += 1;
                    HostBridge::log(
                        2,
                        &format!(
                            "E-Hentai 相似图上传连接失败 ({err})，将在 {} 后重试...",
                            format_retry_delay_cn(delay)
                        ),
                    );
                    std::thread::sleep(delay);
                    continue;
                }
                return Err(err);
            }
        }
    }
}

fn fetch_candidates_by_similarity_upload(
    cover: &CoverExportResponse,
    archive_id: &str,
    domain: &str,
    cookies: &[LoginCookie],
    settings: &Settings,
    debug: bool,
) -> Result<Vec<EhGalleryCandidate>, String> {
    let (image_bytes, filename, mime, resolved_path) = read_cover_bytes_for_upload(cover, archive_id)?;
    if debug {
        HostBridge::log(
            1,
            &format!(
                "[Similarity] 已读取本地封面 {} ({} bytes, {}), 准备上传检索",
                resolved_path,
                image_bytes.len(),
                mime
            ),
        );
    }
    let boundary = "----LanluEhSimilarityBoundary9f8e7d6c5b4a";
    // 内容相似度识图：不传 fs_covers，直接匹配 E 站画廊封面与全部内页
    let multipart_body = build_image_lookup_multipart(
        boundary,
        &filename,
        mime,
        &image_bytes,
        false,
        settings.expunged,
    );
    let content_type = format!("multipart/form-data; boundary={boundary}");

    let is_ex = domain.starts_with("https://exhentai.org");
    let primary_upload_url = if is_ex {
        EXH_IMAGE_LOOKUP_URL
    } else {
        EH_IMAGE_LOOKUP_URL
    };
    let primary_referer = if is_ex {
        "https://exhentai.org/"
    } else {
        "https://e-hentai.org/"
    };

    debug_log(
        debug,
        "similarity:upload_start",
        json!({
            "upload_url": primary_upload_url,
            "filename": filename,
            "mime": mime,
            "bytes": image_bytes.len(),
            "covers_only": false,
            "expunged": settings.expunged,
        }),
    );

    let (used_upload_url, resp) = match post_image_lookup_once_with_retry(
        primary_upload_url,
        primary_referer,
        &multipart_body,
        &content_type,
        cookies,
    ) {
        Ok(r) => {
            let body_text = String::from_utf8_lossy(&r.body);
            if is_ip_banned_body(&body_text) {
                let ban_err = format_ip_banned_error(&body_text);
                HostBridge::log(2, &format!("[E-Hentai] {ban_err}"));
                return Err(ban_err);
            }
            if let Some(cookie_err) = detect_cookie_expired_reason(
                primary_upload_url,
                &r.final_url,
                r.status,
                &r.headers,
                &body_text,
                has_image_magic(&r.body),
                cookies,
            ) {
                HostBridge::log(2, &format!("[E-Hentai] {cookie_err}"));
                return Err(cookie_err);
            }
            if is_redirect_status(r.status) || (200..300).contains(&r.status) {
                (primary_upload_url, r)
            } else if is_ex {
                HostBridge::log(
                    2,
                    &format!(
                        "ExHentai 相似图上传返回 HTTP {}，自动回退至表站 upld.e-hentai.org",
                        r.status
                    ),
                );
                let fb = post_image_lookup_once_with_retry(
                    EH_IMAGE_LOOKUP_URL,
                    "https://e-hentai.org/",
                    &multipart_body,
                    &content_type,
                    cookies,
                )?;
                (EH_IMAGE_LOOKUP_URL, fb)
            } else {
                (primary_upload_url, r)
            }
        }
        Err(err) if is_ex => {
            HostBridge::log(
                2,
                &format!(
                    "ExHentai 相似图上传连接失败 ({err})，自动回退至表站 upld.e-hentai.org"
                ),
            );
            let fb = post_image_lookup_once_with_retry(
                EH_IMAGE_LOOKUP_URL,
                "https://e-hentai.org/",
                &multipart_body,
                &content_type,
                cookies,
            )?;
            (EH_IMAGE_LOOKUP_URL, fb)
        }
        Err(err) => return Err(err),
    };

    let html = String::from_utf8_lossy(&resp.body);
    if is_ip_banned_body(&html) {
        let ban_err = format_ip_banned_error(&html);
        HostBridge::log(2, &format!("[E-Hentai] {ban_err}"));
        return Err(ban_err);
    }
    if let Some(cookie_err) = detect_cookie_expired_reason(
        used_upload_url,
        &resp.final_url,
        resp.status,
        &resp.headers,
        &html,
        has_image_magic(&resp.body),
        cookies,
    ) {
        HostBridge::log(2, &format!("[E-Hentai] {cookie_err}"));
        return Err(cookie_err);
    }

    if is_redirect_status(resp.status) {
        let Some(location) = header_value(&resp.headers, "Location") else {
            return Err("E-Hentai 相似图接口返回重定向但缺少 Location 头".to_string());
        };
        let Some(mut search_url) = extract_valid_shash_redirect_url(used_upload_url, location) else {
            HostBridge::log(
                2,
                &format!("[Similarity] 上传接口返回空 f_shash 重定向 ({location})，判定未识别"),
            );
            debug_log(
                debug,
                "similarity:empty_shash_redirect",
                json!({ "location": location }),
            );
            return Ok(Vec::new());
        };
        if !search_url.contains("f_cats=") {
            search_url.push_str("&f_cats=0");
        }
        if settings.expunged && !search_url.contains("fs_exp=") && !search_url.contains("f_sh=") {
            search_url.push_str("&fs_exp=on");
        }
        debug_log(
            debug,
            "similarity:redirect_search",
            json!({ "search_url": search_url }),
        );
        let cands = fetch_candidates_from_url(&search_url, cookies)?;
        if debug {
            HostBridge::log(1, &format!("[Similarity] 内容相似度识图返回 {} 条候选画廊", cands.len()));
        }
        return Ok(cands);
    }

    if !(200..300).contains(&resp.status) {
        return Err(format!("E-Hentai 相似图上传失败 (HTTP {})", resp.status));
    }
    if html.contains("f_shash") || html.contains("Showing ") {
        let candidates = extract_gallery_candidates(&html);
        return Ok(candidates);
    }
    debug_log(
        debug,
        "similarity:unexpected_200_response",
        json!({
            "upload_url": used_upload_url,
            "status": resp.status,
            "body_len": resp.body.len(),
            "content_type": header_value(&resp.headers, "Content-Type").unwrap_or(""),
        }),
    );
    Ok(Vec::new())
}

fn is_user_select_cancelled(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("cancel")
        || lower.contains("abort")
        || lower.contains("timeout")
        || lower.contains("timed out")
        || err.contains("任务已停止")
        || err.contains("取消")
        || err.contains("放弃")
}

fn ehentai_parse(
    url: &str,
    cookies: &[LoginCookie],
    context: &TitleSearchContext,
    orig_title: &str,
    settings: &Settings,
    stage: SearchStage,
) -> Result<GalleryMatch, String> {
    let mut candidates = fetch_candidates_from_url(url, cookies)?;
    if candidates.is_empty() {
        return Err("E-Hentai 搜索结果为空，未找到匹配画廊 / No gallery found in search results".to_string());
    }
    process_and_select_candidates(
        &mut candidates,
        cookies,
        context,
        orig_title,
        settings,
        stage,
    )
}

fn process_and_select_candidates(
    candidates: &mut Vec<EhGalleryCandidate>,
    cookies: &[LoginCookie],
    context: &TitleSearchContext,
    orig_title: &str,
    settings: &Settings,
    stage: SearchStage,
) -> Result<GalleryMatch, String> {
    let is_image_stage = matches!(stage, SearchStage::HashLookup | SearchStage::SimilarityLookup);
    let _ = enrich_candidates_with_api_metadata(candidates, cookies, settings);
    for cand in candidates.iter_mut() {
        if cand.prep.is_none() {
            cand.refresh_prep();
        }
    }
    let expected_lang = detect_title_expected_lang(orig_title);

    // 统一打分（完全沿用原有标题/作者/语言/前后缀属性权重逻辑）：
    // - 标题搜索：沿用原有严格打分与 -90000 底线过滤
    // - 哈希/内容相似度识图：保留全部视觉匹配候选，不做 -99999 清空（避免标题缺作者时把中文/无修正/全彩等权重抹平）
    for cand in candidates.iter_mut() {
        if is_image_stage {
            let soft_score = score_eh_candidate_core(cand, context, orig_title, expected_lang, settings, false);
            let strict_score = score_eh_candidate_core(cand, context, orig_title, expected_lang, settings, true);
            let confirm_bonus = if strict_score > -90000 { 3000 } else { 0 };
            cand.score = soft_score + confirm_bonus;
        } else {
            cand.score = score_eh_candidate(cand, context, orig_title, expected_lang, settings);
        }
    }

    let recalled_count = candidates.len();
    if !is_image_stage {
        candidates.retain(|c| c.score > -90000);
    }

    if candidates.is_empty() {
        if settings.debug {
            HostBridge::log(
                2,
                &format!(
                    "[E-Hentai] 检索失败（在线召回 {} 条候选，但全部未通过标题/作者强匹配过滤） title={}",
                    recalled_count, orig_title
                ),
            );
        } else {
            HostBridge::log(
                2,
                &format!("[E-Hentai] 暂无高置信匹配结果（在线召回 {} 条，均未通过强匹配过滤）", recalled_count),
            );
        }
        return Err("EH 线上未找到符合最低匹配标准的结果（标题与作者均严重不符） / No E-Hentai candidates met the minimum match threshold (title and author mismatch)".to_string());
    }

    HostBridge::log(1, &format!("[E-Hentai] 已找到 {} 条匹配候选", candidates.len()));

    // 主标题 Levenshtein 相似度加分 (0 ~ +6000)，直接复用缓存的 cand_ctx_en / cand_ctx_jp
    if context.has_real_work {
        for cand in candidates.iter_mut() {
            let sim_score = if let Some(ref p) = cand.prep {
                calculate_candidate_levenshtein_score_from_mains(
                    context,
                    &p.cand_ctx_en.normalized_main_title,
                    &p.cand_ctx_jp.normalized_main_title,
                )
            } else {
                calculate_candidate_levenshtein_score(context, &cand.title, &cand.title_jpn)
            };
            cand.score += sim_score;
        }
    }

    // 平分时按整数解析 GID 倒序，确保 7 位新编号严格排在 6 位旧编号前面
    candidates.sort_by(|a, b| {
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

    // 统一构造 UI
    let mut options = candidates
        .iter()
        .map(|item| {
            let combined = format!("{} {}", item.title, item.title_jpn);
            let mut tag = format_candidate_language_badge(&combined, &item.tags).to_string();

            let (is_unc, is_textless, is_colorized, is_sample, is_ongoing, is_incomplete, is_ai) =
                match_secondary_flags(&combined, &item.tags);
            if item.expunged { tag.push_str("【已下架】"); }
            if is_unc { tag.push_str("【无修正】"); }
            if is_textless { tag.push_str("【无字】"); }
            if is_colorized { tag.push_str("【全彩】"); }
            if is_sample { tag.push_str("【Sample】"); }
            if is_ongoing { tag.push_str("【连载中】"); }
            if is_incomplete { tag.push_str("【Incomplete】"); }
            if is_ai { tag.push_str("【AI生成】"); }

            // 根据用户设置的 jpntitle 开关，决定弹窗主标题优先显示日文还是英文
            let display_title = if settings.jpntitle && !item.title_jpn.is_empty() {
                &item.title_jpn
            } else if !item.title.is_empty() {
                &item.title
            } else {
                "Untitled"
            };

            let mut desc_parts = Vec::new();
            // 副标题补充显示另一语言版本，避免歧义
            if settings.jpntitle && !item.title.is_empty() && item.title != *display_title {
                desc_parts.push(format!("Romaji/EN: {}", item.title));
            } else if !settings.jpntitle && !item.title_jpn.is_empty() && item.title_jpn != *display_title {
                desc_parts.push(format!("Original: {}", item.title_jpn));
            }

            if !item.posted.is_empty() {
                if let Some(ts) = epoch_seconds_to_utc_timestamp(&item.posted) {
                    desc_parts.push(format!("Posted: {ts}"));
                }
            }
            desc_parts.push(format!("gid:{}", item.gid));
            desc_parts.push(format!("Score:{}", item.score));

            json!({
                "label": format!("{tag} {display_title}"),
                "description": desc_parts.join(" | "),
                "cover": item.cover,
            })
        })
        .collect::<Vec<_>>();

    // 底部降级切换选项卡：
    // - 哈希识图 + 已开启内容相似度识图 => 切至「内容相似度识图」
    // - 哈希识图 + 未开启内容相似度识图 => 切至「标题搜索」
    // - 内容相似度识图 => 切至「标题搜索」
    // - 标题搜索 => 无降级项
    let fallback_signal: Option<&'static str> = match stage {
        SearchStage::HashLookup if settings.usesimilarity => {
            options.push(json!({
                "label": "➡️ 继续以内容相似度识图",
                "description": "忽略以上哈希识图结果，上传封面使用内容相似度重新检索",
                "cover": "",
            }));
            Some("FALLBACK_TO_SIMILARITY")
        }
        SearchStage::HashLookup => {
            options.push(json!({
                "label": "➡️ 继续以标题搜索",
                "description": "忽略以上哈希识图结果，使用原标题重新进行文本检索",
                "cover": "",
            }));
            Some("FALLBACK_TO_TITLE")
        }
        SearchStage::SimilarityLookup => {
            options.push(json!({
                "label": "➡️ 继续以标题搜索",
                "description": "忽略以上内容相似度识图结果，使用原标题重新进行文本检索",
                "cover": "",
            }));
            Some("FALLBACK_TO_TITLE")
        }
        SearchStage::TitleLookup => None,
    };

    // 每个候选池都在上方标题与提示语同时标明当前搜索模式
    let (popup_title, popup_message) = match stage {
        SearchStage::HashLookup => (
            "E-Hentai 候选匹配【当前模式：哈希识图】",
            "【当前模式：哈希识图】按标题权重排序，请手动确认（可选底部切换下一模式）：",
        ),
        SearchStage::SimilarityLookup => (
            "E-Hentai 候选匹配【当前模式：内容相似度识图】",
            "【当前模式：内容相似度识图】按标题权重排序，请手动确认（可选底部继续标题搜索）：",
        ),
        SearchStage::TitleLookup => (
            "E-Hentai 候选匹配【当前模式：标题搜索】",
            "【当前模式：标题搜索】已按标题权重排序，请手动确认：",
        ),
    };
    let picked = HostBridge::select_index(
        popup_title,
        options,
        popup_message,
        0,
        120,
    )?;

    if let Some(signal) = fallback_signal {
        if picked == candidates.len() {
            return Err(signal.to_string());
        }
    }

    let chosen = candidates.get(picked).unwrap_or(&candidates[0]);
    Ok(GalleryMatch {
        gid: chosen.gid.clone(),
        token: chosen.token.clone(),
    })
}

static RE_GALLERY_CARD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<a[^>]*href="([^"]*\/g\/(\d+)\/([^"\/?#]+)\/?[^"]*)"[^>]*>[\s\S]*?<div[^>]*class="[^"]*glink[^"]*"[^>]*>([\s\S]*?)</div>"#).unwrap()
});
static RE_HTML_TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<[^>]+>").unwrap());
static RE_WHITESPACE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s+").unwrap());
static RE_COVER_IMG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<(?:img|source)[^>]+(?:data-src|data-lazy-src|src)="([^"]+)""#).unwrap()
});
static RE_COVER_CSS_URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"url\(\s*['"]?([^'"\)]+)['"]?\s*\)"#).unwrap()
});

fn extract_gallery_candidates(html: &str) -> Vec<EhGalleryCandidate> {
    let mut out = Vec::<EhGalleryCandidate>::new();
    for captures in RE_GALLERY_CARD.captures_iter(html) {
        let gid = captures.get(2).map(|m| m.as_str().trim()).unwrap_or_default();
        let token = captures.get(3).map(|m| m.as_str().trim()).unwrap_or_default();
        if gid.is_empty() || token.is_empty() {
            continue;
        }
        if out.iter().any(|item| item.gid == gid && item.token == token) {
            continue;
        }
        let href = captures.get(1).map(|m| m.as_str().trim()).unwrap_or_default();
        let url = if href.starts_with("http://") || href.starts_with("https://") {
            href.to_string()
        } else {
            format!(
                "https://e-hentai.org{}{}",
                if href.starts_with('/') { "" } else { "/" },
                href
            )
        };
        let raw_title = captures.get(4).map(|m| m.as_str()).unwrap_or_default();
        let without_tags = RE_HTML_TAG.replace_all(raw_title, " ");
        let collapsed = RE_WHITESPACE.replace_all(without_tags.trim(), " ");
        let title = html_unescape(collapsed.as_ref()).trim().to_string();

        let match_range = captures.get(0).map(|m| (m.start(), m.end())).unwrap_or((0, 0));
        let mut start = match_range.0.saturating_sub(350);
        while start > 0 && !html.is_char_boundary(start) {
            start -= 1;
        }
        let mut end = (match_range.1 + 600).min(html.len());
        while end < html.len() && !html.is_char_boundary(end) {
            end += 1;
        }
        let context = &html[start..end];
        let cover = extract_cover_from_context(context, &url);
        let is_expunged = context.to_ascii_lowercase().contains("expunged");

        out.push(EhGalleryCandidate {
            gid: gid.to_string(),
            token: token.to_string(),
            title,
            url,
            cover,
            expunged: is_expunged,
            ..Default::default()
        });
    }
    out
}

fn extract_cover_from_context(context: &str, base_url: &str) -> String {
    if let Some(captures) = RE_COVER_IMG.captures(context) {
        if let Some(raw) = captures.get(1) {
            return normalize_cover_url(raw.as_str(), base_url);
        }
    }

    if let Some(captures) = RE_COVER_CSS_URL.captures(context) {
        if let Some(raw) = captures.get(1) {
            return normalize_cover_url(raw.as_str(), base_url);
        }
    }
    String::new()
}

fn normalize_cover_url(raw: &str, base_url: &str) -> String {
    let value = html_unescape(raw.trim());
    if value.is_empty() {
        return String::new();
    }
    if value.starts_with("data:image/") {
        return value;
    }
    if value.starts_with("//") {
        return format!("https:{}", value);
    }
    if let Ok(parsed) = Url::parse(&value) {
        return parsed.to_string();
    }
    if let Ok(base) = Url::parse(base_url) {
        if let Ok(joined) = base.join(&value) {
            return joined.to_string();
        }
    }
    String::new()
}

fn enrich_candidates_with_api_metadata(
    candidates: &mut [EhGalleryCandidate],
    cookies: &[LoginCookie],
    _settings: &Settings,
) -> Result<(), String> {
    if candidates.is_empty() {
        return Ok(());
    }

    // 仅对尚未补充元数据的画廊发起 API 请求，全部已补充时直接返回
    let gidlist = candidates
        .iter()
        .filter(|c| !c.enriched)
        .take(25)
        .filter_map(|item| item.gid.parse::<i64>().ok().map(|gid| json!([gid, item.token])))
        .collect::<Vec<_>>();
    if gidlist.is_empty() {
        return Ok(());
    }

    let body = json!({
        "method": "gdata",
        "gidlist": gidlist,
        "namespace": 1,
    })
    .to_string();
    let response = HostBridge::http_fetch(
        "POST",
        EH_API_URL,
        Some(body),
        cookies,
        &[("Content-Type", "application/json".to_string())],
    )?;
    if !is_http_success(&response) {
        return Ok(());
    }

    let json: Value = serde_json::from_str(&response.text).map_err(|e| e.to_string())?;
    if let Some(list) = json.get("gmetadata").and_then(Value::as_array) {
        // 缓存 API 返回的完整元数据，避免后续 get_tags_from_eh 重复发起网络请求
        CACHED_GMETADATA.with(|cache| {
            let mut map = cache.borrow_mut();
            for item_meta in list {
                if let Some(gid) = item_meta.get("gid").and_then(value_to_string) {
                    map.insert(gid, item_meta.clone());
                }
            }
        });

        for item_meta in list {
            let gid = item_meta.get("gid").and_then(value_to_string).unwrap_or_default();
            let token = item_meta.get("token").and_then(value_to_string).unwrap_or_default();
            if let Some(cand) = candidates.iter_mut().find(|c| c.gid == gid && c.token == token) {
                cand.enriched = true;
                
                let mut api_title = String::new();
                let mut api_title_jpn = String::new();

                if let Some(t) = item_meta.get("title").and_then(value_to_string) {
                    if !t.trim().is_empty() {
                        api_title = html_unescape(t.trim());
                    }
                }
                if let Some(tj) = item_meta.get("title_jpn").and_then(value_to_string) {
                    if !tj.trim().is_empty() {
                        api_title_jpn = html_unescape(tj.trim());
                    }
                }

                // 保持底层字段语义固定：title 存官方主标题(罗马音/英文)，title_jpn 存日文原名
                if !api_title.is_empty() {
                    cand.title = api_title;
                }
                cand.title_jpn = api_title_jpn;

                if let Some(thumb) = item_meta.get("thumb").and_then(value_to_string) {
                    let cover = normalize_cover_url(&thumb, "https://e-hentai.org/");
                    if !cover.is_empty() {
                        cand.cover = cover;
                    }
                }
                if let Some(tags_arr) = item_meta.get("tags").and_then(Value::as_array) {
                    cand.tags = tags_arr
                        .iter()
                        .filter_map(value_to_string)
                        .filter(|s| !s.trim().is_empty())
                        .collect();
                }
                if let Some(posted) = item_meta.get("posted").and_then(value_to_string) {
                    cand.posted = posted.trim().to_string();
                }
                if let Some(exp_val) = item_meta.get("expunged") {
                    let is_exp = exp_val.as_bool().unwrap_or(false)
                        || exp_val.as_i64().map_or(false, |n| n != 0)
                        || exp_val.as_str().map_or(false, |s| s == "1" || s.eq_ignore_ascii_case("true"));
                    if is_exp {
                        cand.expunged = true;
                    }
                }
                cand.refresh_prep();
            }
        }
    }

    // 确保本轮所有参与查询的候选均标记为已补充，避免重复请求
    let queried_gids: std::collections::HashSet<String> = gidlist
        .iter()
        .filter_map(|arr| arr.get(0).and_then(Value::as_i64).map(|id| id.to_string()))
        .collect();
    for cand in candidates.iter_mut() {
        if queried_gids.contains(&cand.gid) {
            cand.enriched = true;
        }
    }

    Ok(())
}

static RE_DIRECT_OG_URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<meta[^>]+property="og:url"[^>]+content="[^"]*/g/(\d+)/([^"/?#]+)/?"#).unwrap()
});
static RE_DIRECT_CANONICAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<link[^>]+rel="canonical"[^>]+href="[^"]*/g/(\d+)/([^"/?#]+)/?"#).unwrap()
});

fn extract_direct_gallery(html: &str) -> Option<GalleryMatch> {
    for re in [&*RE_DIRECT_OG_URL, &*RE_DIRECT_CANONICAL] {
        if let Some(captures) = re.captures(html) {
            let gid = captures.get(1).map(|m| m.as_str()).unwrap_or_default();
            let token = captures.get(2).map(|m| m.as_str()).unwrap_or_default();
            if !gid.is_empty() && !token.is_empty() {
                return Some(GalleryMatch {
                    gid: gid.to_string(),
                    token: token.to_string(),
                });
            }
        }
    }
    None
}

static RE_COMMENT_C1: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)<div[^>]*class="[^"]*\bc1\b"#).unwrap());
static RE_COMMENT_UL_FLAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)Uploader Comment|name="ulcomment""#).unwrap());
static RE_COMMENT_C3: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?is)<div[^>]*class="[^"]*\bc3\b[^"]*"[^>]*>(.*?)</div>"#).unwrap());
static RE_COMMENT_AUTHOR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?is)by:\s*(?:&nbsp;|\s)*<a[^>]*>([^<]+)</a>"#).unwrap());
static RE_COMMENT_C6: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)<div[^>]*class="[^"]*\bc6\b[^"]*"[^>]*>"#).unwrap());
static RE_COMMENT_C7: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)<div[^>]*class="[^"]*\bc7\b|<div[^>]*id="cvotes"#).unwrap());
static RE_COMMENT_C8: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?is)<div[^>]*class="[^"]*\bc8\b[^"]*"[^>]*>.*?</div>"#).unwrap());
static RE_COMMENT_BR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)<br\s*/?>|<p[^>]*>"#).unwrap());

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

fn get_tags_from_eh(
    gid: &str,
    token: &str,
    settings: &Settings,
    cookies: &[LoginCookie],
) -> Result<SearchPayload, String> {
    let cached_data = CACHED_GMETADATA.with(|cache| {
        cache.borrow().get(gid).cloned()
    });

    let data_holder: Value;
    let data = if let Some(c) = cached_data {
        data_holder = c;
        &data_holder
    } else {
        let gid_value = gid.parse::<i64>().map_err(|_| "invalid gid".to_string())?;
        let body = json!({
            "method": "gdata",
            "gidlist": [[gid_value, token]],
            "namespace": 1,
        })
        .to_string();
        let response = HostBridge::http_fetch(
            "POST",
            EH_API_URL,
            Some(body),
            cookies,
            &[("Content-Type", "application/json".to_string())],
        )?;
        if !is_http_success(&response) {
            return Err(format!("E-Hentai API 请求失败 (HTTP {}) / API request failed: HTTP {}", response.status, response.status));
        }

        let json: Value = serde_json::from_str(&response.text).map_err(|e| e.to_string())?;
        if let Some(error) = json.get("error").and_then(value_to_string) {
            if !error.trim().is_empty() {
                return Err(error);
            }
        }

        data_holder = json
            .get("gmetadata")
            .and_then(Value::as_array)
            .and_then(|items| items.first().cloned())
            .ok_or_else(|| "E-Hentai API 未返回画廊元数据 / No metadata returned from API".to_string())?;
        &data_holder
    };

    let mut tags = data
        .get("tags")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(value_to_string)
                .filter(|value| !value.trim().is_empty())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    if let Some(category) = data.get("category").and_then(value_to_string) {
        if !category.trim().is_empty() {
            tags.push(format!("category:{}", category.to_ascii_lowercase()));
        }
    }

    if let Some(rating_str) = data.get("rating").and_then(value_to_string) {
        if let Ok(rating_val) = rating_str.parse::<f64>() {
            if rating_val > 0.0 {
                tags.push(format!("star:{:.2}", rating_val));
            }
        }
    }

    let uploader_raw = data.get("uploader").and_then(value_to_string).unwrap_or_default();

    let release_at = data
        .get("posted")
        .and_then(value_to_string)
        .and_then(|posted| epoch_seconds_to_utc_timestamp(posted.trim()))
        .unwrap_or_default();
    let updated_at = current_utc_timestamp();
    if settings.additionaltags {
        if !uploader_raw.trim().is_empty() {
            tags.push(format!("uploader:{}", uploader_raw.trim()));
        }
    }

    let mut description = String::new();
    if settings.fetch_uploader_comment {
        HostBridge::progress(90, "正在拉取画廊上传者评论...");
        let domain = if settings.enablepanda {
            "https://exhentai.org"
        } else {
            "https://e-hentai.org"
        };
        let gallery_url = format!("{domain}/g/{gid}/{token}/");
        let uploader_to_match = if !uploader_raw.trim().is_empty() {
            uploader_raw.trim().to_string()
        } else {
            tags.iter()
                .find_map(|t| t.strip_prefix("uploader:").map(|s| s.to_string()))
                .unwrap_or_default()
        };

        let mut resp_result = http_request_with_policy("GET", &gallery_url, None, None, cookies, &[], COMMENT_TIMEOUT_MS, COMMENT_RETRY_DELAYS);
        if settings.enablepanda && !matches!(&resp_result, Ok(r) if (200..300).contains(&r.status)) {
            let fallback_url = format!("https://e-hentai.org/g/{gid}/{token}/");
            if let Ok(fb_resp) = http_request_with_policy("GET", &fallback_url, None, None, cookies, &[], COMMENT_TIMEOUT_MS, COMMENT_RETRY_DELAYS) {
                if (200..300).contains(&fb_resp.status) {
                    resp_result = Ok(fb_resp);
                }
            }
        }

        match resp_result {
            Ok(resp) if (200..300).contains(&resp.status) => {
                let page_text = String::from_utf8_lossy(&resp.body);
                if let Some(comment) = extract_uploader_comment(&page_text, &uploader_to_match) {
                    HostBridge::log(
                        1,
                        &format!(
                            "已成功提取画廊 {} 上传者 [{}] 的说明评论作为摘要",
                            gid, uploader_to_match
                        ),
                    );
                    description = comment;
                } else {
                    HostBridge::log(
                        2,
                        &format!(
                            "画廊 {} 上传者 [{}] 未发布任何说明评论",
                            gid, uploader_to_match
                        ),
                    );
                }
            }
            Ok(resp) => {
                HostBridge::log(
                    2,
                    &format!(
                        "网络波动，画廊 {} 页面获取失败: HTTP {}，跳过摘要拉取",
                        gid, resp.status
                    ),
                );
            }
            Err(e) => {
                HostBridge::log(
                    2,
                    &format!(
                        "网络波动，画廊 {} 上传者评论摘要拉取失败: {e}，跳过摘要拉取",
                        gid
                    ),
                );
            }
        }
    }

    let title = if settings.jpntitle {
        data.get("title_jpn")
            .and_then(value_to_string)
            .filter(|value| !value.trim().is_empty())
            .or_else(|| data.get("title").and_then(value_to_string))
            .unwrap_or_default()
    } else {
        data.get("title")
            .and_then(value_to_string)
            .filter(|value| !value.trim().is_empty())
            .or_else(|| data.get("title_jpn").and_then(value_to_string))
            .unwrap_or_default()
    };

    Ok(SearchPayload {
        tags_csv: tags.join(", "),
        title: html_unescape(title.trim()),
        release_at,
        updated_at,
        description,
    })
}

fn epoch_seconds_to_utc_timestamp(raw: &str) -> Option<String> {
    let secs = raw.parse::<i64>().ok()?;
    let dt = OffsetDateTime::from_unix_timestamp(secs).ok()?;
    let fmt = format_description!("[year]-[month]-[day] [hour]:[minute]:[second]");
    dt.format(fmt).ok()
}

fn current_utc_timestamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if secs > 0 {
        epoch_seconds_to_utc_timestamp(&secs.to_string()).unwrap_or_default()
    } else {
        String::new()
    }
}

#[cfg(all(target_arch = "wasm32", target_os = "wasi"))]
#[derive(Debug)]
struct HostTcpStream {
    stream: WasiTcpStream,
}

#[cfg(all(target_arch = "wasm32", target_os = "wasi"))]
fn wasi_nslookup_numeric_serv(host: &str, port_str: &str) -> io::Result<Vec<std::net::SocketAddr>> {
    let mut hints = WasiAddrinfo::default();
    hints.ai_flags = WasiAiFlags::AiNumericServ;
    let mut sockaddrs = Vec::new();
    let mut sockbuffs = Vec::new();
    let mut ai_canonnames = Vec::new();
    let addrinfos = WasiAddrinfo::get_addrinfo(
        host,
        port_str,
        &hints,
        10,
        &mut sockaddrs,
        &mut sockbuffs,
        &mut ai_canonnames,
    )?;
    let mut r_addrs = Vec::new();
    for i in 0..addrinfos.len() {
        if addrinfos[i].ai_addrlen == 0 {
            continue;
        }
        if matches!(sockaddrs[i].family, WasiAddressFamily::Inet4) {
            let sockbuff = &sockbuffs[i];
            let parsed_port = u16::from_be_bytes([sockbuff[0], sockbuff[1]]);
            let ip = std::net::Ipv4Addr::new(sockbuff[2], sockbuff[3], sockbuff[4], sockbuff[5]);
            r_addrs.push(std::net::SocketAddr::V4(std::net::SocketAddrV4::new(ip, parsed_port)));
        }
    }
    Ok(r_addrs)
}

#[cfg(all(target_arch = "wasm32", target_os = "wasi"))]
impl HostTcpStream {
    fn connect(host: &str, port: u16, timeout_ms: i32) -> Result<Self, String> {
        let apply_timeouts = |mut stream: WasiTcpStream| -> Self {
            let timeout = std::time::Duration::from_millis(timeout_ms.max(1) as u64);
            let _ = stream.as_mut().set_recv_timeout(Some(timeout));
            let _ = stream.as_mut().set_send_timeout(Some(timeout));
            Self { stream }
        };

        // 1. 纯 IP 直接连接，不经过 sock_getaddrinfo
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            let addr = std::net::SocketAddr::new(ip, port);
            let stream = WasiTcpStream::connect(addr).map_err(|e| format!("connect({addr}): {e}"))?;
            return Ok(apply_timeouts(stream));
        }

        // 2. 优先使用空 service / 纯数字端口 / "0" 解析，规避精简容器缺少 /etc/services 导致
        //    wasmedge_wasi_socket 默认 nslookup(host, "http") 报 EAI_SERVICE (os error 85) 的问题
        let port_str = port.to_string();
        let mut last_err = String::new();
        for svc in ["", port_str.as_str(), "0", "http"] {
            match wasi_nslookup(host, svc) {
                Ok(addrs) if !addrs.is_empty() => {
                    for mut addr in addrs {
                        addr.set_port(port);
                        match WasiTcpStream::connect(addr) {
                            Ok(stream) => return Ok(apply_timeouts(stream)),
                            Err(e) => last_err = format!("connect({addr}): {e}"),
                        }
                    }
                }
                Ok(_) => {
                    if last_err.is_empty() {
                        last_err = format!("nslookup({host}, {svc:?}): empty");
                    }
                }
                Err(e) => {
                    last_err = format!("nslookup({host}, {svc:?}): {e}");
                }
            }
        }

        // 3. 显式带 AiNumericServ 标志调用 sock_getaddrinfo(host, port_str)
        match wasi_nslookup_numeric_serv(host, &port_str) {
            Ok(addrs) if !addrs.is_empty() => {
                for mut addr in addrs {
                    addr.set_port(port);
                    match WasiTcpStream::connect(addr) {
                        Ok(stream) => return Ok(apply_timeouts(stream)),
                        Err(e) => last_err = format!("connect({addr}): {e}"),
                    }
                }
            }
            Ok(_) => {}
            Err(e) => {
                last_err = format!("getaddrinfo_numserv({host}, {port_str}): {e}");
            }
        }

        // 4. Docker 容器内嵌 DNS 兜底 (127.0.0.11:53)，绕开宿主机 sock_getaddrinfo 异常
        if let Ok(addrs) = wasi_nslookup_with_dns_server("127.0.0.11:53", host, "") {
            for mut addr in addrs {
                addr.set_port(port);
                if let Ok(stream) = WasiTcpStream::connect(addr) {
                    return Ok(apply_timeouts(stream));
                }
            }
        }

        Err(if last_err.is_empty() {
            format!("无法解析并连接 {host}:{port}")
        } else {
            last_err
        })
    }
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
        let stream = TcpStream::connect_timeout(&addr, timeout).map_err(|e| e.to_string())?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let _ = stream.set_nodelay(true);
        Ok(Self { stream })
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
        Ok(())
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

#[derive(Debug)]
struct RawHttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    final_url: String,
}

#[derive(Debug)]
struct HttpTextResponse {
    status: u16,
    text: String,
    headers: Vec<(String, String)>,
    final_url: String,
    is_image_magic: bool,
}

fn has_image_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(b"GIF87a")
        || bytes.starts_with(b"GIF89a")
        || bytes.starts_with(b"\x89PNG\r\n\x1a\n")
        || bytes.starts_with(&[0xFF, 0xD8, 0xFF])
        || (bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP")
}

fn has_member_auth_cookies(cookies: &[LoginCookie]) -> bool {
    let has_id = cookies
        .iter()
        .any(|c| c.name == "ipb_member_id" && !c.value.trim().is_empty());
    let has_pass = cookies
        .iter()
        .any(|c| c.name == "ipb_pass_hash" && !c.value.trim().is_empty());
    has_id && has_pass
}

fn is_cookie_expired_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    err.contains("Cookie 已失效")
        || err.contains("更新 Cookie")
        || lower.contains("cookies expired")
        || lower.contains("cookie (igneous) expired")
        || lower.contains("sad panda")
        || lower.contains("update your cookies")
}

fn is_exhentai_url(url: &str) -> bool {
    Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
        .map(|h| h == "exhentai.org" || h.ends_with(".exhentai.org"))
        .unwrap_or(false)
}

fn is_login_redirect_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.contains("forums.e-hentai.org")
        || lower.contains("bounce_login.php")
        || lower.contains("act=login")
}

fn set_cookie_clears_or_invalidates(header_val: &str, cookie_name: &str) -> bool {
    let mut parts = header_val.split(';');
    let Some(first) = parts.next() else {
        return false;
    };
    let Some((raw_name, raw_val)) = first.split_once('=') else {
        return false;
    };
    if !raw_name.trim().eq_ignore_ascii_case(cookie_name) {
        return false;
    }
    let val_lower = raw_val.trim().trim_matches('"').to_ascii_lowercase();
    if matches!(val_lower.as_str(), "" | "deleted" | "mystery" | "expired" | "0") {
        return true;
    }
    parts.any(|attr| {
        let a = attr.trim().to_ascii_lowercase();
        a == "max-age=0" || (a.starts_with("expires=") && a.contains("1970"))
    })
}

fn is_ip_banned_body(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("ip address has been temporarily banned")
        || lower.contains("ip address has been permanently banned")
        || lower.contains("your ip address has been")
        || lower.contains("this ip address has been")
        || lower.contains("banned due to an excessive")
}

fn extract_ip_ban_remaining(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let needle = "the ban expires in ";
    let idx = lower.find(needle)?;
    let tail = &text[idx + needle.len()..];
    let remain = tail
        .split(['\r', '\n', '.', '<'])
        .next()
        .unwrap_or("")
        .trim();
    if remain.is_empty() {
        None
    } else {
        Some(remain.to_string())
    }
}

fn format_ip_banned_error(text: &str) -> String {
    if let Some(remain) = extract_ip_ban_remaining(text) {
        format!(
            "当前 IP 因请求过于频繁被 E-Hentai 临时封禁（剩余 {remain}，请更换代理节点或等待解封） / Temporarily banned from EH due to excessive request rate (expires in {remain})."
        )
    } else {
        "当前 IP 因请求过于频繁被 E-Hentai 临时封禁（请更换代理节点或等待解封） / Temporarily banned from EH for excessive pageloads."
            .to_string()
    }
}

fn detect_cookie_expired_reason(
    request_url: &str,
    final_url: &str,
    status: u16,
    headers: &[(String, String)],
    body_text: &str,
    is_image_magic: bool,
    sent_cookies: &[LoginCookie],
) -> Option<String> {
    if is_ip_banned_body(body_text) {
        return None;
    }

    let is_ex = is_exhentai_url(request_url) || is_exhentai_url(final_url);
    let has_member = has_member_auth_cookies(sent_cookies);

    // 1. 服务端通过 Set-Cookie 明确撤销或驳回凭据（igneous=mystery/expired 或 ipb_*=deleted）
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("Set-Cookie") {
            continue;
        }
        if is_ex && set_cookie_clears_or_invalidates(v, "igneous") {
            return Some(
                "ExHentai Cookie (igneous) 已失效或无里站权限，请前往 ehlogin 插件更新 Cookie / ExHentai cookie (igneous) expired or invalid, please update your cookies in ehlogin"
                    .to_string(),
            );
        }
        if has_member
            && (set_cookie_clears_or_invalidates(v, "ipb_member_id")
                || set_cookie_clears_or_invalidates(v, "ipb_pass_hash"))
        {
            return Some(
                "E-Hentai/ExHentai 登录 Cookie 已失效，请前往 ehlogin 插件更新 Cookie / E-Hentai login cookies expired, please update your cookies in ehlogin"
                    .to_string(),
            );
        }
    }

    // 2. 重定向至登录页
    if is_login_redirect_url(final_url)
        || header_value(headers, "Location")
            .map(is_login_redirect_url)
            .unwrap_or(false)
    {
        return Some(
            "E-Hentai/ExHentai Cookie 已失效（已跳转登录页），请前往 ehlogin 插件更新 Cookie / E-Hentai cookies expired (redirected to login), please update your cookies in ehlogin"
                .to_string(),
        );
    }

    // 3. 页面明确提示需要登录
    if body_text.contains("You need to be logged in to view this page.")
        || body_text.contains("This page requires you to log on.")
        || body_text.contains("You must be logged in to view this page")
    {
        return Some(
            "E-Hentai/ExHentai Cookie 已失效或未登录，请前往 ehlogin 插件更新 Cookie / E-Hentai login cookies expired or invalid, please update your cookies in ehlogin"
                .to_string(),
        );
    }

    // 4. 里站 ExHentai 典型失效特征：Sad Panda 图片、200 空白页、401/403 拒绝访问
    if is_ex {
        let content_type_is_image = header_value(headers, "Content-Type")
            .map(|ct| ct.trim().to_ascii_lowercase().starts_with("image/"))
            .unwrap_or(false);
        if content_type_is_image || is_image_magic {
            return Some(
                "ExHentai Cookie 已失效（触发 Sad Panda 图片拦截），请前往 ehlogin 插件更新 Cookie / ExHentai cookies expired (Sad Panda image), please update your cookies in ehlogin"
                    .to_string(),
            );
        }
        if (200..300).contains(&status) && body_text.trim().is_empty() {
            return Some(
                "ExHentai Cookie 已失效（返回空白页 / Sad Panda），请前往 ehlogin 插件更新 Cookie / ExHentai cookies expired (blank page / Sad Panda), please update your cookies in ehlogin"
                    .to_string(),
            );
        }
        if status == 401 || status == 403 {
            return Some(format!(
                "ExHentai Cookie 已失效或无权限访问 (HTTP {status})，请前往 ehlogin 插件更新 Cookie / ExHentai cookies expired or unauthorized (HTTP {status}), please update your cookies in ehlogin"
            ));
        }
    }

    None
}

fn probe_cookie_expiry_after_empty_search(
    domain: &str,
    cookies: &[LoginCookie],
) -> Option<String> {
    let probe_url = if domain.starts_with("https://exhentai.org") {
        "https://exhentai.org/"
    } else {
        "https://e-hentai.org/uconfig.php"
    };
    let resp = HostBridge::http_fetch("GET", probe_url, None, cookies, &[]).ok()?;
    detect_cookie_expired_reason(
        probe_url,
        &resp.final_url,
        resp.status as u16,
        &resp.headers,
        &resp.text,
        resp.is_image_magic,
        cookies,
    )
}

fn http_request_text_follow_redirects(
    method: &str,
    url: &str,
    body: Option<&[u8]>,
    referer: Option<&str>,
    cookies: &[LoginCookie],
    extra_headers: &[(String, String)],
) -> Result<HttpTextResponse, String> {
    let response =
        http_request_bytes_follow_redirects(method, url, body, referer, cookies, extra_headers)?;
    let is_image_magic = has_image_magic(&response.body);
    Ok(HttpTextResponse {
        status: response.status,
        text: String::from_utf8_lossy(&response.body).to_string(),
        headers: response.headers,
        final_url: response.final_url,
        is_image_magic,
    })
}

const TLS_CERT_CACHE_TTL_SECS: u64 = 6 * 3600;
const TLS_CERT_CACHE_KEY_PREFIX: &str = "tls_cert_cache:";

static TLS_CERT_CACHE_ENABLED: AtomicBool = AtomicBool::new(true);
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

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn compute_cert_chain_fingerprint(
    host: &str,
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
) -> String {
    let mut payload = Vec::with_capacity(host.len() + end_entity.as_ref().len() + 256);
    payload.extend_from_slice(host.as_bytes());
    payload.push(0);
    payload.extend_from_slice(&(end_entity.as_ref().len() as u32).to_be_bytes());
    payload.extend_from_slice(end_entity.as_ref());
    for cert in intermediates {
        payload.extend_from_slice(&(cert.as_ref().len() as u32).to_be_bytes());
        payload.extend_from_slice(cert.as_ref());
    }
    let digest = sha256_bytes(&payload);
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
    // 禁用跨连接 TLS 会话票据复用（Session Ticket），避免部分代理节点/中间盒在第二次握手时触发 UnexpectedEof；
    // 跨任务加速通过上方 CachedWebPkiCertVerifier 持久化已验签的证书链指纹实现。
    config.resumption = rustls::client::Resumption::disabled();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
});

const NETWORK_RETRY_DELAYS: &[Duration] = &[Duration::from_secs(2), Duration::from_secs(5)];
const COMMENT_RETRY_DELAYS: &[Duration] = &[Duration::from_secs(2)];

fn is_transient_network_error(status: u16, body: &[u8]) -> bool {
    if status == 502 || status == 504 {
        return true;
    }
    if status == 503 {
        let text = String::from_utf8_lossy(body);
        if !is_ip_banned_body(&text) {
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
        || lower.contains("os error 83")
        || lower.contains("os error 84")
        || lower.contains("os error 85")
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
        ) {
            Ok(resp) => {
                if is_transient_network_error(resp.status, &resp.body) && attempt < retry_delays.len() {
                    let delay = retry_delays[attempt];
                    attempt += 1;
                    HostBridge::log(
                        2,
                        &format!(
                            "E-Hentai 网络响应异常 (HTTP {})，将在 {} 后进行第 {}/{} 次重试...",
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
                            "E-Hentai 网络连接失败 ({e})，将在 {} 后进行第 {}/{} 次重试...",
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

fn http_request_bytes_follow_redirects(
    method: &str,
    url: &str,
    body: Option<&[u8]>,
    referer: Option<&str>,
    cookies: &[LoginCookie],
    extra_headers: &[(String, String)],
) -> Result<RawHttpResponse, String> {
    http_request_with_policy(
        method,
        url,
        body,
        referer,
        cookies,
        extra_headers,
        DEFAULT_TIMEOUT_MS,
        NETWORK_RETRY_DELAYS,
    )
}

fn http_request_bytes_follow_redirects_internal(
    method: &str,
    url: &str,
    body: Option<&[u8]>,
    referer: Option<&str>,
    cookies: &[LoginCookie],
    extra_headers: &[(String, String)],
    timeout_ms: i32,
) -> Result<RawHttpResponse, String> {
    let mut current_method = method.to_ascii_uppercase();
    let mut current_url = url.to_string();
    let mut current_body = body.map(|v| v.to_vec());
    let mut current_headers = extra_headers.to_vec();
    let mut hop_set_cookies: Vec<(String, String)> = Vec::new();

    for _ in 0..=MAX_REDIRECTS {
        let mut resp = http_request_once(
            &current_method,
            &current_url,
            current_body.as_deref(),
            referer,
            cookies,
            &current_headers,
            timeout_ms,
        )?;
        resp.final_url = current_url.clone();
        if !is_redirect_status(resp.status) {
            if !hop_set_cookies.is_empty() {
                resp.headers.extend(hop_set_cookies);
            }
            return Ok(resp);
        }
        for (k, v) in &resp.headers {
            if k.eq_ignore_ascii_case("Set-Cookie") {
                hop_set_cookies.push((k.clone(), v.clone()));
            }
        }
        let Some(location) = header_value(&resp.headers, "Location") else {
            if !hop_set_cookies.is_empty() {
                resp.headers.extend(hop_set_cookies);
            }
            return Ok(resp);
        };
        let base = Url::parse(&current_url).map_err(|e| e.to_string())?;
        let resolved = base.join(location).map_err(|e| e.to_string())?;
        if resp.status == 303 || ((resp.status == 301 || resp.status == 302) && current_method == "POST")
        {
            current_method = "GET".to_string();
            current_body = None;
            current_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("Content-Type"));
        }
        current_url = resolved.to_string();
    }
    Err(format!("too many redirects while requesting {url}"))
}

#[derive(Default)]
struct HttpKeepAlivePool {
    connections: std::collections::HashMap<(String, String, u16), HttpStream>,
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

    fn clear(&mut self) {
        self.connections.clear();
    }
}

fn clear_http_keep_alive_pool() {
    HTTP_KEEP_ALIVE_POOL.with(|pool| pool.borrow_mut().clear());
}

fn should_use_keep_alive_pool(method: &str, body: Option<&[u8]>) -> bool {
    if method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD") {
        return true;
    }
    // Small JSON API POSTs (e.g. api.e-hentai.org/api.php) safely reuse persistent connections,
    // while large multipart image uploads use a dedicated connection to avoid stale-socket overhead.
    body.map(|v| v.len()).unwrap_or(0) <= 64 * 1024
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
        if method.eq_ignore_ascii_case("POST") {
            req.extend_from_slice(b"Accept: application/json, */*\r\n");
        } else {
            req.extend_from_slice(b"Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n");
        }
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
        .map_err(|e| format!("TLS 握手/写入 {host}:{port} 失败 / TLS/write to {host}:{port} failed: {e}"))?;
    if let Some(v) = body {
        if !v.is_empty() {
            stream
                .write_all(v)
                .map_err(|e| format!("发送请求体至 {host}:{port} 失败 / Body write to {host}:{port} failed: {e}"))?;
        }
    }
    stream
        .flush()
        .map_err(|e| format!("刷新连接 {host}:{port} 失败 / Flush to {host}:{port} failed: {e}"))?;
    read_http_response_with_keep_alive(stream)
        .map_err(|e| format!("读取 {host}:{port} 响应失败 / Read response from {host}:{port} failed: {e}"))
}

fn http_request_once(
    method: &str,
    url: &str,
    body: Option<&[u8]>,
    referer: Option<&str>,
    cookies: &[LoginCookie],
    extra_headers: &[(String, String)],
    timeout_ms: i32,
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
    let use_pool = should_use_keep_alive_pool(method, body);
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
        use_pool,
    );

    if use_pool {
        let pooled = HTTP_KEEP_ALIVE_POOL.with(|pool| pool.borrow_mut().take(&scheme, &host, port));
        if let Some(mut pooled_stream) = pooled {
            if let Ok((mut resp, can_keep_alive)) =
                send_http_request_on_stream(&mut pooled_stream, &host, port, &req, body)
            {
                if can_keep_alive {
                    HTTP_KEEP_ALIVE_POOL
                        .with(|pool| pool.borrow_mut().put(&scheme, &host, port, pooled_stream));
                }
                resp.final_url = url.to_string();
                return Ok(resp);
            }
            // Stale pooled socket closed by server/proxy; fall through and establish a fresh connection.
        }
    }

    let mut stream = connect_http_stream_with_timeout(&scheme, &host, port, timeout_ms)?;
    let (mut resp, can_keep_alive) = send_http_request_on_stream(&mut stream, &host, port, &req, body)?;
    if use_pool && can_keep_alive {
        HTTP_KEEP_ALIVE_POOL.with(|pool| pool.borrow_mut().put(&scheme, &host, port, stream));
    }
    resp.final_url = url.to_string();
    Ok(resp)
}

fn connect_http_stream_with_timeout(scheme: &str, host: &str, port: u16, timeout_ms: i32) -> Result<HttpStream, String> {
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
    if scheme.eq_ignore_ascii_case("https") {
        set_last_tls_cert_cache_status("off");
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
                            "TLS 握手失败 ({host}:{port}): unexpected EOF / TLS handshake failed"
                        ));
                    }
                }
                Err(e) => {
                    if take_last_tls_cert_cache_status() == "hit" {
                        evict_tls_cert_cache_host(host);
                    }
                    return Err(format!(
                        "TLS 握手失败 ({host}:{port}): {e} / TLS handshake failed: {e}"
                    ));
                }
            }
        }
        let _ = take_last_tls_cert_cache_status();
        Ok(HttpStream::Tls(tls_stream))
    } else if scheme.eq_ignore_ascii_case("http") {
        Ok(HttpStream::Plain(tcp))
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
            return Err("代理在返回 CONNECT 响应前关闭了连接 / Proxy closed before CONNECT response".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 64 * 1024 {
            return Err("代理 CONNECT 响应头过大 / Proxy CONNECT response too large".to_string());
        }
    };
    let (status, _) = parse_response_headers(&buf[..header_end])?;
    if !(200..300).contains(&status) {
        return Err(format!("代理 CONNECT 隧道建立失败 (HTTP {status}) / Proxy CONNECT failed: HTTP {status}"));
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
    exact_framing_read: bool,
) -> bool {
    if !http_ver.eq_ignore_ascii_case("HTTP/1.1") {
        return false;
    }
    if header_indicates_connection_close(headers) {
        return false;
    }
    if status == 204 || status == 304 {
        return exact_framing_read;
    }
    exact_framing_read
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
            return Err("收到响应头前连接已关闭 / Connection closed before response headers".to_string());
        }
        if buf.len() + n > MAX_HTTP_HEADER_BYTES {
            return Err("HTTP response headers too large".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let header_bytes = &buf[..header_end];
    let pending = buf[header_end + 4..].to_vec();
    let (http_ver, status, headers) = parse_response_headers_with_version(header_bytes)?;
    let (body, exact_framing_read) = if status == 204 || status == 304 {
        (Vec::new(), pending.is_empty())
    } else {
        read_response_body_with_framing(stream, &headers, pending)?
    };
    let can_keep_alive =
        response_framing_allows_keep_alive(&http_ver, status, &headers, exact_framing_read);
    Ok((RawHttpResponse { status, headers, body, final_url: String::new() }, can_keep_alive))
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

fn read_chunked_response_body_with_framing<R: Read>(
    stream: &mut R,
    mut pending: Vec<u8>,
) -> Result<(Vec<u8>, bool), String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 16 * 1024];

    let read_more = |stream: &mut R, buf: &mut [u8]| -> Result<usize, String> {
        match stream.read(buf) {
            Ok(n) => Ok(n),
            Err(e) => {
                if is_tls_close_notify_eof(&e) {
                    return Ok(0);
                }
                Err(e.to_string())
            }
        }
    };

    loop {
        let line = loop {
            if let Some(line) = extract_line_crlf(&mut pending) {
                break line;
            }
            let n = read_more(stream, &mut buf)?;
            if n == 0 {
                if pending.is_empty() {
                    return Ok((out, false));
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
            // Drain optional trailer lines up to the terminating empty CRLF line so the
            // persistent HTTP/1.1 connection stays cleanly aligned for the next request.
            let clean_end = loop {
                if let Some(trailer_line) = extract_line_crlf(&mut pending) {
                    if trailer_line.is_empty() {
                        break pending.is_empty();
                    }
                    continue;
                }
                let n = read_more(stream, &mut buf)?;
                if n == 0 {
                    break false;
                }
                if pending.len() + n > MAX_HTTP_HEADER_BYTES {
                    return Err("chunked HTTP trailers too large".to_string());
                }
                pending.extend_from_slice(&buf[..n]);
            };
            return Ok((out, clean_end));
        }

        if out.len() + size > MAX_HTTP_BODY_BYTES {
            return Err("chunked HTTP body too large".to_string());
        }
        let needed = size + 2;
        while pending.len() < needed {
            let n = read_more(stream, &mut buf)?;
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
        } else {
            return Ok((out, false));
        }
    }
}

fn read_response_body_with_framing(
    stream: &mut HttpStream,
    headers: &[(String, String)],
    pending: Vec<u8>,
) -> Result<(Vec<u8>, bool), String> {
    if is_chunked(headers) {
        return read_chunked_response_body_with_framing(stream, pending);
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

#[cfg(not(target_arch = "wasm32"))]
fn resolve_socket_addr(host: &str, port: u16) -> Result<SocketAddr, String> {
    let mut addrs = format!("{host}:{port}").to_socket_addrs().map_err(|e| e.to_string())?;
    addrs
        .next()
        .ok_or_else(|| format!("failed to resolve host: {host}:{port}"))
}

fn normalize_target_type(raw: &str, params: &Value) -> String {
    let from_input = raw.trim().to_ascii_lowercase();
    if !from_input.is_empty() {
        return from_input;
    }
    param_string(params, "__target_type").to_ascii_lowercase()
}

fn is_collection_target_type(target_type: &str) -> bool {
    matches!(target_type, "tankoubon" | "tank")
}

fn settings_from_params(params: &Value) -> Settings {
    Settings {
        lang: param_string(params, "lang"),
        usethumbs: param_bool(params, "usethumbs"),
        usesimilarity: param_bool_or(params, "usesimilarity", false),
        search_gid: param_bool(params, "search_gid"),
        enablepanda: param_bool(params, "enablepanda"),
        keep_local_title: param_bool(params, "keep_local_title"),
        smart_lang_match: param_bool(params, "smart_lang_match"),
        jpntitle: param_bool_or(params, "jpntitle", false),
        additionaltags: param_bool(params, "additionaltags"),
        fetch_uploader_comment: param_bool_or(params, "fetch_uploader_comment", false),
        expunged: param_bool(params, "expunged"),
        debug: param_bool(params, "debug"),
    }
}

fn param_bool(params: &Value, key: &str) -> bool {
    param_bool_or(params, key, false)
}

fn param_bool_or(params: &Value, key: &str, default: bool) -> bool {
    match params.get(key) {
        Some(Value::Bool(value)) => *value,
        Some(Value::Number(value)) => value.as_i64().unwrap_or_default() != 0,
        Some(Value::String(value)) => matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "y" | "on"
        ),
        None => default,
        _ => default,
    }
}

fn param_string(params: &Value, key: &str) -> String {
    params
        .get(key)
        .and_then(value_to_string)
        .unwrap_or_default()
        .trim()
        .to_string()
}

fn metadata_object_clone(value: &Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map.clone(),
        _ => Map::new(),
    }
}

fn metadata_title(value: &Value) -> String {
    value.get("title")
        .and_then(value_to_string)
        .map(|s| s.nfc().collect::<String>())
        .unwrap_or_default()
}

fn metadata_description(value: &Value) -> String {
    value.get("description")
        .and_then(value_to_string)
        .unwrap_or_default()
}

fn metadata_thumbnail_hash(value: &Value) -> String {
    value.get("thumbnail_hash")
        .and_then(value_to_string)
        .unwrap_or_default()
}

fn metadata_tags_csv(value: &Value) -> String {
    value.get("tags")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(value_to_string)
                .map(|s| s.nfc().collect::<String>())
                .filter(|value| !value.trim().is_empty())
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default()
}

fn metadata_assets_array(value: &Value) -> Value {
    value.get("assets").cloned().unwrap_or_else(|| Value::Array(Vec::new()))
}

fn tags_array_from_csv(csv: &str) -> Value {
    Value::Array(
        csv.split(',')
            .map(|part| part.trim())
            .filter(|part| !part.is_empty())
            .map(|part| Value::String(part.to_string()))
            .collect(),
    )
}

static RE_ONESHOT_URL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"/g/(\d+)/([0-9A-Za-z]+)/?").unwrap());
static RE_ONESHOT_PAIR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\d+)/([0-9A-Za-z]+)/?$").unwrap());

fn parse_oneshot_gallery(raw: &str) -> Option<GalleryMatch> {
    if let Some(caps) = RE_ONESHOT_URL.captures(raw) {
        let gid = caps.get(1)?.as_str();
        let token = caps.get(2)?.as_str();
        return Some(GalleryMatch {
            gid: gid.to_string(),
            token: token.to_string(),
        });
    }
    if let Some(caps) = RE_ONESHOT_PAIR.captures(raw.trim()) {
        let gid = caps.get(1)?.as_str();
        let token = caps.get(2)?.as_str();
        return Some(GalleryMatch {
            gid: gid.to_string(),
            token: token.to_string(),
        });
    }
    None
}

fn value_to_string(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(if *flag { "true" } else { "false" }.to_string()),
        _ => None,
    }
}

fn is_http_success(response: &HttpResponseData) -> bool {
    response.ok || (200..300).contains(&response.status)
}

fn debug_log(enabled: bool, message: &str, meta: Value) {
    if enabled {
        log_with_level(0, message, meta);
    }
}

fn log_with_level(level: i32, message: &str, meta: Value) {
    let rendered = serde_json::to_string(&meta).unwrap_or_else(|_| "{}".to_string());
    let final_message = if rendered == "{}" {
        message.to_string()
    } else {
        format!("{message} {rendered}")
    };
    HostBridge::log(level, &final_message);
}

fn abbreviate_value(value: &str, prefix_len: usize) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let abbreviated = trimmed.chars().take(prefix_len).collect::<String>();
    if trimmed.chars().count() > prefix_len {
        format!("{abbreviated}…")
    } else {
        abbreviated
    }
}

fn truncate_for_log(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}

static RE_HTML_ENTITY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"&(#[xX][0-9a-fA-F]+|#\d+|[a-zA-Z]+);").unwrap()
});

// 通用正则实体解码器：完整解析十六进制数字实体、十进制数字实体以及常用命名实体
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
    .into_owned()
}

fn ensure_info_bytes(state: &mut PluginState) {
    if state.info.is_empty() {
        state.info = serde_json::to_vec(&plugin_info_json()).unwrap_or_else(|_| b"{}".to_vec());
    }
}

fn clear_runtime_buffers() {
    clear_http_keep_alive_pool();
    STATE.with(|state| {
        let mut state = state.borrow_mut();
        state.result.clear();
        state.error.clear();
    });
}

fn set_error_and_zero(message: String) -> i32 {
    HostBridge::log(0, &message);
    STATE.with(|state| {
        let mut state = state.borrow_mut();
        state.result.clear();
        state.error = message.into_bytes();
    });
    0
}

unsafe fn read_guest_bytes<'a>(ptr: i32, len: i32) -> &'a [u8] {
    if ptr == 0 || len <= 0 {
        return &[];
    }
    unsafe { slice::from_raw_parts(ptr as *const u8, len as usize) }
}

#[cfg(test)]
#[path = "ehentai_tests.rs"]
mod ehentai_unit_tests;

#[cfg(test)]
mod similarity_search_tests {
    use super::*;

    #[test]
    fn test_host_export_path_to_wasi_candidates() {
        let mapped = host_export_path_to_wasi_candidates(
            "/app/data/cache/plugins/ehentai/cache/ARC123/cover_upload.jpg",
            "ARC123",
        );
        assert_eq!(
            mapped[0],
            "/plugin/cache/ARC123/cover_upload.jpg"
        );
        assert!(mapped.contains(&"/app/data/cache/plugins/ehentai/cache/ARC123/cover_upload.jpg".to_string()));
    }

    #[test]
    fn test_detect_image_filename_and_mime_by_magic_bytes() {
        assert_eq!(
            detect_image_filename_and_mime("/tmp/unknown", b"\x89PNG\r\n\x1a\n1234"),
            ("cover.png".to_string(), "image/png")
        );
        assert_eq!(
            detect_image_filename_and_mime("/tmp/unknown", &[0xFF, 0xD8, 0xFF, 0xE0]),
            ("cover.jpg".to_string(), "image/jpeg")
        );
        assert_eq!(
            detect_image_filename_and_mime("/tmp/unknown", b"RIFF0000WEBP"),
            ("cover.webp".to_string(), "image/webp")
        );
        assert_eq!(
            detect_image_filename_and_mime("/tmp/unknown", b"GIF89a..."),
            ("cover.gif".to_string(), "image/gif")
        );
    }

    #[test]
    fn test_build_image_lookup_multipart_fields() {
        let body = build_image_lookup_multipart(
            "TESTBOUNDARY",
            "cover.jpg",
            "image/jpeg",
            b"FAKEJPEG",
            true,
            true,
        );
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("name=\"sfile\"; filename=\"cover.jpg\""));
        assert!(text.contains("Content-Type: image/jpeg\r\n\r\nFAKEJPEG\r\n"));
        assert!(text.contains("name=\"f_sfile\"\r\n\r\nFile Search\r\n"));
        assert!(text.contains("name=\"fs_similar\"\r\n\r\non\r\n"));
        assert!(text.contains("name=\"fs_covers\"\r\n\r\non\r\n"));
        assert!(text.contains("name=\"fs_exp\"\r\n\r\non\r\n"));
        assert!(text.ends_with("--TESTBOUNDARY--\r\n"));

        // 当 similar_all_pages 开启（covers_only = false）且不包含下架时，不带 fs_covers 和 fs_exp
        let body_all = build_image_lookup_multipart(
            "TESTBOUNDARY",
            "cover.jpg",
            "image/jpeg",
            b"FAKEJPEG",
            false,
            false,
        );
        let text_all = String::from_utf8_lossy(&body_all);
        assert!(text_all.contains("name=\"fs_similar\"\r\n\r\non\r\n"));
        assert!(!text_all.contains("name=\"fs_covers\""));
        assert!(!text_all.contains("name=\"fs_exp\""));
    }

    #[test]
    fn test_extract_valid_shash_redirect_url() {
        // 空 f_shash 必须被拦截，防止误抓首页
        assert_eq!(
            extract_valid_shash_redirect_url(
                "https://upld.e-hentai.org/image_lookup.php",
                "https://e-hentai.org/?f_shash=&fs_from="
            ),
            None
        );
        assert_eq!(
            extract_valid_shash_redirect_url(
                "https://exhentai.org/upload/image_lookup.php",
                "https://exhentai.org/?f_shash=&fs_from=cover.jpg"
            ),
            None
        );

        // 有效 40 位十六进制 f_shash 应正常解析
        let valid = extract_valid_shash_redirect_url(
            "https://upld.e-hentai.org/image_lookup.php",
            "https://e-hentai.org/?f_shash=4c6ad39fffcdefcb2cd35218a95395af2e5ad74d&fs_similar=on&fs_covers=on&fs_from=cover.jpg",
        );
        assert_eq!(
            valid.as_deref(),
            Some("https://e-hentai.org/?f_shash=4c6ad39fffcdefcb2cd35218a95395af2e5ad74d&fs_similar=on&fs_covers=on&fs_from=cover.jpg")
        );
    }

    #[test]
    fn test_similarity_settings_and_candidate_ranking_and_labels() {
        let params = json!({
            "usethumbs": true,
            "usesimilarity": true,
            "smart_lang_match": true
        });
        let settings = settings_from_params(&params);
        assert!(settings.usethumbs);
        assert!(settings.usesimilarity);
        assert!(is_user_select_cancelled("ui.select cancelled by user"));
        assert!(!is_user_select_cancelled("FALLBACK_TO_SIMILARITY"));
        assert!(!is_user_select_cancelled("FALLBACK_TO_TITLE"));

        // 验证多候选按原有标题相似度 + 作者/语言/无修正/全彩等前后缀权重排序与分类打标
        let raw_title = "[白魚京] 皆の手 [中国翻訳] [無修正] [全彩]";
        let context = preprocess_title(raw_title);
        let expected_lang = detect_title_expected_lang(raw_title);

        let mut cands = vec![
            EhGalleryCandidate {
                gid: "1001".to_string(),
                token: "aaaaaaaaaa".to_string(),
                title: "[OtherArtist] Unrelated Book [English]".to_string(),
                title_jpn: "[別作者] 無関係の本".to_string(),
                tags: vec!["language:english".to_string()],
                ..Default::default()
            },
            // 同标题同作者但缺少无修正/全彩后缀
            EhGalleryCandidate {
                gid: "1002".to_string(),
                token: "bbbbbbbbbb".to_string(),
                title: "[Shirauokei] Mina no Te [Chinese]".to_string(),
                title_jpn: "[白魚京] 皆の手 [中国翻訳]".to_string(),
                tags: vec!["artist:shirauokei".to_string(), "language:chinese".to_string()],
                ..Default::default()
            },
            // 同标题同作者且命中无修正/全彩属性
            EhGalleryCandidate {
                gid: "1003".to_string(),
                token: "cccccccccc".to_string(),
                title: "[Shirauokei] Mina no Te [Chinese] [Decensored] [Full Color]".to_string(),
                title_jpn: "[白魚京] 皆の手 [中国翻訳] [無修正] [全彩]".to_string(),
                tags: vec![
                    "artist:shirauokei".to_string(),
                    "language:chinese".to_string(),
                    "language:translated".to_string(),
                    "other:uncensored".to_string(),
                    "other:full color".to_string(),
                ],
                ..Default::default()
            },
        ];

        for cand in cands.iter_mut() {
            cand.refresh_prep();
            let soft = score_eh_candidate_core(cand, &context, raw_title, expected_lang, &settings, false);
            let strict = score_eh_candidate_core(cand, &context, raw_title, expected_lang, &settings, true);
            let confirm = if strict > -90000 { 3000 } else { 0 };
            cand.score = soft + confirm;
            if context.has_real_work {
                cand.score += calculate_candidate_levenshtein_score(&context, &cand.title, &cand.title_jpn);
            }
        }
        cands.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| b.gid.cmp(&a.gid)));

        // 命中作者+中文+无修正+全彩的 1003 应排第 1，普通中文版 1002 排第 2，无关本 1001 垫底
        assert_eq!(cands[0].gid, "1003");
        assert_eq!(cands[1].gid, "1002");

        let combined = format!("{} {}", cands[0].title, cands[0].title_jpn);
        let (is_zh, _, _, _) = match_language_flags(&combined, &cands[0].tags);
        let (is_unc, _, is_colorized, _, _, _, _) = match_secondary_flags(&combined, &cands[0].tags);
        assert!(is_zh);
        assert!(is_unc);
        assert!(is_colorized);
    }

    #[test]
    fn test_http_keep_alive_and_streaming_chunked_decoder() {
        let cl_headers = vec![("Content-Length".to_string(), "128".to_string())];
        assert!(response_framing_allows_keep_alive("HTTP/1.1", 200, &cl_headers, true));
        assert!(!response_framing_allows_keep_alive("HTTP/1.0", 200, &cl_headers, true));
        let close_headers = vec![
            ("Content-Length".to_string(), "128".to_string()),
            ("Connection".to_string(), "close".to_string()),
        ];
        assert!(!response_framing_allows_keep_alive("HTTP/1.1", 200, &close_headers, true));

        // Clean chunked payload with extension + trailer + final CRLF -> reusable
        let raw_chunked = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: ok\r\n\r\n";
        let mut cursor = io::Cursor::new(&raw_chunked[..]);
        let (body, clean_end) =
            read_chunked_response_body_with_framing(&mut cursor, Vec::new()).unwrap();
        assert_eq!(body, b"hello world");
        assert!(clean_end);

        // Truncated trailer (EOF before final CRLF) -> decoded body returned, NOT reusable
        let raw_truncated = b"5\r\nhello\r\n0\r\n";
        let mut cursor2 = io::Cursor::new(&raw_truncated[..]);
        let (body2, clean_end2) =
            read_chunked_response_body_with_framing(&mut cursor2, Vec::new()).unwrap();
        assert_eq!(body2, b"hello");
        assert!(!clean_end2);

        // Large multipart uploads bypass pool, GET & small API POST use pool
        assert!(should_use_keep_alive_pool("GET", None));
        assert!(should_use_keep_alive_pool("POST", Some(b"{\"method\":\"gdata\"}")));
        let big = vec![0u8; 100 * 1024];
        assert!(!should_use_keep_alive_pool("POST", Some(&big)));
    }

    #[test]
    fn test_tls_cert_cache_param_and_sha256_fingerprint() {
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

        // FIPS 180-4 standard SHA-256 test vector for "abc"
        let digest = sha256_bytes(b"abc");
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let c1 = CertificateDer::from(vec![1u8, 2, 3, 4]);
        let fp1 = compute_cert_chain_fingerprint("e-hentai.org", &c1, &[]);
        let fp2 = compute_cert_chain_fingerprint("api.e-hentai.org", &c1, &[]);
        assert_eq!(fp1.len(), 64);
        assert_ne!(fp1, fp2);
    }

    #[test]
    fn test_volume_phrase_queries_cross_volume_guard_and_cover_urls() {
        // Short numeric/alphanumeric volume tokens are paired with preceding word as quoted E-Hentai phrase
        assert_eq!(
            extract_volume_phrase_queries("Neko Neko Note 4c"),
            vec!["\"Note 4c\""]
        );
        assert_eq!(
            extract_volume_phrase_queries("CL-orz 40"),
            vec!["\"orz 40\""]
        );
        assert_eq!(extract_volume_phrase_queries("Series 100"), vec!["\"Series 100\""]);

        // Cross-volume conflicts must be detected (4c vs Vol 1, 40 vs 41, 1 vs 10)
        assert!(has_conflicting_volume_runs("nekonekonote4c", "nekonekonote"));
        assert!(has_conflicting_volume_runs("clorz40", "clorz41"));
        assert!(has_conflicting_volume_runs("clorz1", "clorz10"));
        assert!(!has_conflicting_volume_runs("clorz04", "clorz4"));
        assert!(!has_conflicting_volume_runs("nekonekonote4c", "nekonekonote4c"));

        // Cover mirror fallback must prepend /t/ for s.exhentai.org
        let urls = build_cover_candidate_urls(
            "https://ehgt.org/3a/85/3a85e77d-jpg_250.jpg",
            true,
        );
        assert_eq!(urls[0], "https://ehgt.org/3a/85/3a85e77d-jpg_250.jpg");
        assert_eq!(urls[1], "https://s.exhentai.org/t/3a/85/3a85e77d-jpg_250.jpg");

        let info = plugin_info_json();
        let perms = info.get("permissions").and_then(Value::as_array).unwrap();
        assert!(perms.iter().any(|p| p.as_str() == Some("net=ehgt.org")));
        assert!(perms.iter().any(|p| p.as_str() == Some("net=s.exhentai.org")));
    }

    #[test]
    fn test_russian_and_other_foreign_language_badges_and_scoring() {
        let ru_title = "[Horizontal World (またのんき▼)] ラブ・イット・ワン (ブルーアーカイブ) [ロシア翻訳] [無修正] [DL版]";
        let ru_en = "[Horizontal World (Matanonki)] LOVE IT (Only) ONE | Полюби один раз (Blue Archive) [Russian] [Decensored] [Telegram_COHQTG] [Digital]";
        let combined = format!("{ru_en} {ru_title}");
        assert_eq!(
            format_candidate_language_badge(&combined, &["language:russian".to_string(), "language:translated".to_string()]),
            "【俄语/Russian】"
        );
        assert_eq!(format_candidate_language_badge(ru_title, &[]), "【俄语/Russian】");
        assert_eq!(format_candidate_language_badge(ru_en, &[]), "【俄语/Russian】");
        assert_eq!(format_candidate_language_badge("[Author] Title [フランス翻訳]", &[]), "【法语/French】");
        assert_eq!(format_candidate_language_badge("[Author] French Kiss [DL版]", &[]), "【日文/生肉】");
        assert_eq!(format_candidate_language_badge("[Author] Russian Roulette [DL版]", &[]), "【日文/生肉】");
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

        let query = "(C102) [Horizontal World (またのんき▼)] ラブ・イット・ワン (ブルーアーカイブ) [DL版]";
        let ctx = preprocess_title(query);
        let settings = settings_from_params(&json!({ "smart_lang_match": true }));
        let mut jp_cand = EhGalleryCandidate {
            gid: "2642617".to_string(),
            token: "aaa".to_string(),
            title: "[Horizontal World (Matanonki)] LOVE IT (Only) ONE (Blue Archive) [Digital]".to_string(),
            title_jpn: "[Horizontal World (またのんき▼)] ラブ・イット・ワン (ブルーアーカイブ) [DL版]".to_string(),
            tags: vec!["group:horizontal world".to_string(), "artist:matanonki".to_string()],
            ..Default::default()
        };
        let mut ru_cand = EhGalleryCandidate {
            gid: "3212999".to_string(),
            token: "bbb".to_string(),
            title: ru_en.to_string(),
            title_jpn: ru_title.to_string(),
            tags: vec![
                "group:horizontal world".to_string(),
                "artist:matanonki".to_string(),
                "language:russian".to_string(),
                "language:translated".to_string(),
            ],
            ..Default::default()
        };
        jp_cand.refresh_prep();
        ru_cand.refresh_prep();
        let jp_score = score_eh_candidate_core(&jp_cand, &ctx, query, ExpectedLang::Japanese, &settings, true);
        let ru_score = score_eh_candidate_core(&ru_cand, &ctx, query, ExpectedLang::Japanese, &settings, true);
        assert!(jp_score > ru_score + 3000);
    }

    #[test]
    fn test_ehwiki_short_word_merging_and_audit_fixes() {
        // 1. EHWiki Gallery Searching 4-priority short-word merging rules
        assert_eq!(
            build_safe_eh_query(&["a dick in a box".to_string()]),
            "\"a dick\" \"in a box\""
        );
        assert_eq!(
            build_safe_eh_query(&["novel ai".to_string()]),
            "\"novel ai\""
        );
        assert_eq!(
            build_safe_eh_query(&["ex on the ox".to_string()]),
            "\"ex on the ox\""
        );
        assert_eq!(
            build_safe_eh_query(&["9s artist:a 2b".to_string()]),
            "artist:a"
        );
        assert_eq!(
            build_safe_eh_query(&["artist:\"Distance\" Boku no Heroine ni Naru Hanashi".to_string()]),
            "artist:\"Distance\" Boku \"no Heroine\" \"ni Naru\" Hanashi"
        );

        // 2. High-confidence gate MUST NOT short-circuit on wrong volume even when [Group (Artist)] + lang >= 9400
        let raw_v2 = "[GroupName (ArtistName)] Great Series 2 [Chinese]";
        let ctx_v2 = preprocess_title(raw_v2);
        let settings = Settings {
            smart_lang_match: true,
            ..Default::default()
        };
        let mut cand_v1 = EhGalleryCandidate {
            gid: "2001".to_string(),
            title: "[GroupName (ArtistName)] Great Series 1 [Chinese]".to_string(),
            title_jpn: "[GroupName (ArtistName)] Great Series 1 [中国翻訳]".to_string(),
            tags: vec![
                "group:groupname".to_string(),
                "artist:artistname".to_string(),
                "language:chinese".to_string(),
            ],
            ..Default::default()
        };
        let mut cand_v2 = EhGalleryCandidate {
            gid: "2002".to_string(),
            title: "[GroupName (ArtistName)] Great Series 2 [Chinese]".to_string(),
            title_jpn: "[GroupName (ArtistName)] Great Series 2 [中国翻訳]".to_string(),
            tags: vec![
                "group:groupname".to_string(),
                "artist:artistname".to_string(),
                "language:chinese".to_string(),
            ],
            ..Default::default()
        };
        cand_v1.refresh_prep();
        cand_v2.refresh_prep();
        assert!(
            !eh_candidates_have_confident_match(&[cand_v1.clone()], &ctx_v2, raw_v2, ExpectedLang::Chinese, &settings),
            "Vol 1 MUST NOT prematurely trigger confident_hit when searching Vol 2"
        );
        assert!(
            eh_candidates_have_confident_match(&[cand_v2.clone()], &ctx_v2, raw_v2, ExpectedLang::Chinese, &settings),
            "Vol 2 MUST trigger confident_hit"
        );
        let s1 = score_eh_candidate(&cand_v1, &ctx_v2, raw_v2, ExpectedLang::Chinese, &settings);
        let s2 = score_eh_candidate(&cand_v2, &ctx_v2, raw_v2, ExpectedLang::Chinese, &settings);
        assert!(s1 > -90000, "Vol 1 should still enter candidate pool as same-series fallback");
        assert!(s2 > s1 + 4000, "Vol 2 must outscore Vol 1 decisively");

        // 3. Collection 1-3 / 1~3 priority: 1 > 2 > 3 > 4
        let (r1, rc1) = evaluate_volume_score(&VolumeSpec::Range(1, 3), &VolumeSpec::Single(1, None));
        let (r2, _) = evaluate_volume_score(&VolumeSpec::Range(1, 3), &VolumeSpec::Single(2, None));
        let (r3, _) = evaluate_volume_score(&VolumeSpec::Range(1, 3), &VolumeSpec::Single(3, None));
        let (r4, _) = evaluate_volume_score(&VolumeSpec::Range(1, 3), &VolumeSpec::Single(4, None));
        assert!(rc1 && r1 > r2 && r2 > r3 && r3 > r4);

        // 4. [Full Color] bracket detection, spaced version words, 1-char author, pure-Kanji bilingual split, dates
        let (_, _, is_col, _, _, _, _) = match_input_secondary_flags(&preprocess_title("[Artist] Work [Full Color]"), "[Artist] Work [Full Color]");
        assert!(is_col);
        assert!(!preprocess_title("[Artist] Patreon Vol 2 [2024]").has_real_work);
        assert!(!preprocess_title("[Artist] Fanbox Vol.1_v2").has_real_work);
        assert!(!preprocess_title("[Artist] 中国翻訳").has_real_work);
        assert!(!is_date_token("01-05"));
        assert_eq!(extract_date_marker("[Artist] Fanbox (2023-2024)").as_deref(), Some("2023 2024"));
        assert!(text_matches_name("[猫] 作品名", "猫作品名", "猫"));
        assert!(!text_matches_name("[別作者] 子猫の物語", "別作者子猫の物語", "猫"));
        let ctx_kanji = preprocess_title("[作者] 青梅竹马 | 幼馴染");
        assert_eq!(ctx_kanji.main_title, "幼馴染");
        assert_eq!(ctx_kanji.secondary_title.as_deref(), Some("青梅竹马"));
        // existing_tags must be ignored by resolve_search_artist
        assert!(resolve_search_artist("artist:stale_wrong_artist", &preprocess_title("纯标题无作者")).is_none());
    }

    #[test]
    fn test_cancel_and_deterministic_failures_non_retryable_while_network_errors_preserved() {
        let cancel_msg = format_ui_select_error("ui.select cancelled by user".to_string());
        assert!(cancel_msg.contains("任务已停止"));
        assert!(cancel_msg.to_ascii_lowercase().contains("task cancelled by user"));
        assert!(is_user_select_cancelled(&cancel_msg));

        let timeout_msg = format_ui_select_error("ui.select timeout: no response".to_string());
        assert!(timeout_msg.contains("任务已停止"));
        assert!(timeout_msg.to_ascii_lowercase().contains("task cancelled by user"));
        assert!(is_user_select_cancelled(&timeout_msg));

        // Deterministic misses & IP bans must stop immediately without Lanlu host auto-retry
        let miss = format_host_error_for_retry_policy(
            "E-Hentai 搜索结果为空，未找到匹配画廊 / No gallery found in search results".to_string(),
        );
        assert!(miss.contains("任务已停止"));

        let filter_miss = format_host_error_for_retry_policy(
            "EH 线上未找到符合最低匹配标准的结果（标题与作者均严重不符） / No E-Hentai candidates met the minimum match threshold (title and author mismatch)".to_string(),
        );
        assert!(filter_miss.contains("任务已停止"));

        let banned = format_host_error_for_retry_policy(
            "当前 IP 因请求过于频繁被 E-Hentai 临时封禁 / Temporarily banned from EH for excessive pageloads.".to_string(),
        );
        assert!(banned.contains("任务已停止"));

        // Transient network errors remain untouched so Lanlu host can still retry online connectivity hiccups
        let net_err = format_host_error_for_retry_policy(
            "E-Hentai 搜索请求失败 (HTTP 503) / HTTP 503: search failed".to_string(),
        );
        assert!(!net_err.contains("任务已停止"));
        assert_eq!(net_err, "E-Hentai 搜索请求失败 (HTTP 503) / HTTP 503: search failed");
    }

    #[test]
    fn test_four_cases_roman_sponsored_edition_and_artist_first() {
        let settings = Settings {
            smart_lang_match: true,
            ..Default::default()
        };
        let mk_cand = |gid: &str, title: &str, title_jpn: &str, tags: Vec<&str>| -> EhGalleryCandidate {
            let mut c = EhGalleryCandidate {
                gid: gid.to_string(),
                token: "abcdef1234".to_string(),
                title: title.to_string(),
                title_jpn: title_jpn.to_string(),
                tags: tags.into_iter().map(str::to_string).collect(),
                ..Default::default()
            };
            c.refresh_prep();
            c
        };

        // Case 1: Ⅲ == III, stripped during search so Tier 1 queries base title without Ⅲ, ranked #1 over I & IV
        let q1 = "[毛玉牛乳 (玉之けだま)] 全部君のせいだ。 Ⅲ [中国翻訳] [無修正] [DL版]";
        let ctx1 = preprocess_title(q1);
        assert_eq!(strip_variant_volume_for_search(&ctx1.main_title), "全部君のせいだ");
        assert_eq!(normalize_string("全部君のせいだ。 Ⅲ"), normalize_string("全部君のせいだ。III"));
        assert_eq!(extract_volume_spec_and_base("全部君のせいだ。 Ⅲ").0, VolumeSpec::Single(3, None));
        assert_eq!(extract_volume_spec_and_base("全部君のせいだ。III").0, VolumeSpec::Single(3, None));
        assert_eq!(extract_volume_spec_and_base("全部君のせいだ。I").0, VolumeSpec::Single(1, None));
        assert_eq!(extract_volume_spec_and_base("全部君のせいだ。IV").0, VolumeSpec::Single(4, None));
        let tq1 = build_eh_tier_queries(&ctx1);
        assert_eq!(tq1.tier1_queries, vec!["玉之けだま 全部君のせいだ"]);
        assert_eq!(tq1.group_tier1_queries, vec!["毛玉牛乳 全部君のせいだ"]);
        assert!(tq1.tier1_queries.iter().all(|q| !q.contains('Ⅲ')));

        let c1_i = mk_cand(
            "3591779",
            "[Kedama Gyuunyuu (Tamano Kedama)] Zenbu Kimi no Sei da. [Chinese] [無修正]",
            "[毛玉牛乳 (玉之けだま)] 全部君のせいだ。I [中国翻訳] [無修正]",
            vec!["group:kedama gyuunyuu", "artist:tamano kedama", "language:chinese"],
        );
        let c1_iii = mk_cand(
            "3596433",
            "[Kedama Gyuunyuu (Tamano Kedama)] Zenbu Kimi no Sei da. III [Chinese] [Decensored] [Digital]",
            "[毛玉牛乳 (玉之けだま)] 全部君のせいだ。III [中国翻訳] [無修正] [DL版]",
            vec!["group:kedama gyuunyuu", "artist:tamano kedama", "language:chinese"],
        );
        let c1_iv = mk_cand(
            "3182884",
            "[Kedama Milk (Tamano Kedama)] Zenbu Kimi no Sei da. IV [Chinese] [Digital]",
            "[毛玉牛乳 (玉之けだま)] 全部君のせいだ。IV [中国翻訳] [DL版]",
            vec!["group:kedama milk", "artist:tamano kedama", "language:chinese"],
        );
        assert!(!eh_candidates_have_confident_match(&[c1_i.clone(), c1_iv.clone()], &ctx1, q1, ExpectedLang::Chinese, &settings));
        assert!(eh_candidates_have_confident_match(&[c1_iii.clone()], &ctx1, q1, ExpectedLang::Chinese, &settings));
        let s1_i = score_eh_candidate(&c1_i, &ctx1, q1, ExpectedLang::Chinese, &settings);
        let s1_iii = score_eh_candidate(&c1_iii, &ctx1, q1, ExpectedLang::Chinese, &settings);
        let s1_iv = score_eh_candidate(&c1_iv, &ctx1, q1, ExpectedLang::Chinese, &settings);
        assert!(s1_iii > s1_i + 5000 && s1_iii > s1_iv + 5000);

        // Case 2: Sponsored pack with parenthesized subtitle `(blue archive only)` in candidate
        let q2 = "[ミモネル] Fanbox 2026.05.07 blue archive only [中国翻訳]";
        let ctx2 = preprocess_title(q2);
        let tq2 = build_eh_tier_queries(&ctx2);
        assert!(tq2.sponsored_fallback_queries.iter().any(|q| q == "ミモネル fanbox 2026"));
        let c2_right = mk_cand(
            "4100001",
            "[Fanbox] ミモネル (2026.05.07) (blue archive only) (chinese)",
            "[Fanbox] ミモネル (2026.05.07) (blue archive only) (chinese)",
            vec!["artist:mimonel", "parody:blue archive", "language:chinese"],
        );
        let c2_wrong_only = mk_cand(
            "4100002",
            "[Mimonel] Kyoufu! Kaidanya Joshikai no Ranchiki Sawagi | Terror! The Frolic Merrymaking of the Spook Shack's Girls-only",
            "[ミモネル] 恐怖!怪啖屋女子会の乱痴気騒ぎ♥ (ゼンレスゾーンゼロ) [英訳]",
            vec!["artist:mimonel", "language:english"],
        );
        assert!(eh_candidates_have_confident_match(&[c2_right.clone()], &ctx2, q2, ExpectedLang::Chinese, &settings));
        let s2_right = score_eh_candidate(&c2_right, &ctx2, q2, ExpectedLang::Chinese, &settings);
        let s2_wrong = score_eh_candidate(&c2_wrong_only, &ctx2, q2, ExpectedLang::Chinese, &settings);
        assert!(s2_right > 10000, "s2_right={s2_right}");
        assert!(s2_wrong < -90000, "Girls-only must be rejected, got {s2_wrong}");

        // Case 3: デジタル特装版 stripped, [暮想出版] -> Chinese, artist-first queries separated from group, single word 'Party' rejected
        let q3 = "[Vパン'sエクスタシー (左藤空気)] Corrupted Party ~堕ちた乙女達~ デジタル特装版 [暮想出版]";
        let ctx3 = preprocess_title(q3);
        assert!(!ctx3.main_title.contains("デジタル特装版"), "main_title={}", ctx3.main_title);
        assert_eq!(detect_title_expected_lang(q3), ExpectedLang::Chinese);
        let tq3 = build_eh_tier_queries(&ctx3);
        assert!(tq3.tier1_queries.iter().all(|q| q.starts_with("左藤空気") && !q.contains("デジタル特装版")));
        assert!(tq3.tier2_queries.iter().all(|q| q.starts_with("左藤空気") && !q.contains("デジタル特装版")));
        assert!(tq3.group_tier1_queries.iter().all(|q| q.contains("Vパン")));
        let c3_wrong_party = mk_cand(
            "1898735",
            "[Vpan's EXTASY (Satou Kuuki)] Netosis After Party [Digital]",
            "[Vパン'sエクスタシー (左藤空気)] ネトシス アフターシンドローム [DL版]",
            vec!["group:vpans extasy", "artist:satou kuuki"],
        );
        let c3_right = mk_cand(
            "4200001",
            "[Satou Kuuki] Corrupted party ~Ochita Otome-tachi~ [Chinese] [Digital]",
            "[左藤空気] Corrupted party～堕ちた乙女達～ [中国翻訳] [DL版]",
            vec!["artist:satou kuuki", "language:chinese"],
        );
        assert!(!eh_candidates_have_confident_match(&[c3_wrong_party.clone()], &ctx3, q3, ExpectedLang::Chinese, &settings));
        assert!(eh_candidates_have_confident_match(&[c3_right.clone()], &ctx3, q3, ExpectedLang::Chinese, &settings));
        assert!(score_eh_candidate(&c3_wrong_party, &ctx3, q3, ExpectedLang::Chinese, &settings) < -90000);
        assert!(score_eh_candidate(&c3_right, &ctx3, q3, ExpectedLang::Chinese, &settings) > 10000);

        // Case 4: [るなばれ (棗麗)] カヤ (ブルーアーカイブ) -> artist-first queries & exact match on [棗麗] solo gallery
        let q4 = "[るなばれ (棗麗)] カヤ (ブルーアーカイブ) [中国翻訳]";
        let ctx4 = preprocess_title(q4);
        let tq4 = build_eh_tier_queries(&ctx4);
        assert_eq!(tq4.tier1_queries, vec!["棗麗 カヤ"]);
        assert_eq!(tq4.tier3_queries, vec!["棗麗 ブルーアーカイブ"]);
        assert_eq!(tq4.group_tier1_queries, vec!["るなばれ カヤ"]);
        let c4_right = mk_cand(
            "4300001",
            "[Natsume Rei] Kaya (Blue Archive) [Chinese]",
            "[棗麗] カヤ (ブルーアーカイブ) [中国翻訳]",
            vec!["artist:natsume rei", "parody:blue archive", "language:chinese"],
        );
        assert!(eh_candidates_have_confident_match(&[c4_right.clone()], &ctx4, q4, ExpectedLang::Chinese, &settings));
        assert!(score_eh_candidate(&c4_right, &ctx4, q4, ExpectedLang::Chinese, &settings) > 10000);
    }

    #[test]
    fn test_cookie_expiry_detection_and_retry_policy() {
        let auth_cookies = vec![
            LoginCookie {
                name: "ipb_member_id".to_string(),
                value: "12345".to_string(),
                domain: "exhentai.org".to_string(),
                path: "/".to_string(),
            },
            LoginCookie {
                name: "ipb_pass_hash".to_string(),
                value: "abcdef".to_string(),
                domain: "exhentai.org".to_string(),
                path: "/".to_string(),
            },
            LoginCookie {
                name: "igneous".to_string(),
                value: "oldval".to_string(),
                domain: "exhentai.org".to_string(),
                path: "/".to_string(),
            },
        ];

        // 1. ExHentai Sad Panda image (Content-Type or GIF/PNG magic)
        let sad_img = detect_cookie_expired_reason(
            "https://exhentai.org/?f_search=test",
            "https://exhentai.org/?f_search=test",
            200,
            &[("Content-Type".to_string(), "image/gif".to_string())],
            "GIF89a...",
            true,
            &auth_cookies,
        )
        .expect("Sad Panda image should be detected");
        assert!(is_cookie_expired_error(&sad_img));
        assert!(format_host_error_for_retry_policy(sad_img).contains("任务已停止"));

        // 2. ExHentai modern blank white page (HTTP 200 + empty body)
        let blank = detect_cookie_expired_reason(
            "https://exhentai.org/upload/image_lookup.php",
            "https://exhentai.org/upload/image_lookup.php",
            200,
            &[("Content-Type".to_string(), "text/html".to_string())],
            "   ",
            false,
            &auth_cookies,
        )
        .expect("ExHentai blank 200 should be detected");
        assert!(is_cookie_expired_error(&blank));

        // 3. Set-Cookie igneous=mystery / ipb_pass_hash=deleted
        let ig_mystery = detect_cookie_expired_reason(
            "https://exhentai.org/",
            "https://exhentai.org/",
            200,
            &[("Set-Cookie".to_string(), "igneous=mystery; path=/".to_string())],
            "<html></html>",
            false,
            &auth_cookies,
        )
        .expect("igneous=mystery should be detected");
        assert!(is_cookie_expired_error(&ig_mystery));

        let eh_deleted = detect_cookie_expired_reason(
            "https://e-hentai.org/?f_search=test",
            "https://e-hentai.org/?f_search=test",
            200,
            &[("Set-Cookie".to_string(), "ipb_pass_hash=deleted; expires=Thu, 01-Jan-1970 00:00:01 GMT".to_string())],
            "<html>No unfiltered results</html>",
            false,
            &auth_cookies,
        )
        .expect("ipb_pass_hash=deleted should be detected");
        assert!(is_cookie_expired_error(&eh_deleted));

        // 4. uconfig.php login prompt
        let login_req = detect_cookie_expired_reason(
            "https://e-hentai.org/uconfig.php",
            "https://e-hentai.org/uconfig.php",
            200,
            &[("Content-Type".to_string(), "text/html".to_string())],
            "<html>This page requires you to log on.</html>",
            false,
            &auth_cookies,
        )
        .expect("uconfig login prompt should be detected");
        assert!(is_cookie_expired_error(&login_req));

        // 5. Normal empty search result HTML -> must NOT false-positive
        assert!(detect_cookie_expired_reason(
            "https://exhentai.org/?f_search=nonexistent",
            "https://exhentai.org/?f_search=nonexistent",
            200,
            &[("Content-Type".to_string(), "text/html; charset=UTF-8".to_string())],
            "<!DOCTYPE html><html><body>No unfiltered results in this page range.</body></html>",
            false,
            &auth_cookies,
        )
        .is_none());

        // 6. IP ban (both old "Your IP..." and new "This IP..." phrasing) -> must NOT be misclassified as cookie expiry
        let new_ban_text = "This IP address has been temporarily banned due to an excessive request rate. This probably means you are using automated mirroring/harvesting software or share the IP address with someone who does. The ban expires in 17 hours and 39 minutes";
        assert!(is_ip_banned_body(new_ban_text));
        assert!(is_ip_banned_body("Your IP address has been temporarily banned for excessive pageloads."));
        assert_eq!(
            extract_ip_ban_remaining(new_ban_text).as_deref(),
            Some("17 hours and 39 minutes")
        );
        let ban_err = format_ip_banned_error(new_ban_text);
        assert!(ban_err.contains("17 hours and 39 minutes"));
        assert!(ban_err.contains("Temporarily banned"));
        assert!(format_host_error_for_retry_policy(ban_err).contains("（任务已停止）"));
        assert!(!is_transient_network_error(503, new_ban_text.as_bytes()));
        assert!(detect_cookie_expired_reason(
            "https://exhentai.org/",
            "https://exhentai.org/",
            200,
            &[("Content-Type".to_string(), "text/html".to_string())],
            "Your IP address has been temporarily banned for excessive pageloads.",
            false,
            &auth_cookies,
        )
        .is_none());
        assert!(detect_cookie_expired_reason(
            "https://exhentai.org/",
            "https://exhentai.org/",
            200,
            &[("Content-Type".to_string(), "text/html; charset=UTF-8".to_string())],
            new_ban_text,
            false,
            &auth_cookies,
        )
        .is_none());
    }
}