use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::alloc::{alloc, dealloc, Layout};
use std::cell::RefCell;
use std::io::{self, Read, Write};
use std::slice;
use std::sync::Arc;
use webpki_roots::TLS_SERVER_ROOTS;

#[cfg(not(target_arch = "wasm32"))]
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
#[cfg(all(target_arch = "wasm32", target_os = "wasi"))]
use wasmedge_wasi_socket::{
    nslookup as wasi_nslookup, nslookup_with_dns_server as wasi_nslookup_with_dns_server,
    socket::{AddressFamily as WasiAddressFamily, AiFlags as WasiAiFlags, WasiAddrinfo},
    TcpStream as WasiTcpStream,
};
#[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
compile_error!("ehlogin-rs requires wasm32-wasip1 (target_os = \"wasi\") for socket support.");

const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36";
const EXHENTAI_URL: &str = "https://exhentai.org";
const EHENTAI_UCONFIG_URL: &str = "https://e-hentai.org/uconfig.php";
const INVALID_LOGIN_MARKER: &str = "You need to be logged in to view this page.";
const INVALID_LOGIN_MARKER_ALT: &str = "This page requires you to log on.";
const MAX_REDIRECTS: usize = 5;
const DEFAULT_TIMEOUT_MS: i32 = 20_000;
const AUTH_DATA_KEY: &str = "__lanlu.phase.ehlogin.data";
const VALIDATION_CACHE_KEY: &str = "validated_auth_v1";
const VALIDATION_CACHE_TTL_SECONDS: u64 = 6 * 3600;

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
unsafe fn host_log(_: i32, _: i32, _: i32) -> i32 {
    0
}

#[cfg(not(target_arch = "wasm32"))]
unsafe fn host_progress(_: i32, _: i32, _: i32) -> i32 {
    0
}
#[cfg(not(target_arch = "wasm32"))]
unsafe fn host_call(_: i32, _: i32, _: i32) -> i32 {
    1
}
#[cfg(not(target_arch = "wasm32"))]
unsafe fn host_response_len() -> i32 {
    0
}
#[cfg(not(target_arch = "wasm32"))]
unsafe fn host_response_read(_: i32, _: i32) -> i32 {
    0
}
#[cfg(not(target_arch = "wasm32"))]
unsafe fn host_last_error_len() -> i32 {
    0
}
#[cfg(not(target_arch = "wasm32"))]
unsafe fn host_last_error_read(_: i32, _: i32) -> i32 {
    0
}

thread_local! {
    static STATE: RefCell<PluginState> = RefCell::new(PluginState::default());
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
    #[serde(default)]
    params: Value,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct LoginCookie {
    name: String,
    value: String,
    domain: String,
    path: String,
}

#[derive(Debug)]
enum ValidationFailure {
    Invalid(String),
    Warning(String),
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

    fn task_kv_set(key: &str, value: Value) -> Result<bool, String> {
        let response = Self::call("task_kv.set", json!({ "key": key, "value": value }))?;
        Ok(response
            .get("stored")
            .and_then(Value::as_bool)
            .unwrap_or(false))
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
}

#[no_mangle]
pub extern "C" fn lanlu_plugin_alloc(size: i32) -> i32 {
    if size <= 0 {
        return 0;
    }
    let layout = Layout::from_size_align(size as usize, 8).unwrap();
    unsafe { alloc(layout) as i32 }
}

#[no_mangle]
pub extern "C" fn lanlu_plugin_free(ptr: i32, size: i32) {
    if ptr == 0 || size <= 0 {
        return;
    }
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

    let payload = build_result_payload(input);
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

fn plugin_info_json() -> Value {
    json!({
        "name": "E-Hentai",
        "type": "login",
        "namespace": "ehlogin",
        "author": "Difegue",
        "version": "2.5",
        "description": "Handles login to E-H (with 6h validation cache). If you have an account that can access fjorded content or exhentai, adding the credentials here will make more archives available for parsing.",
        "icon": "https://e-hentai.org/favicon.ico",
        "permissions": [
            "net=exhentai.org",
            "net=e-hentai.org",
            "net=forums.e-hentai.org",
            "tcp.connect",
            "log.write",
            "progress.report",
            "task_kv.read",
            "task_kv.write"
        ],
        "parameters": [
            {"name": "ipb_member_id", "type": "string", "desc": "ipb_member_id cookie"},
            {"name": "ipb_pass_hash", "type": "string", "desc": "ipb_pass_hash cookie"},
            {"name": "star", "type": "string", "desc": "star cookie (optional, if present you can view fjorded content without exhentai)"},
            {"name": "igneous", "type": "string", "desc": "igneous cookie(optional, if present you can view exhentai without Europe and America IP)"}
        ],
        "update_url": "https://git.copur.xyz/copur/lanlup/raw/branch/master/Login/EHentai.ts",
        "runtime": "wamr",
        "abi_version": 1
    })
}

fn build_result_payload(input: PluginInput) -> Value {
    match execute_plugin(input) {
        Ok(data) => json!({
            "success": true,
            "data": data,
        }),
        Err(error) => json!({
            "success": false,
            "error": error,
        }),
    }
}

fn execute_plugin(input: PluginInput) -> Result<Value, String> {
    if !input.plugin_type.trim().is_empty()
        && !input.plugin_type.trim().eq_ignore_ascii_case("login")
    {
        return Err(
            "ehlogin-rs 仅支持登录插件类型 / ehlogin-rs only supports Login plugins".to_string(),
        );
    }

    HostBridge::progress(10, "读取登录参数...");
    let ipb_member_id = read_string_param(&input.params, "ipb_member_id");
    let ipb_pass_hash = read_string_param(&input.params, "ipb_pass_hash");
    let star = read_string_param(&input.params, "star");
    let igneous = read_string_param(&input.params, "igneous");

    let result = do_login(&ipb_member_id, &ipb_pass_hash, &star, &igneous)?;
    HostBridge::progress(100, "登录完成");
    match HostBridge::task_kv_set(AUTH_DATA_KEY, result.clone()) {
        Ok(true) => Ok(result),
        Ok(false) => Err("写入 E-Hentai 登录凭据至 task KV 失败 / Failed to persist E-Hentai auth data to task KV.".to_string()),
        Err(e) => Err(format!("写入 E-Hentai 登录凭据失败 / Failed to persist E-Hentai auth data: {e}")),
    }
}

fn fnv1a_64_seeded(seed: u64, bytes: &[u8]) -> u64 {
    let mut h = seed;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

fn credentials_fingerprint(
    ipb_member_id: &str,
    ipb_pass_hash: &str,
    star: &str,
    igneous: &str,
) -> String {
    let payload = format!(
        "{}:{}|{}:{}|{}:{}|{}:{}",
        ipb_member_id.trim().len(),
        ipb_member_id.trim(),
        ipb_pass_hash.trim().len(),
        ipb_pass_hash.trim(),
        star.trim().len(),
        star.trim(),
        igneous.trim().len(),
        igneous.trim(),
    );
    let h1 = fnv1a_64_seeded(0xcbf2_9ce4_8422_2325, payload.as_bytes());
    let h2 = fnv1a_64_seeded(0x8422_2325_cbf2_9ce4, payload.as_bytes());
    format!("{h1:016x}{h2:016x}")
}

fn current_unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_validation_cache_valid(cached: &Value, expected_fingerprint: &str, now_secs: u64) -> bool {
    let fp_ok = cached
        .get("fingerprint")
        .and_then(Value::as_str)
        .map(|fp| fp == expected_fingerprint)
        .unwrap_or(false);
    if !fp_ok {
        return false;
    }
    let validated_at = cached
        .get("validated_at")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if validated_at == 0 || now_secs == 0 {
        return false;
    }
    now_secs >= validated_at && (now_secs - validated_at) < VALIDATION_CACHE_TTL_SECONDS
}

fn do_login(
    ipb_member_id: &str,
    ipb_pass_hash: &str,
    star: &str,
    igneous: &str,
) -> Result<Value, String> {
    if ipb_member_id.is_empty() || ipb_pass_hash.is_empty() {
        return Ok(json!({
            "ipb_member_id": "",
            "ipb_pass_hash": "",
            "star": "",
            "igneous": "",
            "message": "No credentials provided. E-Hentai plugins will run without authenticated cookies."
        }));
    }

    let fingerprint = credentials_fingerprint(ipb_member_id, ipb_pass_hash, star, igneous);
    let now_secs = current_unix_seconds();
    if let Ok(Some(cached)) = HostBridge::plugin_kv_get(VALIDATION_CACHE_KEY) {
        if is_validation_cache_valid(&cached, &fingerprint, now_secs) {
            HostBridge::progress(90, "已命中登录凭据缓存...");
            return Ok(success_data(
                ipb_member_id,
                ipb_pass_hash,
                star,
                igneous,
                None,
            ));
        }
    }

    HostBridge::progress(30, "验证登录凭据...");
    let cookies = build_cookies(ipb_member_id, ipb_pass_hash, star, igneous);
    match validate_cookies(&cookies) {
        Ok(()) => {
            let cache_entry = json!({
                "fingerprint": fingerprint,
                "validated_at": current_unix_seconds(),
            });
            let _ = HostBridge::plugin_kv_set(
                VALIDATION_CACHE_KEY,
                cache_entry,
                VALIDATION_CACHE_TTL_SECONDS,
            );
            Ok(success_data(
                ipb_member_id,
                ipb_pass_hash,
                star,
                igneous,
                None,
            ))
        }
        Err(ValidationFailure::Invalid(error)) => Err(error),
        Err(ValidationFailure::Warning(warning)) => {
            HostBridge::log(2, &warning);
            Ok(success_data(
                ipb_member_id,
                ipb_pass_hash,
                star,
                igneous,
                Some(warning),
            ))
        }
    }
}

fn success_data(
    ipb_member_id: &str,
    ipb_pass_hash: &str,
    star: &str,
    igneous: &str,
    warning: Option<String>,
) -> Value {
    let mut data = Map::new();
    data.insert(
        "ipb_member_id".to_string(),
        Value::String(ipb_member_id.trim().to_string()),
    );
    data.insert(
        "ipb_pass_hash".to_string(),
        Value::String(ipb_pass_hash.trim().to_string()),
    );
    data.insert("star".to_string(), Value::String(star.trim().to_string()));
    data.insert(
        "igneous".to_string(),
        Value::String(igneous.trim().to_string()),
    );
    data.insert(
        "message".to_string(),
        Value::String("Successfully configured E-Hentai authentication cookies.".to_string()),
    );
    if let Some(warning) = warning {
        data.insert("warning".to_string(), Value::String(warning));
    }
    Value::Object(data)
}

fn build_cookies(
    ipb_member_id: &str,
    ipb_pass_hash: &str,
    star: &str,
    igneous: &str,
) -> Vec<LoginCookie> {
    let mut cookies = Vec::new();

    for domain in ["e-hentai.org", "exhentai.org"] {
        cookies.push(LoginCookie {
            name: "ipb_member_id".to_string(),
            value: ipb_member_id.to_string(),
            domain: domain.to_string(),
            path: "/".to_string(),
        });
        cookies.push(LoginCookie {
            name: "ipb_pass_hash".to_string(),
            value: ipb_pass_hash.to_string(),
            domain: domain.to_string(),
            path: "/".to_string(),
        });

        if !star.is_empty() {
            cookies.push(LoginCookie {
                name: "star".to_string(),
                value: star.to_string(),
                domain: domain.to_string(),
                path: "/".to_string(),
            });
        }

        if !igneous.is_empty() {
            cookies.push(LoginCookie {
                name: "igneous".to_string(),
                value: igneous.to_string(),
                domain: domain.to_string(),
                path: "/".to_string(),
            });
        }
    }

    cookies.push(LoginCookie {
        name: "ipb_coppa".to_string(),
        value: "0".to_string(),
        domain: "forums.e-hentai.org".to_string(),
        path: "/".to_string(),
    });
    cookies.push(LoginCookie {
        name: "nw".to_string(),
        value: "1".to_string(),
        domain: "exhentai.org".to_string(),
        path: "/".to_string(),
    });
    cookies.push(LoginCookie {
        name: "nw".to_string(),
        value: "1".to_string(),
        domain: "e-hentai.org".to_string(),
        path: "/".to_string(),
    });

    cookies
}

fn has_image_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(b"GIF87a")
        || bytes.starts_with(b"GIF89a")
        || bytes.starts_with(b"\x89PNG\r\n\x1a\n")
        || bytes.starts_with(&[0xFF, 0xD8, 0xFF])
        || (bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP")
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
    if matches!(
        val_lower.as_str(),
        "" | "deleted" | "mystery" | "expired" | "0"
    ) {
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

fn format_ip_banned_message(text: &str) -> String {
    if let Some(remain) = extract_ip_ban_remaining(text) {
        format!(
            "当前 IP 因请求过于频繁被 E-Hentai 临时封禁（剩余 {remain}，请更换代理节点或等待解封） / Temporarily banned from EH due to excessive request rate (expires in {remain})."
        )
    } else {
        "当前 IP 因请求过于频繁被 E-Hentai 临时封禁（请更换代理节点或等待解封） / Temporarily banned from EH for excessive pageloads."
            .to_string()
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ExValidationOutcome {
    Valid,
    Invalid(String),
    IpBanned(String),
    FallbackToEhentai,
}

fn evaluate_exhentai_validation_response(
    response: &HttpTextResponse,
    has_igneous: bool,
) -> ExValidationOutcome {
    if is_ip_banned_body(&response.body_text) {
        return ExValidationOutcome::IpBanned(format_ip_banned_message(&response.body_text));
    }

    let mut igneous_rejected = false;
    for (k, v) in &response.headers {
        if !k.eq_ignore_ascii_case("Set-Cookie") {
            continue;
        }
        if set_cookie_clears_or_invalidates(v, "ipb_member_id")
            || set_cookie_clears_or_invalidates(v, "ipb_pass_hash")
        {
            return ExValidationOutcome::Invalid(
                "E-Hentai/ExHentai 登录 Cookie 已失效，请更新 Cookie / E-Hentai login cookies expired, please update your cookies."
                    .to_string(),
            );
        }
        if set_cookie_clears_or_invalidates(v, "igneous") {
            igneous_rejected = true;
        }
    }

    if is_login_redirect_url(&response.final_url)
        || response.body_text.contains(INVALID_LOGIN_MARKER)
        || response.body_text.contains(INVALID_LOGIN_MARKER_ALT)
    {
        return ExValidationOutcome::Invalid(
            "E-Hentai/ExHentai 登录 Cookie 已失效，请更新 Cookie / Invalid or expired E-Hentai login cookies, please update your cookies."
                .to_string(),
        );
    }

    let content_type_is_image = header_value(&response.headers, "Content-Type")
        .map(|ct| ct.trim().to_ascii_lowercase().starts_with("image/"))
        .unwrap_or(false);
    let is_sad_panda = content_type_is_image
        || response.is_image_magic
        || ((200..300).contains(&response.status) && response.body_text.trim().is_empty())
        || response.status == 401
        || response.status == 403;

    if igneous_rejected || is_sad_panda {
        if has_igneous {
            return ExValidationOutcome::Invalid(
                "ExHentai Cookie (igneous / 登录态) 已失效（触发 Sad Panda / 空白页），请更新 Cookie / ExHentai cookies expired (Sad Panda / blank page), please update your cookies."
                    .to_string(),
            );
        }
        return ExValidationOutcome::FallbackToEhentai;
    }

    if !(200..300).contains(&response.status) {
        return ExValidationOutcome::Invalid(format!(
            "访问 ExHentai 失败 (HTTP {}) / HTTP {}: Failed to access ExHentai",
            response.status, response.status
        ));
    }

    ExValidationOutcome::Valid
}

fn evaluate_ehentai_uconfig_response(response: &HttpTextResponse) -> Result<(), ValidationFailure> {
    if is_ip_banned_body(&response.body_text) {
        return Err(ValidationFailure::Warning(format_ip_banned_message(
            &response.body_text,
        )));
    }
    for (k, v) in &response.headers {
        if !k.eq_ignore_ascii_case("Set-Cookie") {
            continue;
        }
        if set_cookie_clears_or_invalidates(v, "ipb_member_id")
            || set_cookie_clears_or_invalidates(v, "ipb_pass_hash")
        {
            return Err(ValidationFailure::Invalid(
                "E-Hentai 登录 Cookie 已失效，请更新 Cookie / E-Hentai login cookies expired, please update your cookies."
                    .to_string(),
            ));
        }
    }
    if is_login_redirect_url(&response.final_url)
        || response.body_text.contains(INVALID_LOGIN_MARKER)
        || response.body_text.contains(INVALID_LOGIN_MARKER_ALT)
        || response.status == 401
        || response.status == 403
    {
        return Err(ValidationFailure::Invalid(
            "E-Hentai 登录 Cookie 已失效，请更新 Cookie / E-Hentai login cookies expired, please update your cookies."
                .to_string(),
        ));
    }
    if !(200..300).contains(&response.status) {
        return Err(ValidationFailure::Invalid(format!(
            "访问 E-Hentai 校验页面失败 (HTTP {}) / HTTP {}: Failed to validate E-Hentai cookies",
            response.status, response.status
        )));
    }
    Ok(())
}

fn validate_cookies(cookies: &[LoginCookie]) -> Result<(), ValidationFailure> {
    let has_igneous = cookies
        .iter()
        .any(|c| c.domain == "exhentai.org" && c.name == "igneous" && !c.value.trim().is_empty());

    let ex_cookie_header = cookies
        .iter()
        .filter(|cookie| cookie.domain == "exhentai.org")
        .map(|cookie| format!("{}={}", cookie.name, cookie.value))
        .collect::<Vec<_>>()
        .join("; ");

    let mut ex_headers = Vec::new();
    ex_headers.push(("User-Agent".to_string(), USER_AGENT.to_string()));
    if !ex_cookie_header.is_empty() {
        ex_headers.push(("Cookie".to_string(), ex_cookie_header));
    }

    let response = http_get_text(EXHENTAI_URL, &ex_headers).map_err(|err| {
        ValidationFailure::Warning(format!(
            "Could not validate cookies: {err}. Assuming they are correct."
        ))
    })?;

    match evaluate_exhentai_validation_response(&response, has_igneous) {
        ExValidationOutcome::Valid => Ok(()),
        ExValidationOutcome::Invalid(err) => Err(ValidationFailure::Invalid(err)),
        ExValidationOutcome::IpBanned(warn) => Err(ValidationFailure::Warning(warn)),
        ExValidationOutcome::FallbackToEhentai => {
            let eh_cookie_header = cookies
                .iter()
                .filter(|cookie| cookie.domain == "e-hentai.org")
                .map(|cookie| format!("{}={}", cookie.name, cookie.value))
                .collect::<Vec<_>>()
                .join("; ");
            let mut eh_headers = Vec::new();
            eh_headers.push(("User-Agent".to_string(), USER_AGENT.to_string()));
            if !eh_cookie_header.is_empty() {
                eh_headers.push(("Cookie".to_string(), eh_cookie_header));
            }
            let eh_resp = http_get_text(EHENTAI_UCONFIG_URL, &eh_headers).map_err(|err| {
                ValidationFailure::Warning(format!(
                    "Could not validate E-Hentai cookies: {err}. Assuming they are correct."
                ))
            })?;
            match evaluate_ehentai_uconfig_response(&eh_resp) {
                Ok(()) => Err(ValidationFailure::Warning(
                    "表站 E-Hentai Cookie 有效，但未配置有效里站 igneous（若启用里站请更新 Cookie） / E-Hentai cookies valid, but ExHentai access unavailable (missing valid igneous)."
                        .to_string(),
                )),
                Err(failure) => Err(failure),
            }
        }
    }
}

fn read_string_param(params: &Value, name: &str) -> String {
    params
        .get(name)
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default()
        .to_string()
}

fn ensure_info_bytes(state: &mut PluginState) {
    if state.info.is_empty() {
        state.info = serde_json::to_vec(&plugin_info_json()).unwrap_or_else(|_| b"{}".to_vec());
    }
}

fn clear_runtime_buffers() {
    STATE.with(|state| {
        let mut state = state.borrow_mut();
        state.result.clear();
        state.error.clear();
    });
}

fn set_error_and_zero(message: String) -> i32 {
    STATE.with(|state| {
        let mut state = state.borrow_mut();
        state.error = message.into_bytes();
    });
    0
}

unsafe fn read_guest_bytes<'a>(ptr: i32, len: i32) -> &'a [u8] {
    if ptr == 0 || len <= 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(ptr as *const u8, len as usize) }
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
            r_addrs.push(std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
                ip,
                parsed_port,
            )));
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

        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            let addr = std::net::SocketAddr::new(ip, port);
            let stream =
                WasiTcpStream::connect(addr).map_err(|e| format!("connect({addr}): {e}"))?;
            return Ok(apply_timeouts(stream));
        }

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
        Ok(())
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
        self.stream.flush()
    }
}

enum HttpStream {
    Tls(Box<StreamOwned<ClientConnection, HostTcpStream>>),
}

impl Read for HttpStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            HttpStream::Tls(s) => s.read(buf),
        }
    }
}

impl Write for HttpStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            HttpStream::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            HttpStream::Tls(s) => s.flush(),
        }
    }
}

struct HttpTextResponse {
    status: u16,
    body_text: String,
    headers: Vec<(String, String)>,
    final_url: String,
    is_image_magic: bool,
}

struct ParsedUrl {
    scheme: String,
    host: String,
    port: u16,
    path_and_query: String,
}

fn http_get_text(url: &str, headers: &[(String, String)]) -> Result<HttpTextResponse, String> {
    let mut current = url.to_string();
    let mut hop_set_cookies: Vec<(String, String)> = Vec::new();
    for _ in 0..=MAX_REDIRECTS {
        let parsed = parse_url(&current)?;
        if !parsed.scheme.eq_ignore_ascii_case("https") {
            return Err(format!("unsupported URL scheme: {}", parsed.scheme));
        }

        let mut stream = connect_tls_stream(&parsed.host, parsed.port)?;
        let mut req = String::new();
        req.push_str(&format!("GET {} HTTP/1.1\r\n", parsed.path_and_query));
        if parsed.port == 443 {
            req.push_str(&format!("Host: {}\r\n", parsed.host));
        } else {
            req.push_str(&format!("Host: {}:{}\r\n", parsed.host, parsed.port));
        }
        req.push_str("Accept: */*\r\n");
        req.push_str("Accept-Encoding: identity\r\n");
        req.push_str("Connection: close\r\n");
        for (key, value) in headers {
            req.push_str(&format!("{key}: {value}\r\n"));
        }
        req.push_str("\r\n");
        stream
            .write_all(req.as_bytes())
            .and_then(|_| stream.flush())
            .map_err(|e| e.to_string())?;

        let (status, mut response_headers, body) = read_http_response(&mut stream)?;
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            for (k, v) in &response_headers {
                if k.eq_ignore_ascii_case("Set-Cookie") {
                    hop_set_cookies.push((k.clone(), v.clone()));
                }
            }
            let Some(location) = header_value(&response_headers, "Location") else {
                response_headers.extend(hop_set_cookies);
                let is_image_magic = has_image_magic(&body);
                return Ok(HttpTextResponse {
                    status,
                    body_text: String::from_utf8_lossy(&body).to_string(),
                    headers: response_headers,
                    final_url: current,
                    is_image_magic,
                });
            };
            current = resolve_redirect_url(&parsed, location)?;
            continue;
        }
        if !hop_set_cookies.is_empty() {
            response_headers.extend(hop_set_cookies);
        }
        let is_image_magic = has_image_magic(&body);
        return Ok(HttpTextResponse {
            status,
            body_text: String::from_utf8_lossy(&body).to_string(),
            headers: response_headers,
            final_url: current,
            is_image_magic,
        });
    }
    Err(format!("too many redirects while requesting {url}"))
}

fn parse_url(url: &str) -> Result<ParsedUrl, String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("invalid URL: {url}"))?;
    let (authority, path_query) = if let Some((a, b)) = rest.split_once('/') {
        (a, format!("/{}", b))
    } else {
        (rest, "/".to_string())
    };
    if authority.is_empty() {
        return Err(format!("missing host in URL: {url}"));
    }
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(']') || h.contains('[') {
            (authority.to_string(), default_port_for_scheme(scheme)?)
        } else if p.chars().all(|c| c.is_ascii_digit()) {
            let parsed = p
                .parse::<u16>()
                .map_err(|_| format!("invalid port in URL: {url}"))?;
            (h.to_string(), parsed)
        } else {
            (authority.to_string(), default_port_for_scheme(scheme)?)
        }
    } else {
        (authority.to_string(), default_port_for_scheme(scheme)?)
    };
    Ok(ParsedUrl {
        scheme: scheme.to_string(),
        host,
        port,
        path_and_query: path_query,
    })
}

fn default_port_for_scheme(scheme: &str) -> Result<u16, String> {
    match scheme.to_ascii_lowercase().as_str() {
        "https" => Ok(443),
        "http" => Ok(80),
        _ => Err(format!("unsupported URL scheme: {scheme}")),
    }
}

fn resolve_redirect_url(base: &ParsedUrl, location: &str) -> Result<String, String> {
    if location.starts_with("https://") || location.starts_with("http://") {
        return Ok(location.to_string());
    }
    if location.starts_with("//") {
        return Ok(format!("{}:{}", base.scheme, location));
    }
    let origin = if (base.scheme.eq_ignore_ascii_case("https") && base.port == 443)
        || (base.scheme.eq_ignore_ascii_case("http") && base.port == 80)
    {
        format!("{}://{}", base.scheme, base.host)
    } else {
        format!("{}://{}:{}", base.scheme, base.host, base.port)
    };
    if location.starts_with('/') {
        return Ok(format!("{origin}{location}"));
    }
    let base_path = base.path_and_query.split('?').next().unwrap_or("/");
    let prefix = match base_path.rfind('/') {
        Some(0) | None => "/",
        Some(pos) => &base_path[..pos + 1],
    };
    Ok(format!("{origin}{prefix}{location}"))
}

fn connect_tls_stream(host: &str, port: u16) -> Result<HttpStream, String> {
    let tcp = if let Some(proxy) = resolve_proxy_for_https() {
        let mut proxy_stream = HostTcpStream::connect(&proxy.host, proxy.port, DEFAULT_TIMEOUT_MS)?;
        let auth = proxy.username.as_deref().zip(proxy.password.as_deref());
        establish_proxy_connect_tunnel(&mut proxy_stream, host, port, auth)?;
        proxy_stream
    } else {
        HostTcpStream::connect(host, port, DEFAULT_TIMEOUT_MS)?
    };
    let mut roots = RootCertStore::empty();
    roots.extend(TLS_SERVER_ROOTS.iter().cloned());
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    let server_name =
        ServerName::try_from(host.to_string()).map_err(|_| format!("invalid dns name: {host}"))?;
    let conn = ClientConnection::new(Arc::new(config), server_name).map_err(|e| e.to_string())?;
    Ok(HttpStream::Tls(Box::new(StreamOwned::new(conn, tcp))))
}

fn resolve_proxy_for_https() -> Option<ProxyEndpoint> {
    let keys = ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"];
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

    let without_scheme = if let Some((_, rest)) = trimmed.split_once("://") {
        rest
    } else {
        trimmed
    };
    let authority = without_scheme.split('/').next().unwrap_or("").trim();
    if authority.is_empty() {
        return None;
    }

    // Extract userinfo before stripping for host:port
    let (userinfo, host_port) = if let Some((user, rest)) = authority.rsplit_once('@') {
        (Some(user), rest)
    } else {
        (None, authority)
    };

    let (username, password) = if let Some(ui) = userinfo {
        if let Some((u, p)) = ui.split_once(':') {
            (Some(u.to_string()), Some(p.to_string()))
        } else {
            (Some(ui.to_string()), None)
        }
    } else {
        (None, None)
    };

    let (host, port) = if host_port.starts_with('[') {
        let end = host_port.find(']')?;
        let host = host_port[1..end].to_string();
        if host.is_empty() {
            return None;
        }
        let remain = &host_port[end + 1..];
        let port = if let Some(raw_port) = remain.strip_prefix(':') {
            raw_port.parse::<u16>().ok()?
        } else {
            8080
        };
        (host, port)
    } else if let Some((h, p)) = host_port.rsplit_once(':') {
        if !h.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
            let port = p.parse::<u16>().ok()?;
            (h.to_string(), port)
        } else {
            return None;
        }
    } else {
        (host_port.to_string(), 8080)
    };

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
            return Err(
                "代理在返回 CONNECT 响应前关闭了连接 / Proxy closed before CONNECT response"
                    .to_string(),
            );
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 64 * 1024 {
            return Err("代理 CONNECT 响应头过大 / Proxy CONNECT response too large".to_string());
        }
    };
    let (status, _) = parse_response_headers(&buf[..header_end])?;
    if !(200..300).contains(&status) {
        return Err(format!(
            "代理 CONNECT 隧道建立失败 (HTTP {status}) / Proxy CONNECT failed: HTTP {status}"
        ));
    }
    Ok(())
}

fn read_http_response(
    stream: &mut HttpStream,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String> {
    let mut buf = Vec::with_capacity(16 * 1024);
    let mut chunk = [0u8; 16 * 1024];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        let n = read_stream_chunk(stream, &mut chunk, false)?;
        if n == 0 {
            return Err(
                "收到响应头前连接已关闭 / Connection closed before response headers".to_string(),
            );
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let (status, headers) = parse_response_headers(&buf[..header_end])?;
    let pending = buf[header_end + 4..].to_vec();
    let body = read_response_body(stream, &headers, pending)?;
    Ok((status, headers, body))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|v| v == b"\r\n\r\n")
}

fn parse_response_headers(raw: &[u8]) -> Result<(u16, Vec<(String, String)>), String> {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "missing response status line".to_string())?;
    let mut parts = status_line.split_whitespace();
    let _http_ver = parts
        .next()
        .ok_or_else(|| "invalid response status line".to_string())?;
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
    Ok((status, headers))
}

fn read_response_body(
    stream: &mut HttpStream,
    headers: &[(String, String)],
    mut pending: Vec<u8>,
) -> Result<Vec<u8>, String> {
    if is_chunked(headers) {
        let mut raw = Vec::new();
        if !pending.is_empty() {
            raw.extend_from_slice(&pending);
        }
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = read_stream_chunk(stream, &mut buf, true)?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
        }
        return decode_chunked_lenient(&raw);
    }

    if let Some(v) = header_value(headers, "Content-Length") {
        if let Ok(total) = v.parse::<usize>() {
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
            return Ok(out);
        }
    }

    let mut out = Vec::new();
    if !pending.is_empty() {
        out.append(&mut pending);
    }
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = read_stream_chunk(stream, &mut buf, true)?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn read_stream_chunk(
    stream: &mut HttpStream,
    buf: &mut [u8],
    allow_tls_eof: bool,
) -> Result<usize, String> {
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

fn decode_chunked_lenient(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut pending = raw.to_vec();
    let mut out = Vec::new();
    loop {
        let line = match extract_line_crlf(&mut pending) {
            Some(v) => v,
            None => {
                if pending.is_empty() {
                    return Ok(out);
                }
                let v = String::from_utf8_lossy(&pending).to_string();
                pending.clear();
                v
            }
        };
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("invalid chunk size: {size_hex}"))?;
        if size == 0 {
            return Ok(out);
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

fn is_chunked(headers: &[(String, String)]) -> bool {
    header_value(headers, "Transfer-Encoding")
        .map(|v| {
            v.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
        })
        .unwrap_or(false)
}

fn header_value<'a>(headers: &'a [(String, String)], key: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

#[cfg(not(target_arch = "wasm32"))]
fn resolve_socket_addr(host: &str, port: u16) -> Result<SocketAddr, String> {
    let mut addrs = format!("{host}:{port}")
        .to_socket_addrs()
        .map_err(|e| e.to_string())?;
    addrs
        .next()
        .ok_or_else(|| format!("unable to resolve host: {host}:{port}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_cookies_matches_expected_order() {
        let cookies = build_cookies("member", "hash", "star-cookie", "igneous-cookie");
        assert_eq!(cookies.len(), 11);
        assert_eq!(cookies[0].name, "ipb_member_id");
        assert_eq!(cookies[0].domain, "e-hentai.org");
        assert_eq!(cookies[1].name, "ipb_pass_hash");
        assert_eq!(cookies[2].name, "star");
        assert_eq!(cookies[3].name, "igneous");
        assert_eq!(cookies[4].domain, "exhentai.org");
        assert_eq!(cookies[10].domain, "e-hentai.org");
        assert_eq!(cookies[10].name, "nw");
    }

    #[test]
    fn do_login_without_required_cookies_returns_blank_configuration() {
        let payload = do_login("", "", "", "").unwrap();
        let data = payload.as_object().unwrap();
        assert_eq!(
            data.get("message").and_then(Value::as_str),
            Some(
                "No credentials provided. E-Hentai plugins will run without authenticated cookies."
            )
        );
        for key in ["ipb_member_id", "ipb_pass_hash", "star", "igneous"] {
            assert_eq!(data.get(key).and_then(Value::as_str), Some(""), "{key}");
        }
    }

    #[test]
    fn validation_cache_enforces_6h_ttl_and_credential_fingerprint() {
        let fp1 = credentials_fingerprint("12345", "hash_a", "", "ig_a");
        let fp2 = credentials_fingerprint("12345", "hash_b", "", "ig_a");
        assert_ne!(fp1, fp2);

        let cached = json!({
            "fingerprint": fp1,
            "validated_at": 1_700_000_000u64,
        });
        // Within 6h (5h59m59s) -> valid
        assert!(is_validation_cache_valid(
            &cached,
            &fp1,
            1_700_000_000 + 6 * 3600 - 1
        ));
        // Exactly 6h -> expired
        assert!(!is_validation_cache_valid(
            &cached,
            &fp1,
            1_700_000_000 + 6 * 3600
        ));
        // Credentials changed -> immediately invalid
        assert!(!is_validation_cache_valid(
            &cached,
            &fp2,
            1_700_000_000 + 60
        ));

        // plugin_info must include task_kv.read for plugin_kv.get
        let info = plugin_info_json();
        let perms = info.get("permissions").and_then(Value::as_array).unwrap();
        assert!(perms.iter().any(|p| p.as_str() == Some("task_kv.read")));
        assert!(perms.iter().any(|p| p.as_str() == Some("task_kv.write")));
    }

    #[test]
    fn parse_url_handles_default_https_path() {
        let parsed = parse_url("https://exhentai.org").unwrap();
        assert_eq!(parsed.scheme, "https");
        assert_eq!(parsed.host, "exhentai.org");
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.path_and_query, "/");
    }

    #[test]
    fn resolve_redirect_url_handles_relative_location() {
        let base = parse_url("https://exhentai.org/a/b?x=1").unwrap();
        let redirected = resolve_redirect_url(&base, "c").unwrap();
        assert_eq!(redirected, "https://exhentai.org/a/c");
    }

    #[test]
    fn validation_marker_is_detected() {
        let html = format!("<html>{INVALID_LOGIN_MARKER}</html>");
        assert!(html.contains(INVALID_LOGIN_MARKER));
    }

    #[test]
    fn sad_panda_and_expired_cookies_are_detected() {
        let blank_ex = HttpTextResponse {
            status: 200,
            body_text: String::new(),
            headers: vec![("Content-Type".to_string(), "text/html".to_string())],
            final_url: "https://exhentai.org/".to_string(),
            is_image_magic: false,
        };
        assert!(matches!(
            evaluate_exhentai_validation_response(&blank_ex, true),
            ExValidationOutcome::Invalid(msg) if msg.contains("更新 Cookie")
        ));
        assert_eq!(
            evaluate_exhentai_validation_response(&blank_ex, false),
            ExValidationOutcome::FallbackToEhentai
        );

        let sad_gif = HttpTextResponse {
            status: 200,
            body_text: "GIF89a".to_string(),
            headers: vec![("Content-Type".to_string(), "image/gif".to_string())],
            final_url: "https://exhentai.org/".to_string(),
            is_image_magic: true,
        };
        assert!(matches!(
            evaluate_exhentai_validation_response(&sad_gif, true),
            ExValidationOutcome::Invalid(msg) if msg.contains("Sad Panda")
        ));

        let mystery = HttpTextResponse {
            status: 200,
            body_text: "<html></html>".to_string(),
            headers: vec![(
                "Set-Cookie".to_string(),
                "igneous=mystery; path=/".to_string(),
            )],
            final_url: "https://exhentai.org/".to_string(),
            is_image_magic: false,
        };
        assert!(matches!(
            evaluate_exhentai_validation_response(&mystery, true),
            ExValidationOutcome::Invalid(msg) if msg.contains("更新 Cookie")
        ));

        let uconfig_fail = HttpTextResponse {
            status: 200,
            body_text: "This page requires you to log on.".to_string(),
            headers: vec![],
            final_url: "https://e-hentai.org/uconfig.php".to_string(),
            is_image_magic: false,
        };
        assert!(evaluate_ehentai_uconfig_response(&uconfig_fail).is_err());

        let uconfig_ok = HttpTextResponse {
            status: 200,
            body_text: "<html><title>Settings - E-Hentai.org</title></html>".to_string(),
            headers: vec![],
            final_url: "https://e-hentai.org/uconfig.php".to_string(),
            is_image_magic: false,
        };
        assert!(evaluate_ehentai_uconfig_response(&uconfig_ok).is_ok());

        let ip_ban_resp = HttpTextResponse {
            status: 200,
            body_text: "This IP address has been temporarily banned due to an excessive request rate. The ban expires in 17 hours and 39 minutes".to_string(),
            headers: vec![("Content-Type".to_string(), "text/html; charset=UTF-8".to_string())],
            final_url: "https://exhentai.org/".to_string(),
            is_image_magic: false,
        };
        assert!(matches!(
            evaluate_exhentai_validation_response(&ip_ban_resp, true),
            ExValidationOutcome::IpBanned(msg) if msg.contains("17 hours and 39 minutes") && msg.contains("临时封禁")
        ));
        assert!(matches!(
            evaluate_ehentai_uconfig_response(&ip_ban_resp),
            Err(ValidationFailure::Warning(msg)) if msg.contains("17 hours and 39 minutes")
        ));
    }
}
