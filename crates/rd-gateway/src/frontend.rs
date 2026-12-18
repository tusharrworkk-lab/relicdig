// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 TestRelic AI and RelicDig contributors

//! Proxy mode: the gateway fronts a dev or preview server (Vite, Next.js,
//! webpack dev server). HTML gets the prelude, with room made for it in any
//! Content-Security-Policy; JavaScript gets counters on the generated blocks
//! that its source map ties to files under `frontend.root`, each registered as
//! an alias of the innermost original block; WebSocket upgrades (HMR) pass
//! straight through.

use std::collections::HashSet;
use std::io::Read as _;
use std::path::Path;

use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use http_body_util::{Empty, Full};
use hyper_util::rt::TokioIo;
use rd_scan::Lang;

use crate::instrument::{inject_prelude, instrument_js_masked};
use crate::srcmap::{self, SourceMap};
use crate::{Inner, Original, ProxyConfig, csp};

/// Largest body the gateway buffers or decodes (64 MiB).
const MAX_BODY: usize = 64 << 20;

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    for h in HOP_BY_HOP {
        headers.remove(*h);
    }
}

fn is_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| !v.is_empty())
        && headers
            .get_all(header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| {
                v.split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
            })
}

/// The upstream's `host:port` and whether it is this machine.
#[derive(Debug, Clone)]
pub(crate) struct Upstream {
    pub authority: String,
    pub loopback: bool,
}

/// Parse `http://host:port[/...]`.
pub(crate) fn parse_upstream(url: &str) -> Result<Upstream, String> {
    let rest = if let Some(r) = url.strip_prefix("http://") {
        r
    } else if url.starts_with("https://") {
        return Err(format!(
            "`{url}`: proxy mode needs the dev server's plain http:// address (TLS upstreams are not supported)"
        ));
    } else {
        return Err(format!("`{url}` is not an http:// URL"));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() {
        return Err(format!("`{url}` has no host"));
    }
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        stripped.split(']').next().unwrap_or_default()
    } else {
        authority
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(authority)
    };
    let loopback = host == "localhost" || host == "::1" || host.starts_with("127.");
    let authority = if authority.contains(':') && !authority.ends_with(']') {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };
    Ok(Upstream {
        authority,
        loopback,
    })
}

fn set_host(headers: &mut HeaderMap, up: &Upstream) {
    // A loopback dev server sees the gateway's own host, so any absolute URL
    // it builds points back at the gateway; anything else gets its own name.
    if !up.loopback || !headers.contains_key(header::HOST) {
        if let Ok(v) = HeaderValue::from_str(&up.authority) {
            headers.insert(header::HOST, v);
        }
    }
}

pub(crate) async fn proxy(inner: &Inner, cfg: &ProxyConfig, req: Request<Body>) -> Response {
    let Some(up) = inner.upstream.clone() else {
        return StatusCode::BAD_GATEWAY.into_response();
    };
    if is_upgrade(req.headers()) {
        return tunnel(&up, req).await;
    }
    let (parts, body) = req.into_parts();
    let path = parts.uri.path().to_string();
    let pq = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".into());
    let body = match axum::body::to_bytes(body, MAX_BODY).await {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large for the RelicDig gateway",
            )
                .into_response();
        }
    };
    let mut headers = parts.headers.clone();
    strip_hop_by_hop(&mut headers);
    // Preserve validators and encoding negotiation for assets, HEAD and writes.
    // A 304 for a document or module could reuse a previous session's counters.
    let dest = headers
        .get("sec-fetch-dest")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let document = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("text/html"));
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    if parts.method == Method::GET
        && !headers.contains_key(header::RANGE)
        && !library_path(&path)
        && (document
            || matches!(dest, "document" | "iframe" | "script" | "worker")
            || matches!(
                ext.as_str(),
                "html" | "htm" | "js" | "mjs" | "cjs" | "ts" | "tsx" | "jsx" | "vue" | "svelte"
            ))
    {
        headers.remove(header::IF_NONE_MATCH);
        headers.remove(header::IF_MODIFIED_SINCE);
        headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
    }
    set_host(&mut headers, &up);
    let Ok(uri) = format!("http://{}{}", up.authority, pq).parse::<hyper::Uri>() else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let mut builder = hyper::Request::builder()
        .method(parts.method.clone())
        .uri(uri)
        .version(hyper::Version::HTTP_11);
    if let Some(h) = builder.headers_mut() {
        *h = headers;
    }
    let Ok(upstream_req) = builder.body(Full::new(body)) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let resp = match inner.client.request(upstream_req).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "dev server unreachable");
            return (
                StatusCode::BAD_GATEWAY,
                "RelicDig gateway: the frontend dev server is unreachable",
            )
                .into_response();
        }
    };
    let (mut rparts, rbody) = resp.into_parts();
    strip_hop_by_hop(&mut rparts.headers);
    let ctype = rparts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let is_html = ctype.starts_with("text/html");
    let is_js = ctype.contains("javascript")
        || ctype.contains("ecmascript")
        || (ctype.is_empty() && has_js_ext(&path));
    // Streams such as EventSource may never finish. Only buffer rewrite candidates.
    let foreign_charset = ctype
        .split(';')
        .skip(1)
        .filter_map(|p| p.split_once('='))
        .any(|(k, v)| {
            k.trim() == "charset"
                && !matches!(
                    v.trim().trim_matches(['\'', '"']),
                    "utf-8" | "utf8" | "us-ascii"
                )
        });
    if !rparts.status.is_success()
        || rparts.status == StatusCode::PARTIAL_CONTENT
        || parts.method == Method::HEAD
        || !(is_html || (is_js && !library_path(&path)))
        || foreign_charset
    {
        return Response::from_parts(rparts, Body::new(rbody));
    }
    let bytes = match buffered(Body::new(rbody)).await {
        Ok(bytes) => bytes,
        Err(e) => {
            tracing::warn!(error = %e, "dev server response failed or exceeded 64 MiB");
            return (
                StatusCode::BAD_GATEWAY,
                "dev server response failed or exceeded 64 MiB",
            )
                .into_response();
        }
    };
    let decoded = match decode(&rparts.headers, &bytes) {
        Ok(Some(d)) => Bytes::from(d),
        Ok(None) => bytes.clone(),
        Err(e) => {
            inner.warn("not_instrumented", &path, &format!("{path}: {e}"));
            return Response::from_parts(rparts, Body::from(bytes));
        }
    };
    let new_body = if is_html {
        std::str::from_utf8(&decoded)
            .ok()
            .map(|text| html(inner, &mut rparts.headers, text))
    } else {
        js(inner, cfg, &up, &path, &decoded).await
    };
    match new_body {
        Some(b) => {
            for h in [
                header::CONTENT_LENGTH,
                header::CONTENT_ENCODING,
                header::ETAG,
                header::LAST_MODIFIED,
            ] {
                rparts.headers.remove(h);
            }
            rparts
                .headers
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            Response::from_parts(rparts, Body::from(b))
        }
        None => Response::from_parts(rparts, Body::from(bytes)),
    }
}

// Bound compressed bytes too, including chunked bodies with no Content-Length.
async fn buffered(body: Body) -> Result<Bytes, axum::Error> {
    axum::body::to_bytes(body, MAX_BODY).await
}

fn has_js_ext(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    p.ends_with(".js") || p.ends_with(".mjs") || p.ends_with(".cjs")
}

/// Undo `Content-Encoding`. `Ok(None)` when the body is not encoded.
fn decode(headers: &HeaderMap, body: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let Some(enc) = headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
    else {
        return Ok(None);
    };
    let enc = enc.trim().to_ascii_lowercase();
    let mut out = Vec::new();
    let limit = MAX_BODY as u64 + 1;
    let res = match enc.as_str() {
        "" | "identity" => return Ok(None),
        "gzip" | "x-gzip" => flate2::read::MultiGzDecoder::new(body)
            .take(limit)
            .read_to_end(&mut out),
        "deflate" => {
            // RFC 9110 says zlib; some servers send raw deflate.
            match flate2::read::ZlibDecoder::new(body)
                .take(limit)
                .read_to_end(&mut out)
            {
                Ok(n) => Ok(n),
                Err(_) => {
                    out.clear();
                    flate2::read::DeflateDecoder::new(body)
                        .take(limit)
                        .read_to_end(&mut out)
                }
            }
        }
        "br" => brotli_decompressor::Decompressor::new(body, 4096)
            .take(limit)
            .read_to_end(&mut out),
        other => return Err(format!("unsupported content-encoding `{other}`")),
    };
    res.map_err(|e| format!("cannot decode {enc} body: {e}"))?;
    if out.len() > MAX_BODY {
        return Err("decoded body larger than 64 MiB".into());
    }
    Ok(Some(out))
}

fn html(inner: &Inner, headers: &mut HeaderMap, text: &str) -> Bytes {
    let policies: Vec<String> = headers
        .get_all(header::CONTENT_SECURITY_POLICY)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|p| csp::allow_prelude(p, &inner.prelude_hash))
        .collect();
    if !policies.is_empty() {
        headers.remove(header::CONTENT_SECURITY_POLICY);
        for p in policies {
            if let Ok(v) = HeaderValue::from_str(&p) {
                headers.append(header::CONTENT_SECURITY_POLICY, v);
            }
        }
    }
    let text = if text
        .to_ascii_lowercase()
        .contains("content-security-policy")
    {
        csp::rewrite_meta(text, &inner.prelude_hash)
    } else {
        text.to_string()
    };
    Bytes::from(inject_prelude(&text, &inner.prelude))
}

/// Paths that are never the app's own code.
fn library_path(path: &str) -> bool {
    path.contains("/node_modules/")
        || path.starts_with("/@vite/")
        || path.starts_with("/@react-refresh")
        || path.starts_with("/@id/")
        || path.starts_with("/__vite")
        || path.starts_with("/_next/static/chunks/webpack")
}

async fn js(
    inner: &Inner,
    cfg: &ProxyConfig,
    up: &Upstream,
    path: &str,
    data: &[u8],
) -> Option<Bytes> {
    let text = std::str::from_utf8(data).ok()?;
    let comment = srcmap::find_comment(text);
    // External maps change independently of the bundle. Fetch once per request,
    // before looking up either instrumented bytes or a previous pass-through.
    let external = match (&comment, cfg.sourcemaps) {
        (Some(c), true) if !c.url.starts_with("data:") => fetch_map(inner, up, path, &c.url).await,
        _ => None,
    };
    let mut key_input = Vec::with_capacity(path.len() + 2 + data.len());
    key_input.extend_from_slice(path.as_bytes());
    key_input.push(0);
    if let Some((bytes, _)) = &external {
        key_input.extend_from_slice(rd_model::sha256_hex(bytes).as_bytes());
    }
    key_input.push(0);
    key_input.extend_from_slice(data);
    let key = rd_model::sha256_hex(&key_input);
    if let Ok(reg) = inner.registry.read() {
        if let Some((_, body)) = reg.cache.get(&key) {
            return Some(body.clone());
        }
        if reg.passthrough.contains(&key) {
            return None;
        }
    }
    let map = match (&comment, cfg.sourcemaps) {
        (Some(c), true) if c.url.starts_with("data:") => srcmap::data_url(&c.url)
            .and_then(|bytes| SourceMap::parse(&bytes))
            .map(|m| (m, path.to_owned())),
        _ => external.and_then(|(bytes, base)| SourceMap::parse(&bytes).map(|m| (m, base))),
    };
    // Reserve this file's index; an unused slot is harmless.
    let idx = {
        let mut reg = inner.registry.write().ok()?;
        reg.files.push(Vec::new());
        (reg.files.len() - 1) as u32
    };
    let result = instrument(inner, cfg, path, text, idx, comment, map);
    let mut reg = inner.registry.write().ok()?;
    match result {
        Some((ids, text)) => {
            if let Some(slot) = reg.files.get_mut(idx as usize) {
                *slot = ids;
            }
            let body = Bytes::from(text);
            reg.cache.insert(key, (idx, body.clone()));
            Some(body)
        }
        None => {
            reg.passthrough.insert(key);
            None
        }
    }
}

fn instrument(
    inner: &Inner,
    cfg: &ProxyConfig,
    path: &str,
    text: &str,
    idx: u32,
    comment: Option<srcmap::MapComment>,
    map: Option<(SourceMap, String)>,
) -> Option<(Vec<Option<String>>, String)> {
    // Blank the old map comment out (same length, so every offset holds).
    let text: String = match &comment {
        Some(c) => {
            let mut t = String::with_capacity(text.len());
            t.push_str(&text[..c.start]);
            t.extend(std::iter::repeat_n(' ', c.end - c.start));
            t.push_str(&text[c.end..]);
            t
        }
        None => text.to_string(),
    };
    match map {
        Some((map, base)) => with_map(inner, cfg, path, &text, &map, &base, idx),
        None => without_map(
            inner,
            cfg,
            path,
            &text,
            comment.is_some() && cfg.sourcemaps,
            idx,
        ),
    }
}

fn with_map(
    inner: &Inner,
    cfg: &ProxyConfig,
    path: &str,
    text: &str,
    map: &SourceMap,
    base: &str,
    idx: u32,
) -> Option<(Vec<Option<String>>, String)> {
    let norm = |s: &str| s.trim_start_matches('\u{feff}').replace("\r\n", "\n");
    let ours: Vec<Option<&Original>> = (0..map.sources.len())
        .map(|i| {
            let o = resolve_source(cfg, base, &map.source_path(i)?)?;
            if let Some(Some(content)) = map.sources_content.get(i) {
                if norm(content) != norm(&o.text) {
                    inner.warn(
                        "source_mismatch",
                        &o.file.path,
                        &format!(
                            "{}: the dev server's copy differs from the file on disk; its blocks were not counted from {path}",
                            o.file.path
                        ),
                    );
                    return None;
                }
            }
            Some(o)
        })
        .collect();
    if ours.iter().all(Option::is_none) {
        return None;
    }
    let generated = match rd_scan::scan_source(&cfg.source, path, Lang::JavaScript, text) {
        Ok(g) => g,
        Err(e) => {
            inner.warn("not_instrumented", path, &format!("{path}: {e}"));
            return None;
        }
    };
    let starts = srcmap::line_starts(text);
    // Where a generated position came from, as (original file, byte).
    let original_at = |pos: usize, shifted: bool| -> Option<(&Original, usize)> {
        let (line, col) = srcmap::position(text, &starts, pos);
        let (src, oline, ocol) = if shifted {
            map.lookup_shifted(line, col)?
        } else {
            map.lookup(line, col)?
        };
        let orig = (*ours.get(src as usize)?)?;
        Some((
            orig,
            srcmap::byte_at(&orig.text, &orig.starts, oline, ocol)?,
        ))
    };
    let ids: Vec<Option<String>> = generated
        .blocks
        .iter()
        .map(|b| {
            // 1. The block's own start lands on the start of an original block
            //    of the same kind: that block.
            if let Some((orig, byte)) = original_at(b.start_byte, true) {
                if let Some(o) = orig
                    .file
                    .blocks
                    .iter()
                    .rev()
                    .find(|o| o.start_byte == byte && o.kind == b.kind)
                {
                    return Some(o.id.clone());
                }
            }
            // 2. Else the innermost original block around its first statement
            //    (transforms may insert unmapped code there, e.g. React
            //    Refresh's `_s()`), then around its start.
            original_at(b.probe, false)
                .or_else(|| original_at(b.start_byte, false))
                .and_then(|(orig, byte)| orig.innermost(byte).map(str::to_string))
        })
        .collect();
    if ids.iter().all(Option::is_none) {
        return None;
    }
    let mask: Vec<bool> = ids.iter().map(Option::is_some).collect();
    let inst = instrument_js_masked(text, &generated, idx, &inner.prelude, Some(&mask));
    let mut out = inst.text.clone();
    if cfg.keep_devtools_maps {
        // Move every mapping by the text inserted before it.
        let new_starts = srcmap::line_starts(&out);
        let shift = |line: u32, col: u32| -> (u32, u32) {
            match srcmap::byte_at(text, &starts, line, col) {
                Some(b) => srcmap::position(&out, &new_starts, inst.shift(b)),
                None => (line, col),
            }
        };
        let rewritten = map.rewritten(shift);
        if let Ok(json) = serde_json::to_vec(&rewritten) {
            out.push_str("\n//# sourceMappingURL=data:application/json;base64,");
            out.push_str(&srcmap::base64_encode(&json));
            out.push('\n');
        }
    }
    Some((ids, out))
}

fn without_map(
    inner: &Inner,
    cfg: &ProxyConfig,
    path: &str,
    text: &str,
    had_comment: bool,
    idx: u32,
) -> Option<(Vec<Option<String>>, String)> {
    let orig = original_for_url(cfg, path)?;
    let generated =
        rd_scan::scan_source(&cfg.source, &orig.file.path, Lang::JavaScript, text).ok()?;
    let known: HashSet<&str> = orig.file.blocks.iter().map(|b| b.id.as_str()).collect();
    let ids: Vec<Option<String>> = generated
        .blocks
        .iter()
        .map(|b| known.contains(b.id.as_str()).then(|| b.id.clone()))
        .collect();
    if ids.iter().all(Option::is_none) {
        return None;
    }
    if text.trim_end() != orig.text.trim_end() {
        let why = if had_comment {
            "its source map could not be read"
        } else if cfg.sourcemaps {
            "it has no source map"
        } else {
            "frontend.sourcemaps is off"
        };
        inner.warn(
            "no_sourcemap",
            &orig.file.path,
            &format!(
                "{}: served as {path}, which differs from the file on disk and {why}; blocks were matched by name, so lines may be off",
                orig.file.path
            ),
        );
    }
    let mask: Vec<bool> = ids.iter().map(Option::is_some).collect();
    let inst = instrument_js_masked(text, &generated, idx, &inner.prelude, Some(&mask));
    Some((ids, inst.text))
}

/// `base` + `rel` as a URL path, with `.` and `..` resolved.
pub(crate) fn join_url_path(base: &str, rel: &str) -> String {
    let rel = rel.split(['?', '#']).next().unwrap_or_default();
    let mut segs: Vec<&str> = Vec::new();
    if !rel.starts_with('/') {
        let dir = &base[..base.rfind('/').map(|i| i + 1).unwrap_or(0)];
        segs.extend(dir.split('/').filter(|s| !s.is_empty()));
    }
    for s in rel.split('/') {
        match s {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            s => segs.push(s),
        }
    }
    format!("/{}", segs.join("/"))
}

async fn fetch_map(
    inner: &Inner,
    up: &Upstream,
    js_path: &str,
    url: &str,
) -> Option<(Vec<u8>, String)> {
    let map_path = if let Some(rest) = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
    {
        // An absolute URL: only follow it on this origin.
        let (auth, p) = rest.split_once('/').unwrap_or((rest, ""));
        if !auth.eq_ignore_ascii_case(&up.authority) && !up.loopback {
            return None;
        }
        join_url_path("/", p)
    } else {
        join_url_path(js_path, url)
    };
    let bytes = fetch(inner, up, &map_path).await?;
    Some((bytes, map_path))
}

async fn fetch(inner: &Inner, up: &Upstream, path: &str) -> Option<Vec<u8>> {
    let uri = format!("http://{}{}", up.authority, path)
        .parse::<hyper::Uri>()
        .ok()?;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("identity"),
    );
    set_host(&mut headers, up);
    let mut builder = hyper::Request::builder().method(Method::GET).uri(uri);
    if let Some(h) = builder.headers_mut() {
        *h = headers;
    }
    let resp = inner
        .client
        .request(builder.body(Full::new(Bytes::new())).ok()?)
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let (parts, body) = resp.into_parts();
    let bytes = buffered(Body::new(body)).await.ok()?;
    match decode(&parts.headers, &bytes) {
        Ok(Some(d)) => Some(d),
        Ok(None) => Some(bytes.to_vec()),
        Err(_) => None,
    }
}

fn percent_decode(s: &str) -> String {
    String::from_utf8_lossy(&srcmap::data_url(&format!("data:,{s}")).unwrap_or_default())
        .into_owned()
}

fn windows_abs(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() > 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'/' || b[2] == b'\\')
}

/// The original file a map's source entry names, if it is under `frontend.root`.
fn resolve_source<'a>(cfg: &'a ProxyConfig, base: &str, source: &str) -> Option<&'a Original> {
    let o = &cfg.originals;
    let s = source.replace('\\', "/");
    if let Some(rest) = s.strip_prefix("file://") {
        let p = percent_decode(rest);
        let p = p.strip_prefix('/').filter(|q| windows_abs(q)).unwrap_or(&p);
        return o.by_path(Path::new(p));
    }
    if let Some(rest) = s.strip_prefix("webpack://") {
        let rest = rest.split_once('/').map(|(_, r)| r).unwrap_or(rest);
        let rest = rest.trim_start_matches("./");
        return o
            .by_path(&cfg.source_dir.join(rest))
            .or_else(|| o.by_suffix(rest));
    }
    if windows_abs(&s) {
        return o.by_path(Path::new(&s));
    }
    if let Some(rest) = s.strip_prefix("/@fs") {
        let p = rest
            .strip_prefix('/')
            .filter(|q| windows_abs(q))
            .unwrap_or(rest);
        return o.by_path(Path::new(p));
    }
    if s.starts_with('/') {
        if let Some(f) = o.by_path(Path::new(&s)) {
            return Some(f);
        }
    }
    let url_path = join_url_path(base, &s);
    o.by_path(&cfg.source_dir.join(url_path.trim_start_matches('/')))
        .or_else(|| o.by_suffix(&url_path))
}

/// The original file a served URL path is, for scripts without a usable map.
fn original_for_url<'a>(cfg: &'a ProxyConfig, path: &str) -> Option<&'a Original> {
    let o = &cfg.originals;
    if let Some(rest) = path.strip_prefix("/@fs") {
        let p = rest
            .strip_prefix('/')
            .filter(|q| windows_abs(q))
            .unwrap_or(rest);
        return o.by_path(Path::new(p));
    }
    let rel = percent_decode(path.trim_start_matches('/'));
    o.by_path(&cfg.source_dir.join(&rel))
        .or_else(|| o.by_path(&cfg.root.join(&rel)))
        .or_else(|| o.by_suffix(&rel))
}

/// Pass a WebSocket (or other) upgrade straight through to the upstream.
async fn tunnel(up: &Upstream, mut req: Request<Body>) -> Response {
    let client_upgrade = hyper::upgrade::on(&mut req);
    let (parts, _) = req.into_parts();
    let pq = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".into());
    let stream = match tokio::net::TcpStream::connect(&up.authority).await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "dev server unreachable for an upgrade");
            return StatusCode::BAD_GATEWAY.into_response();
        }
    };
    let _ = stream.set_nodelay(true);
    let (mut sender, conn) = match hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(
        TokioIo::new(stream),
    )
    .await
    {
        Ok(x) => x,
        Err(e) => {
            tracing::warn!(error = %e, "upgrade handshake failed");
            return StatusCode::BAD_GATEWAY.into_response();
        }
    };
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    let mut headers = parts.headers;
    set_host(&mut headers, up);
    let mut builder = hyper::Request::builder().method(parts.method).uri(pq);
    if let Some(h) = builder.headers_mut() {
        *h = headers;
    }
    let Ok(upstream_req) = builder.body(Empty::<Bytes>::new()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let resp = match sender.send_request(upstream_req).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "upgrade request failed");
            return StatusCode::BAD_GATEWAY.into_response();
        }
    };
    if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        let (mut p, body) = resp.into_parts();
        strip_hop_by_hop(&mut p.headers);
        return Response::from_parts(p, Body::new(body));
    }
    let resp_headers = resp.headers().clone();
    let upstream_upgrade = hyper::upgrade::on(resp);
    tokio::spawn(async move {
        if let (Ok(c), Ok(u)) = (client_upgrade.await, upstream_upgrade.await) {
            let mut c = TokioIo::new(c);
            let mut u = TokioIo::new(u);
            let _ = tokio::io::copy_bidirectional(&mut c, &mut u).await;
        }
    });
    let mut out = Response::new(Body::empty());
    *out.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    *out.headers_mut() = resp_headers;
    out
}

/// Normalised key for an absolute path: `/` separators, `.` and `..` resolved,
/// lower case on Windows.
pub(crate) fn path_key(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    let mut segs: Vec<&str> = Vec::new();
    let absolute = s.starts_with('/');
    for seg in s.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            seg => segs.push(seg),
        }
    }
    let joined = segs.join("/");
    let out = if absolute {
        format!("/{joined}")
    } else {
        joined
    };
    if cfg!(windows) {
        out.to_ascii_lowercase()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rejects_oversized_rewrite_bodies() {
        assert!(buffered(Body::from(vec![0u8; MAX_BODY + 1])).await.is_err());
    }

    #[test]
    fn upstream_parsing() {
        let u = parse_upstream("http://127.0.0.1:5173/").unwrap();
        assert_eq!(u.authority, "127.0.0.1:5173");
        assert!(u.loopback);
        let u = parse_upstream("http://localhost:3000").unwrap();
        assert!(u.loopback);
        let u = parse_upstream("http://web").unwrap();
        assert_eq!(u.authority, "web:80");
        assert!(!u.loopback);
        assert!(parse_upstream("https://127.0.0.1:5173").is_err());
        assert!(parse_upstream("127.0.0.1:5173").is_err());
    }

    #[test]
    fn url_paths_join() {
        assert_eq!(join_url_path("/src/App.tsx", "App.tsx"), "/src/App.tsx");
        assert_eq!(join_url_path("/src/a/b.js", "../c.ts?x=1"), "/src/c.ts");
        assert_eq!(join_url_path("/assets/x.js", "/src/y.ts"), "/src/y.ts");
        assert_eq!(join_url_path("/x.js", "../../y.ts"), "/y.ts");
    }

    #[test]
    fn upgrades_are_detected() {
        let mut h = HeaderMap::new();
        h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        h.insert(
            header::CONNECTION,
            HeaderValue::from_static("keep-alive, Upgrade"),
        );
        assert!(is_upgrade(&h));
        h.remove(header::CONNECTION);
        assert!(!is_upgrade(&h));
    }

    #[test]
    fn decodes_gzip_and_br() {
        use std::io::Write as _;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"console.log(1)").unwrap();
        let gz = gz.finish().unwrap();
        let mut h = HeaderMap::new();
        h.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        assert_eq!(decode(&h, &gz).unwrap().unwrap(), b"console.log(1)");
        // "hello" compressed with brotli (quality 11)
        let br: &[u8] = &[0x0b, 0x02, 0x80, 0x68, 0x65, 0x6c, 0x6c, 0x6f, 0x03];
        h.insert(header::CONTENT_ENCODING, HeaderValue::from_static("br"));
        assert_eq!(decode(&h, br).unwrap().unwrap(), b"hello");
        h.insert(header::CONTENT_ENCODING, HeaderValue::from_static("zstd"));
        assert!(decode(&h, b"x").is_err());
        h.remove(header::CONTENT_ENCODING);
        assert!(decode(&h, b"x").unwrap().is_none());
    }

    #[test]
    fn path_keys_resolve_dots() {
        let k = path_key(Path::new("/a/b/../c/./d.ts"));
        assert_eq!(k, "/a/c/d.ts");
    }
}
