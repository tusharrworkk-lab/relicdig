// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 TestRelic AI and RelicDig contributors

//! Source map v3 for served bundles: find the map a script points at, decode
//! its `mappings`, look up where generated code came from, and (for
//! `frontend.keep_devtools_maps`) re-encode the map after counters were
//! inserted.
//!
//! Columns in source maps count UTF-16 code units; lines and columns are
//! 0-based. The format is small enough that a dependency would add more than
//! it saves.

use serde_json::Value;

/// `(source index, original line, original column, name index)`.
pub type OrigPos = (u32, u32, u32, Option<u32>);

/// One mapping on a generated line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    /// Generated column (UTF-16 code units).
    pub gen_col: u32,
    pub orig: Option<OrigPos>,
}

/// A decoded source map.
#[derive(Debug, Clone)]
pub struct SourceMap {
    pub sources: Vec<String>,
    pub source_root: Option<String>,
    pub sources_content: Vec<Option<String>>,
    pub names: Vec<String>,
    /// One entry per generated line, segments sorted by column.
    pub lines: Vec<Vec<Segment>>,
    /// The JSON as read, for re-encoding with the other fields kept.
    raw: Value,
}

/// A `sourceMappingURL` comment found in a script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapComment {
    pub url: String,
    /// Byte range of the whole comment line (without its line break).
    pub start: usize,
    pub end: usize,
}

/// The last `//# sourceMappingURL=` (or legacy `//@`) comment, if any.
pub fn find_comment(js: &str) -> Option<MapComment> {
    for marker in ["//# sourceMappingURL=", "//@ sourceMappingURL="] {
        let mut from = js.len();
        while let Some(at) = js[..from].rfind(marker) {
            // Must start a line (after optional whitespace), or it is in a string.
            let line_start = js[..at].rfind('\n').map(|i| i + 1).unwrap_or(0);
            if js[line_start..at].trim().is_empty() {
                let url_start = at + marker.len();
                let end = js[url_start..]
                    .find(['\n', '\r'])
                    .map(|i| url_start + i)
                    .unwrap_or(js.len());
                let url = js[url_start..end].trim().to_string();
                if url.is_empty() {
                    return None;
                }
                return Some(MapComment {
                    url,
                    start: at,
                    end,
                });
            }
            from = at;
        }
    }
    None
}

fn b64_value(c: u8) -> Option<u32> {
    Some(match c {
        b'A'..=b'Z' => (c - b'A') as u32,
        b'a'..=b'z' => (c - b'a') as u32 + 26,
        b'0'..=b'9' => (c - b'0') as u32 + 52,
        b'+' | b'-' => 62,
        b'/' | b'_' => 63,
        _ => return None,
    })
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Decode standard or URL-safe base64, ignoring padding and whitespace.
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0;
    for &c in s.as_bytes() {
        if c == b'=' || c.is_ascii_whitespace() {
            continue;
        }
        acc = (acc << 6) | b64_value(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// Standard base64 with padding.
pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn percent_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// The bytes of a `data:` URL, base64 or percent-encoded.
pub fn data_url(url: &str) -> Option<Vec<u8>> {
    let rest = url.strip_prefix("data:")?;
    let (meta, payload) = rest.split_once(',')?;
    if meta.split(';').any(|p| p.eq_ignore_ascii_case("base64")) {
        base64_decode(payload)
    } else {
        Some(percent_decode(payload))
    }
}

/// Decode one segment's base64 VLQ fields.
fn vlq_fields(seg: &str) -> Option<Vec<i64>> {
    let mut out = Vec::with_capacity(5);
    let mut value: i64 = 0;
    let mut shift = 0;
    for &c in seg.as_bytes() {
        let digit = i64::from(b64_value(c)?);
        value += (digit & 31) << shift;
        if digit & 32 != 0 {
            shift += 5;
            if shift > 60 {
                return None;
            }
        } else {
            let negative = value & 1 == 1;
            let v = value >> 1;
            out.push(if negative { -v } else { v });
            value = 0;
            shift = 0;
        }
    }
    (shift == 0).then_some(out)
}

fn vlq_push(out: &mut String, v: i64) {
    let mut n = if v < 0 { ((-v) << 1) | 1 } else { v << 1 };
    loop {
        let mut digit = n & 31;
        n >>= 5;
        if n > 0 {
            digit |= 32;
        }
        out.push(B64[digit as usize] as char);
        if n == 0 {
            break;
        }
    }
}

impl SourceMap {
    /// Parse a v3 source map. Index maps (`sections`) are not supported.
    pub fn parse(json: &[u8]) -> Option<SourceMap> {
        let text = std::str::from_utf8(json).ok()?;
        // Some servers prefix maps with `)]}'` to defeat JSON hijacking.
        let text = text.strip_prefix(")]}'").unwrap_or(text);
        let raw: Value = serde_json::from_str(text).ok()?;
        if raw.get("sections").is_some() {
            return None;
        }
        let strings = |key: &str| -> Vec<String> {
            raw[key]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|v| v.as_str().unwrap_or_default().to_string())
                        .collect()
                })
                .unwrap_or_default()
        };
        let sources = strings("sources");
        let names = strings("names");
        let sources_content = raw["sourcesContent"]
            .as_array()
            .map(|a| a.iter().map(|v| v.as_str().map(str::to_string)).collect())
            .unwrap_or_default();
        let source_root = raw["sourceRoot"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let mappings = raw["mappings"].as_str()?;
        let mut lines = Vec::new();
        let (mut src, mut line, mut col, mut name) = (0i64, 0i64, 0i64, 0i64);
        for text_line in mappings.split(';') {
            let mut gen_col = 0i64;
            let mut segs = Vec::new();
            for seg in text_line.split(',').filter(|s| !s.is_empty()) {
                let f = vlq_fields(seg)?;
                if f.is_empty() {
                    continue;
                }
                gen_col += f[0];
                let orig = if f.len() >= 4 {
                    src += f[1];
                    line += f[2];
                    col += f[3];
                    let n = if f.len() >= 5 {
                        name += f[4];
                        Some(name)
                    } else {
                        None
                    };
                    (src >= 0 && line >= 0 && col >= 0).then(|| {
                        (
                            src as u32,
                            line as u32,
                            col as u32,
                            n.filter(|n| *n >= 0).map(|n| n as u32),
                        )
                    })
                } else {
                    None
                };
                if gen_col >= 0 {
                    segs.push(Segment {
                        gen_col: gen_col as u32,
                        orig,
                    });
                }
            }
            segs.sort_by_key(|s| s.gen_col);
            lines.push(segs);
        }
        Some(SourceMap {
            sources,
            source_root,
            sources_content,
            names,
            lines,
            raw,
        })
    }

    /// Where generated `(line, col)` came from: the nearest mapping at or
    /// before it on the same line, else the first one after it on that line.
    /// Returns `(source index, original line, original column)`.
    pub fn lookup(&self, line: u32, col: u32) -> Option<(u32, u32, u32)> {
        let segs = self.lines.get(line as usize)?;
        let i = segs.partition_point(|s| s.gen_col <= col);
        // A one-field segment explicitly ends the previous mapping.
        let found = segs[..i].last().or_else(|| segs.first())?.orig?;
        Some((found.0, found.1, found.2))
    }

    /// Like [`SourceMap::lookup`], but from the nearest mapping at or before
    /// `col` on the line, moved on by the distance to it: exact for code the
    /// transform copied unchanged (TypeScript with its types stripped).
    pub fn lookup_shifted(&self, line: u32, col: u32) -> Option<(u32, u32, u32)> {
        let segs = self.lines.get(line as usize)?;
        let i = segs.partition_point(|s| s.gen_col <= col);
        let seg = segs[..i].last()?;
        let (src, oline, ocol, _) = seg.orig?;
        Some((src, oline, ocol.checked_add(col - seg.gen_col)?))
    }

    /// The source entry with `sourceRoot` applied, as the map gives it.
    pub fn source_path(&self, index: usize) -> Option<String> {
        let s = self.sources.get(index)?;
        match &self.source_root {
            Some(root)
                if !s.contains("://")
                    && !s.starts_with('/')
                    && !s.as_bytes().get(1).is_some_and(|c| *c == b':') =>
            {
                Some(format!("{}/{}", root.trim_end_matches('/'), s))
            }
            _ => Some(s.clone()),
        }
    }

    /// Re-encode with every generated position moved by `shift`, which takes
    /// `(line, col)` in the old script and returns it in the new one.
    pub fn rewritten(&self, shift: impl Fn(u32, u32) -> (u32, u32)) -> Value {
        let mut moved: Vec<(u32, u32, Option<OrigPos>)> = Vec::new();
        for (line, segs) in self.lines.iter().enumerate() {
            for s in segs {
                let (l, c) = shift(line as u32, s.gen_col);
                moved.push((l, c, s.orig));
            }
        }
        moved.sort_by_key(|m| (m.0, m.1));
        let mut out = String::new();
        let (mut src, mut oline, mut ocol, mut name) = (0i64, 0i64, 0i64, 0i64);
        let mut cur_line = 0u32;
        let mut prev_col = 0i64;
        let mut first_on_line = true;
        for (l, c, orig) in moved {
            while cur_line < l {
                out.push(';');
                cur_line += 1;
                prev_col = 0;
                first_on_line = true;
            }
            if !first_on_line {
                out.push(',');
            }
            first_on_line = false;
            vlq_push(&mut out, i64::from(c) - prev_col);
            prev_col = i64::from(c);
            if let Some((s, ol, oc, n)) = orig {
                vlq_push(&mut out, i64::from(s) - src);
                vlq_push(&mut out, i64::from(ol) - oline);
                vlq_push(&mut out, i64::from(oc) - ocol);
                src = i64::from(s);
                oline = i64::from(ol);
                ocol = i64::from(oc);
                if let Some(n) = n {
                    vlq_push(&mut out, i64::from(n) - name);
                    name = i64::from(n);
                }
            }
        }
        let mut raw = self.raw.clone();
        raw["mappings"] = Value::String(out);
        raw
    }
}

/// Byte offset where each line starts.
pub fn line_starts(text: &str) -> Vec<usize> {
    let mut v = vec![0];
    v.extend(
        text.bytes()
            .enumerate()
            .filter(|(_, b)| *b == b'\n')
            .map(|(i, _)| i + 1),
    );
    v
}

/// `(line, UTF-16 column)` of a byte offset.
pub fn position(text: &str, starts: &[usize], byte: usize) -> (u32, u32) {
    let byte = byte.min(text.len());
    let line = match starts.binary_search(&byte) {
        Ok(l) => l,
        Err(l) => l - 1,
    };
    let start = starts[line];
    let col: usize = text
        .get(start..byte)
        .map(|s| s.chars().map(char::len_utf16).sum())
        .unwrap_or(byte - start);
    (line as u32, col as u32)
}

/// Byte offset of `(line, UTF-16 column)`, clamped to the line.
pub fn byte_at(text: &str, starts: &[usize], line: u32, col: u32) -> Option<usize> {
    let start = *starts.get(line as usize)?;
    let end = starts
        .get(line as usize + 1)
        .map(|e| e - 1)
        .unwrap_or(text.len());
    let mut units = 0u32;
    for (i, ch) in text.get(start..end)?.char_indices() {
        if units >= col {
            return Some(start + i);
        }
        units += ch.len_utf16() as u32;
    }
    Some(end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vlq_round_trip() {
        for v in [0i64, 1, -1, 15, 16, -16, 1000, -123456] {
            let mut s = String::new();
            vlq_push(&mut s, v);
            assert_eq!(vlq_fields(&s), Some(vec![v]), "{v} -> {s}");
        }
    }

    #[test]
    fn base64_round_trip() {
        for s in ["", "a", "ab", "abc", "abcd", "{\"version\":3}"] {
            assert_eq!(
                base64_decode(&base64_encode(s.as_bytes())).as_deref(),
                Some(s.as_bytes())
            );
        }
    }

    #[test]
    fn finds_the_last_line_comment_only() {
        let js = "const s = '//# sourceMappingURL=nope.map';\nf();\n//# sourceMappingURL=data:application/json;base64,e30=\n";
        let c = find_comment(js).unwrap();
        assert_eq!(c.url, "data:application/json;base64,e30=");
        assert_eq!(
            &js[c.start..c.end],
            "//# sourceMappingURL=data:application/json;base64,e30="
        );
        assert_eq!(find_comment("x = '//# sourceMappingURL=a.map'"), None);
    }

    #[test]
    fn data_urls() {
        assert_eq!(
            data_url("data:application/json;charset=utf-8;base64,e30=").unwrap(),
            b"{}"
        );
        assert_eq!(data_url("data:application/json,%7B%7D").unwrap(), b"{}");
    }

    #[test]
    fn unmapped_segment_ends_coverage() {
        let m = SourceMap::parse(
            br#"{"version":3,"sources":["a.ts"],"names":[],"mappings":"AAAA,I,IAAI"}"#,
        )
        .unwrap();
        assert_eq!(m.lookup(0, 3), Some((0, 0, 0)));
        for col in 4..8 {
            assert_eq!(m.lookup(0, col), None);
            assert_eq!(m.lookup_shifted(0, col), None);
        }
        assert_eq!(m.lookup(0, 8), Some((0, 0, 4)));
    }

    #[test]
    fn decode_lookup_and_rewrite() {
        // a.js line 0: col 0 -> src 0 (0,0); col 4 -> (0,4); line 1: col 2 -> (2,0)
        let map = br#"{"version":3,"sources":["a.ts"],"names":[],"mappings":"AAAA,IAAI;EAEJ"}"#;
        let m = SourceMap::parse(map).unwrap();
        assert_eq!(m.lookup(0, 0), Some((0, 0, 0)));
        assert_eq!(m.lookup(0, 6), Some((0, 0, 4)));
        assert_eq!(
            m.lookup(1, 1),
            Some((0, 2, 0)),
            "first mapping after on the line"
        );
        assert_eq!(m.lookup(1, 9), Some((0, 2, 0)));
        assert_eq!(m.lookup(5, 0), None);
        let same = m.rewritten(|l, c| (l, c));
        assert_eq!(same["mappings"], "AAAA,IAAI;EAEJ");
        let shifted = SourceMap::parse(
            serde_json::to_string(&m.rewritten(|l, c| (l + 1, c + 3)))
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(shifted.lookup(1, 3), Some((0, 0, 0)));
        assert_eq!(shifted.lookup(2, 5), Some((0, 2, 0)));
        assert_eq!(shifted.sources, vec!["a.ts".to_string()]);
    }

    #[test]
    fn utf16_positions() {
        let text = "a\n😀b\nc";
        let starts = line_starts(text);
        assert_eq!(position(text, &starts, 2), (1, 0));
        // after the emoji: 4 bytes, 2 UTF-16 units
        assert_eq!(position(text, &starts, 6), (1, 2));
        assert_eq!(byte_at(text, &starts, 1, 2), Some(6));
        assert_eq!(byte_at(text, &starts, 2, 0), Some(8));
        assert_eq!(byte_at(text, &starts, 1, 99), Some(7));
    }

    #[test]
    fn source_root_applies_to_relative_sources() {
        let m = SourceMap::parse(
            br#"{"version":3,"sourceRoot":"/src/","sources":["a.ts","/abs/b.ts","webpack://x/c.ts"],"mappings":""}"#,
        )
        .unwrap();
        assert_eq!(m.source_path(0).as_deref(), Some("/src/a.ts"));
        assert_eq!(m.source_path(1).as_deref(), Some("/abs/b.ts"));
        assert_eq!(m.source_path(2).as_deref(), Some("webpack://x/c.ts"));
    }
}
