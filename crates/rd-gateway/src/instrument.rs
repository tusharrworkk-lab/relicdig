// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 TestRelic AI and RelicDig contributors

//! JavaScript instrumentation and HTML prelude injection.

use rd_scan::{Counter, ScannedFile};

/// The MIT prelude, with `__RD_NONCE__` still in it.
pub const PRELUDE_TEMPLATE: &str = include_str!("../../../agents/browser/prelude.js");

/// The prelude with the run's nonce filled in, minus its license comment lines
/// (they are kept in the shipped file; the injected copy stays small).
pub fn prelude(nonce: &str) -> String {
    let body: String = PRELUDE_TEMPLATE
        .lines()
        .skip_while(|l| l.starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "/* RelicDig prelude (MIT) */{}",
        body.replace("__RD_NONCE__", nonce)
    )
}

/// One text insertion.
struct Insert {
    pos: usize,
    /// Closing inserts sort before opening ones at the same position.
    closing: bool,
    /// For opens: block start (outer first). For closes: block start reversed (inner first).
    order: i64,
    text: String,
}

/// Insert `__rd(file_idx, block_idx)` at the top of every block, and the
/// prelude after any hashbang and directive prologue so the file also works
/// where the HTML prelude did not run (web workers).
pub fn instrument_js(text: &str, file: &ScannedFile, file_idx: u32, prelude: &str) -> String {
    instrument_js_masked(text, file, file_idx, prelude, None).text
}

/// Instrumented text and where text was inserted.
#[derive(Debug, Clone)]
pub struct Instrumented {
    pub text: String,
    /// `(byte in the input, inserted length)` of every insertion made, in order.
    pub inserts: Vec<(usize, usize)>,
}

impl Instrumented {
    /// Where byte `pos` of the input is in the output.
    pub fn shift(&self, pos: usize) -> usize {
        let i = self.inserts.partition_point(|(p, _)| *p <= pos);
        pos + self.inserts[..i].iter().map(|(_, l)| l).sum::<usize>()
    }
}

/// Like [`instrument_js`], but only blocks whose `mask` entry is true get a
/// counter (all of them when `mask` is `None`).
pub fn instrument_js_masked(
    text: &str,
    file: &ScannedFile,
    file_idx: u32,
    prelude: &str,
    mask: Option<&[bool]>,
) -> Instrumented {
    let mut inserts: Vec<Insert> = Vec::with_capacity(file.blocks.len() * 2 + 1);
    for (i, b) in file.blocks.iter().enumerate() {
        if mask.is_some_and(|m| !m.get(i).copied().unwrap_or(false)) {
            continue;
        }
        let call = format!("__rd({file_idx},{i})");
        match b.counter {
            Counter::AfterOpen { pos } => inserts.push(Insert {
                pos,
                closing: false,
                order: b.start_byte as i64,
                text: format!("{call};"),
            }),
            Counter::Wrap { start, end } => {
                inserts.push(Insert {
                    pos: start,
                    closing: false,
                    order: b.start_byte as i64,
                    text: format!("{{{call};"),
                });
                inserts.push(Insert {
                    pos: end,
                    closing: true,
                    order: -(b.start_byte as i64),
                    text: "}".into(),
                });
            }
            Counter::Expr { start, end } => {
                inserts.push(Insert {
                    pos: start,
                    closing: false,
                    order: b.start_byte as i64,
                    text: format!("({call},"),
                });
                inserts.push(Insert {
                    pos: end,
                    closing: true,
                    order: -(b.start_byte as i64),
                    text: ")".into(),
                });
            }
            // C# bodies are instrumented by the .NET build, never served.
            Counter::Body { .. } | Counter::None => {}
        }
    }
    inserts.push(Insert {
        pos: prologue_end(text),
        closing: false,
        order: i64::MIN,
        text: format!(";{prelude};\n"),
    });
    inserts.sort_by(|a, b| {
        a.pos
            .cmp(&b.pos)
            .then(b.closing.cmp(&a.closing))
            .then(a.order.cmp(&b.order))
    });

    let mut out =
        String::with_capacity(text.len() + inserts.iter().map(|i| i.text.len()).sum::<usize>());
    let mut applied = Vec::with_capacity(inserts.len());
    let mut last = 0;
    for ins in inserts {
        let pos = ins.pos.min(text.len());
        if pos < last || !text.is_char_boundary(pos) {
            continue;
        }
        out.push_str(&text[last..pos]);
        out.push_str(&ins.text);
        applied.push((pos, ins.text.len()));
        last = pos;
    }
    out.push_str(&text[last..]);
    Instrumented {
        text: out,
        inserts: applied,
    }
}

/// Byte after a leading hashbang and `"use strict"`-style directives.
fn prologue_end(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut p = 0;
    if text.starts_with("#!") {
        p = text.find('\n').map(|i| i + 1).unwrap_or(text.len());
    }
    loop {
        // skip whitespace and comments
        let mut q = p;
        loop {
            while q < bytes.len() && bytes[q].is_ascii_whitespace() {
                q += 1;
            }
            if text[q..].starts_with("//") {
                q = text[q..]
                    .find('\n')
                    .map(|i| q + i + 1)
                    .unwrap_or(text.len());
            } else if text[q..].starts_with("/*") {
                q = text[q..]
                    .find("*/")
                    .map(|i| q + i + 2)
                    .unwrap_or(text.len());
            } else {
                break;
            }
        }
        if q < bytes.len() && (bytes[q] == b'"' || bytes[q] == b'\'') {
            let quote = bytes[q];
            let mut r = q + 1;
            while r < bytes.len() && bytes[r] != quote && bytes[r] != b'\n' {
                if bytes[r] == b'\\' {
                    r += 1;
                }
                r += 1;
            }
            if r < bytes.len() && bytes[r] == quote {
                let mut s = r + 1;
                while s < bytes.len() && (bytes[s] == b' ' || bytes[s] == b'\t') {
                    s += 1;
                }
                if s < bytes.len() && (bytes[s] == b';' || bytes[s] == b'\n' || bytes[s] == b'\r') {
                    p = s + 1;
                    continue;
                }
            }
        }
        return p;
    }
}

/// Insert `<script>prelude</script>` as the first child of `<head>`.
pub fn inject_prelude(html: &str, prelude: &str) -> String {
    let tag = format!("<script>{prelude}</script>");
    let lower = html.to_ascii_lowercase();
    let mut at = 0;
    for (name, _, end) in crate::html::tags(&lower) {
        match name {
            "html" => at = end,
            "head" => {
                at = end;
                break;
            }
            "body" => break,
            _ => {}
        }
    }
    let mut out = String::with_capacity(html.len() + tag.len());
    out.push_str(&html[..at]);
    out.push_str(&tag);
    out.push_str(&html[at..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rd_scan::{Lang, scan_source};

    fn instrumented(src: &str) -> String {
        let f = scan_source("web", "a.js", Lang::JavaScript, src).unwrap();
        instrument_js(src, &f, 7, "P")
    }

    #[test]
    fn counters_go_at_the_top_of_every_block() {
        let src = "'use strict';\nfunction f(a) {\n  if (a) g();\n  else { h(); }\n  const d = (x) => x * 2;\n  switch (a) { case 1: return 1; default: }\n  try { k(); } catch (e) { m(); }\n}\n";
        insta::assert_snapshot!(instrumented(src));
    }

    #[test]
    fn nested_brace_less_bodies_close_in_order() {
        let src = "function f(a, b) { if (a) if (b) x(); }\n";
        let out = instrumented(src);
        assert!(
            out.contains("if (a) {__rd(7,1);if (b) {__rd(7,2);x();}}"),
            "{out}"
        );
    }

    #[test]
    fn prelude_goes_after_hashbang_and_directives() {
        let src = "#!/usr/bin/env node\n\"use strict\";\n'use client'\nfoo();\n";
        let out = instrumented(src);
        assert!(
            out.starts_with("#!/usr/bin/env node\n\"use strict\";\n'use client'\n;P;\nfoo();"),
            "{out}"
        );
    }

    #[test]
    fn prelude_is_first_child_of_head() {
        let html =
            "<!doctype html><html lang=\"en\"><HEAD><title>x</title></HEAD><body></body></html>";
        assert_eq!(
            inject_prelude(html, "P"),
            "<!doctype html><html lang=\"en\"><HEAD><script>P</script><title>x</title></HEAD><body></body></html>"
        );
        assert_eq!(
            inject_prelude("<p>hi</p>", "P"),
            "<script>P</script><p>hi</p>"
        );
        // `<header>` is not `<head>`
        assert_eq!(
            inject_prelude("<html><header></header></html>", "P"),
            "<html><script>P</script><header></header></html>"
        );
    }

    #[test]
    fn prelude_has_the_nonce() {
        let p = prelude("abc123");
        assert!(p.contains("/__relicdig/abc123/hits"));
        assert!(!p.contains("__RD_NONCE__"));
    }
}
