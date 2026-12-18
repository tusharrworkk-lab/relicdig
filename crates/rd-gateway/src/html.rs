// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 TestRelic AI and RelicDig contributors

//! Locate opening tags without reserializing the page or changing script literals.

fn tag_end(text: &str) -> Option<usize> {
    let mut quote = None;
    for (i, b) in text.bytes().enumerate() {
        match quote {
            Some(q) if q == b => quote = None,
            None if matches!(b, b'\'' | b'"') => quote = Some(b),
            None if b == b'>' => return Some(i + 1),
            _ => {}
        }
    }
    None
}

/// Input is ASCII-lowercased, so offsets still index the original UTF-8.
pub(crate) fn tags(lower: &str) -> impl Iterator<Item = (&str, usize, usize)> {
    let mut pos = 0;
    std::iter::from_fn(move || {
        loop {
            let start = pos + lower[pos..].find('<')?;
            let rest = &lower[start..];
            if let Some(comment) = rest.strip_prefix("<!--") {
                pos = start + 4 + comment.find("-->")? + 3;
                continue;
            }
            pos = start + 1;
            let first = *lower.as_bytes().get(pos)?;
            if matches!(first, b'!' | b'?' | b'/') {
                pos += tag_end(&lower[pos..])?;
                continue;
            }
            if !first.is_ascii_alphabetic() {
                continue;
            }
            let name = lower[pos..]
                .split(|c: char| c.is_ascii_whitespace() || c == '/' || c == '>')
                .next()?;
            let end = pos + tag_end(&lower[pos..])?;
            pos = end;
            if matches!(
                name,
                "script"
                    | "style"
                    | "textarea"
                    | "title"
                    | "xmp"
                    | "iframe"
                    | "noembed"
                    | "noframes"
                    | "noscript"
            ) {
                let close = format!("</{name}");
                loop {
                    pos += lower[pos..].find(&close)? + close.len();
                    let next = *lower.as_bytes().get(pos)?;
                    if next.is_ascii_whitespace() || matches!(next, b'>' | b'/') {
                        pos += tag_end(&lower[pos..])?;
                        break;
                    }
                }
            }
            return Some((name, start, end));
        }
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn literal_tags_are_not_markup() {
        let sample = r#"<meta http-equiv="Content-Security-Policy" content="default-src 'self'">"#;
        let prefix = format!("<!-- <head>{sample} --><script>const t = `<head>{sample}`</script>");
        let head = "<HEAD data-label='>'>";
        let page = format!("{prefix}{head}{sample}");
        let result = crate::csp::rewrite_meta(&page, "'sha256-abc='");
        assert!(result.starts_with(&prefix));
        assert_eq!(result.matches("sha256-abc").count(), 1);
        assert_eq!(
            crate::instrument::inject_prelude(&page, "P"),
            format!("{prefix}{head}<script>P</script>{sample}")
        );
    }
}
