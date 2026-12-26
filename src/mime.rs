//! Just enough MIME for AS2.

use base64::{engine::general_purpose::STANDARD, Engine};

fn find(h: &[u8], n: &[u8], from: usize) -> Option<usize> {
    h.get(from..)?.windows(n.len()).position(|w| w == n).map(|i| i + from)
}

/// A header parameter: `boundary="x"` or `boundary=x`. Quoted values may contain `;`.
pub fn param(value: &str, name: &str) -> Option<String> {
    let mut parts = vec![String::new()];
    let (mut quoted, mut escaped) = (false, false);
    for c in value.chars() {
        let last = parts.last_mut().unwrap();
        if escaped {
            last.push(c);
            escaped = false;
        } else if quoted && c == '\\' {
            escaped = true;
        } else if c == '"' {
            quoted = !quoted;
        } else if c == ';' && !quoted {
            parts.push(String::new());
        } else {
            last.push(c);
        }
    }
    parts[1..].iter().find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_string())
    })
}

/// The type of a Content-Type, in lower case, without its parameters.
pub fn media_type(value: &str) -> String {
    value.split(';').next().unwrap_or("").trim().to_ascii_lowercase()
}

/// The parts of a multipart body, without the line end before each delimiter (it belongs to the delimiter).
pub fn multipart<'a>(body: &'a [u8], boundary: &str) -> Result<Vec<&'a [u8]>, &'static str> {
    let lines = delimiters(body, boundary);
    if !lines.last().is_some_and(|l| l.2) {
        return Err("a multipart body without its closing delimiter");
    }
    Ok(lines
        .windows(2)
        .map(|w| {
            let part = &body[w[0].1..w[1].0.max(w[0].1)];
            let part = part.strip_suffix(b"\n").unwrap_or(part);
            part.strip_suffix(b"\r").unwrap_or(part)
        })
        .collect())
}

/// What follows the closing delimiter: normally nothing, or a line end.
pub fn epilogue<'a>(body: &'a [u8], boundary: &str) -> &'a [u8] {
    let closing = delimiters(body, boundary).pop().filter(|l| l.2);
    closing.map_or(&[], |l| &body[l.0 + boundary.len() + 4..])
}

/// The delimiter lines up to the closing one: (where it starts, where the part after it starts, is it the closing one).
fn delimiters(body: &[u8], boundary: &str) -> Vec<(usize, usize, bool)> {
    let delim = format!("--{boundary}").into_bytes();
    let mut lines = Vec::new();
    let mut p = 0;
    while let Some(i) = find(body, &delim, p) {
        p = i + delim.len();
        if i > 0 && body[i - 1] != b'\n' {
            continue;
        }
        let rest = &body[p..];
        let closing = rest.starts_with(b"--");
        let eol = rest.iter().position(|b| *b == b'\n');
        let tail = &rest[..eol.unwrap_or(rest.len())];
        // "--b1" is no delimiter for the boundary "b"
        if !closing && !tail.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        lines.push((i, p + eol.map_or(rest.len(), |e| e + 1), closing));
        if closing {
            break;
        }
    }
    lines
}

/// A MIME entity: its headers (unfolded) and its body.
pub struct Entity<'a> {
    headers: Vec<(String, String)>,
    pub body: &'a [u8],
}

impl<'a> Entity<'a> {
    pub fn parse(e: &'a [u8]) -> Result<Self, &'static str> {
        let (head_end, body) = match (find(e, b"\r\n\r\n", 0), find(e, b"\n\n", 0)) {
            _ if e.starts_with(b"\r\n") => (0, 2),
            (Some(a), Some(b)) if b < a => (b, b + 2),
            (Some(a), _) => (a, a + 4),
            (None, Some(b)) => (b, b + 2),
            _ => return Err("a MIME part without headers"),
        };
        let mut headers: Vec<(String, String)> = Vec::new();
        for line in String::from_utf8_lossy(&e[..head_end]).lines() {
            if line.starts_with([' ', '\t']) {
                if let Some(last) = headers.last_mut() {
                    last.1.push(' ');
                    last.1.push_str(line.trim());
                }
            } else if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        Ok(Entity { headers, body: &e[body..] })
    }

    pub fn header(&self, name: &str) -> &str {
        self.headers.iter().find(|h| h.0.eq_ignore_ascii_case(name)).map_or("", |h| &h.1)
    }

    /// The body without its transfer encoding.
    pub fn decoded(&self) -> Result<Vec<u8>, &'static str> {
        decode(self.header("content-transfer-encoding"), self.body)
    }
}

pub fn decode(transfer_encoding: &str, body: &[u8]) -> Result<Vec<u8>, &'static str> {
    match transfer_encoding.trim().to_ascii_lowercase().as_str() {
        "" | "binary" | "8bit" | "7bit" => Ok(body.to_vec()),
        "base64" => base64_loose(body).ok_or("the content isn't valid base64"),
        _ => Err("a transfer encoding other than binary or base64"),
    }
}

/// Base64 with line breaks.
pub fn base64_loose(b: &[u8]) -> Option<Vec<u8>> {
    let clean: Vec<u8> = b.iter().copied().filter(|c| !c.is_ascii_whitespace()).collect();
    STANDARD.decode(clean).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_parameters() {
        let ct = r#"multipart/signed; Boundary="a;b=\"c\""; micalg=sha-256 ; x"#;
        assert_eq!(param(ct, "boundary").unwrap(), r#"a;b="c""#);
        assert_eq!(param(ct, "micalg").unwrap(), "sha-256");
        assert_eq!(param(ct, "x"), None);
        assert_eq!(media_type("Text/Plain; a=b"), "text/plain");
    }

    #[test]
    fn splits_a_multipart_body() {
        let parts = |b: &'static [u8]| multipart(b, "b");
        assert_eq!(parts(b"preamble\r\n--b\r\none\r\n\r\n--b \r\ntwo\r\n--b--\r\nend").unwrap(), [&b"one\r\n"[..], b"two"]);
        // a longer boundary inside, and one in the middle of a line, are content
        assert_eq!(parts(b"--b\n--b1\nx --b\n--b--").unwrap(), [b"--b1\nx --b"]);
        assert_eq!(parts(b"--b\r\n--b--").unwrap(), [b""]);
        assert!(parts(b"--b\r\none\r\n--b\r\ntwo").is_err());
        assert!(parts(b"").is_err());
        assert_eq!(epilogue(b"--b\r\none\r\n--b-- \r\nend", "b"), b" \r\nend");
        assert_eq!(epilogue(b"--b\r\none", "b"), b"");
    }

    #[test]
    fn reads_an_entity() {
        let e = Entity::parse(b"Content-Type: a/b;\r\n\tc=d\r\nCONTENT-TRANSFER-ENCODING: Base64\r\n\r\nQUJD\r\n").unwrap();
        assert_eq!(e.header("content-type"), "a/b; c=d");
        assert_eq!(e.decoded().unwrap(), b"ABC");
        assert_eq!(Entity::parse(b"\r\nbody").unwrap().body, b"body");
        assert!(Entity::parse(b"no headers").is_err());
    }
}
