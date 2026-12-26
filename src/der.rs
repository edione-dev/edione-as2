//! Just enough BER/DER to read and write CMS.

/// One element: its tag, where it starts, its content, and where it ends (after the end-of-contents, if any).
#[derive(Clone, Copy, Debug)]
pub struct El {
    pub tag: u8,
    pub start: usize,
    pub from: usize,
    pub to: usize,
    pub end: usize,
}

type Res<T> = Result<T, &'static str>;
const BAD: &str = "not valid BER/DER";
const MAX_DEPTH: u8 = 32;

/// The element at `pos`. Indefinite lengths (BER, as Java's BouncyCastle often writes) are walked to their end.
pub fn at(d: &[u8], pos: usize) -> Res<El> {
    at_depth(d, pos, 0)
}

fn at_depth(d: &[u8], pos: usize, depth: u8) -> Res<El> {
    if depth > MAX_DEPTH {
        return Err("BER/DER nested too deeply");
    }
    let tag = *d.get(pos).ok_or(BAD)?;
    let first = *d.get(pos + 1).ok_or(BAD)? as usize;
    if tag & 0x1f == 0x1f {
        return Err(BAD); // tags of more than one byte: not in CMS
    }
    if first == 0x80 {
        if tag & 0x20 == 0 {
            return Err(BAD);
        }
        let mut p = pos + 2;
        loop {
            if d.get(p..).ok_or(BAD)?.starts_with(&[0, 0]) {
                return Ok(El { tag, start: pos, from: pos + 2, to: p, end: p + 2 });
            }
            p = at_depth(d, p, depth + 1)?.end;
        }
    }
    let (len, from) = if first < 0x80 {
        (first, pos + 2)
    } else {
        let k = first & 0x7f;
        if k > 4 {
            return Err(BAD);
        }
        let bytes = d.get(pos + 2..pos + 2 + k).ok_or(BAD)?;
        (bytes.iter().fold(0usize, |a, b| (a << 8) | *b as usize), pos + 2 + k)
    };
    // checked: on wasm32 a length near 4 GB would wrap around
    let end = from.checked_add(len).filter(|e| *e <= d.len()).ok_or(BAD)?;
    Ok(El { tag, start: pos, from, to: end, end })
}

/// The elements inside a constructed one.
pub fn children(d: &[u8], e: &El) -> Res<Vec<El>> {
    let d = &d[..e.to];
    let mut out = Vec::new();
    let mut p = e.from;
    while p < e.to {
        let c = at(d, p)?;
        p = c.end;
        out.push(c);
    }
    Ok(out)
}

/// An OCTET STRING's bytes, also when BER splits it into pieces.
pub fn octets(d: &[u8], e: &El) -> Res<Vec<u8>> {
    match e.tag {
        0x04 => Ok(d[e.from..e.to].to_vec()),
        0x24 | 0xa0 => pieces(d, e, 0),
        _ => Err("an OCTET STRING was expected"),
    }
}

fn pieces(d: &[u8], e: &El, depth: u8) -> Res<Vec<u8>> {
    if depth > MAX_DEPTH {
        return Err("BER/DER nested too deeply");
    }
    let mut out = Vec::new();
    for c in children(d, e)? {
        match c.tag {
            0x04 => out.extend_from_slice(&d[c.from..c.to]),
            0x24 => out.extend(pieces(d, &c, depth + 1)?),
            _ => return Err("an OCTET STRING was expected"),
        }
    }
    Ok(out)
}

/// The OID and the parameters of an AlgorithmIdentifier.
pub fn algorithm<'a>(d: &'a [u8], e: &El) -> Res<(&'a [u8], Option<El>)> {
    let k = children(d, e)?;
    match k.first() {
        Some(o) if o.tag == 0x06 => Ok((&d[o.from..o.to], k.get(1).copied())),
        _ => Err("an algorithm without an OID"),
    }
}

/// Writes one DER element.
pub fn write(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let n: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = vec![tag];
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let len: Vec<u8> = n.to_be_bytes().into_iter().skip_while(|x| *x == 0).collect();
        out.push(0x80 | len.len() as u8);
        out.extend(len);
    }
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_and_reads_every_length_form() {
        for n in [0, 1, 127, 128, 255, 256, 65535, 65536] {
            let e = write(0x04, &[&vec![7; n]]);
            let r = at(&e, 0).unwrap();
            assert_eq!((r.to - r.from, r.end), (n, e.len()));
            assert_eq!(octets(&e, &r).unwrap(), vec![7; n]);
        }
    }

    #[test]
    fn joins_an_octet_string_in_pieces() {
        // 24 80 (04 01 41) (04 02 42 43) 00 00
        let d = [0x24, 0x80, 4, 1, 0x41, 4, 2, 0x42, 0x43, 0, 0];
        assert_eq!(octets(&d, &at(&d, 0).unwrap()).unwrap(), b"ABC");
    }

    #[test]
    fn refuses_malformed_input() {
        for d in [
            &[][..],
            &[0x30],
            &[0x30, 5, 0],                          // too short
            &[0x30, 0x84, 0xff, 0xff, 0xff, 0xff],  // a length near 4 GB
            &[0x30, 0x85, 0, 0, 0, 0, 1, 0],        // a length of 5 bytes
            &[0x30, 0x80, 4, 1],                    // indefinite, no end
            &[0x04, 0x80, 0, 0],                    // indefinite, but primitive
            &[0x1f, 1, 0],                          // a long tag
        ] {
            assert!(at(d, 0).is_err(), "{d:02x?}");
        }
        assert!(at(&[0x30, 0x80].repeat(100_000), 0).is_err());
    }
}
