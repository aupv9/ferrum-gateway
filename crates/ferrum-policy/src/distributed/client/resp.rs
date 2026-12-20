//! RESP2 encoder and a bounded, strict reply parser (design section 4.1). **Owner: RL-03.**
//!
//! Only the shapes the client needs are accepted: simple strings, errors, integers, bulk strings
//! and one level of array. A reply larger than [`MAX_REPLY_BYTES`], a nested array or any framing
//! error is a protocol failure. Error replies are classified on the spot and their text is
//! dropped: no server text ever leaves this module.

/// Largest reply accepted, framing included (design section 5: `size > 1 KiB` is `reply`).
pub(crate) const MAX_REPLY_BYTES: usize = 1024;
/// Largest array accepted (the script reply has six elements).
const MAX_ARRAY_LEN: i64 = 16;
/// `i64` has at most 19 digits plus a sign.
const MAX_INT_DIGITS: usize = 20;

/// What an error reply means to the client; the text itself is discarded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ServerError {
    /// `NOSCRIPT`: the script is not cached; nothing ran.
    NoScript,
    /// `NOPERM`, `WRONGPASS`, `NOAUTH`, or the script's
    /// `ERR The user executing the script can't run this command or subcommand`.
    Auth,
    /// Anything else.
    Other,
}

impl ServerError {
    fn classify(text: &[u8]) -> Self {
        let starts = |prefix: &[u8]| text.starts_with(prefix);
        if starts(b"NOSCRIPT") {
            Self::NoScript
        } else if starts(b"NOPERM")
            || starts(b"WRONGPASS")
            || starts(b"NOAUTH")
            || contains(text, b"can't run this command or subcommand")
        {
            Self::Auth
        } else {
            Self::Other
        }
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// One parsed reply.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Value {
    Simple(Vec<u8>),
    Error(ServerError),
    Int(i64),
    Bulk(Option<Vec<u8>>),
    Array(Option<Vec<Value>>),
}

/// Framing error, nested array, oversized element or bad integer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Protocol;

/// `*<n>\r\n` followed by one bulk string per argument.
pub(crate) fn encode(args: &[&[u8]]) -> Vec<u8> {
    let size = args.iter().map(|a| a.len() + 16).sum::<usize>() + 16;
    let mut out = Vec::with_capacity(size);
    out.push(b'*');
    out.extend_from_slice(args.len().to_string().as_bytes());
    out.extend_from_slice(b"\r\n");
    for arg in args {
        out.push(b'$');
        out.extend_from_slice(arg.len().to_string().as_bytes());
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(arg);
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// `Ok(None)` while `buf` holds an incomplete reply; `Ok(Some((value, consumed)))` once the first
/// reply is complete.
pub(crate) fn parse(buf: &[u8]) -> Result<Option<(Value, usize)>, Protocol> {
    value(buf, 0, 0)
}

fn line(buf: &[u8], at: usize) -> Result<Option<(&[u8], usize)>, Protocol> {
    let rest = &buf[at..];
    match rest.iter().position(|&b| b == b'\n') {
        None => Ok(None),
        Some(0) => Err(Protocol),
        Some(end) => {
            let body = &rest[..end];
            let (text, cr) = body.split_at(end - 1);
            if cr != b"\r" || text.contains(&b'\r') {
                return Err(Protocol);
            }
            Ok(Some((text, at + end + 1)))
        }
    }
}

fn int(text: &[u8]) -> Result<i64, Protocol> {
    let digits = text.strip_prefix(b"-").unwrap_or(text);
    if digits.is_empty()
        || text.len() > MAX_INT_DIGITS
        || !digits.iter().all(u8::is_ascii_digit)
        || (digits.len() > 1 && digits[0] == b'0')
        || text == b"-0"
    {
        return Err(Protocol);
    }
    std::str::from_utf8(text)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or(Protocol)
}

fn value(buf: &[u8], at: usize, depth: u8) -> Result<Option<(Value, usize)>, Protocol> {
    let Some(&kind) = buf.get(at) else {
        return Ok(None);
    };
    if !b"+-:$*".contains(&kind) || (kind == b'*' && depth > 0) {
        return Err(Protocol);
    }
    let Some((text, next)) = line(buf, at + 1)? else {
        return Ok(None);
    };
    Ok(Some(match kind {
        b'+' => (Value::Simple(text.to_vec()), next),
        b'-' => (Value::Error(ServerError::classify(text)), next),
        b':' => (Value::Int(int(text)?), next),
        b'$' => match int(text)? {
            -1 => (Value::Bulk(None), next),
            len if (0..=MAX_REPLY_BYTES as i64).contains(&len) => {
                let len = len as usize;
                let end = next + len;
                if buf.len() < end + 2 {
                    return Ok(None);
                }
                if &buf[end..end + 2] != b"\r\n" {
                    return Err(Protocol);
                }
                (Value::Bulk(Some(buf[next..end].to_vec())), end + 2)
            }
            _ => return Err(Protocol),
        },
        b'*' if depth == 0 => match int(text)? {
            -1 => (Value::Array(None), next),
            len if (0..=MAX_ARRAY_LEN).contains(&len) => {
                let mut items = Vec::with_capacity(len as usize);
                let mut at = next;
                for _ in 0..len {
                    let Some((item, after)) = value(buf, at, depth + 1)? else {
                        return Ok(None);
                    };
                    items.push(item);
                    at = after;
                }
                (Value::Array(Some(items)), at)
            }
            _ => return Err(Protocol),
        },
        _ => return Err(Protocol),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn whole(input: &[u8]) -> Result<Value, Protocol> {
        match parse(input)? {
            Some((v, n)) if n == input.len() => Ok(v),
            Some(_) => panic!("trailing bytes"),
            None => panic!("incomplete"),
        }
    }

    #[test]
    fn encodes_commands_as_bulk_arrays() {
        assert_eq!(
            encode(&[b"AUTH", b"u", b"p w"]),
            b"*3\r\n$4\r\nAUTH\r\n$1\r\nu\r\n$3\r\np w\r\n"
        );
    }

    #[test]
    fn parses_the_shapes_the_client_uses() {
        assert_eq!(whole(b"+OK\r\n"), Ok(Value::Simple(b"OK".to_vec())));
        assert_eq!(whole(b":-12\r\n"), Ok(Value::Int(-12)));
        assert_eq!(
            whole(b"$3\r\nabc\r\n"),
            Ok(Value::Bulk(Some(b"abc".to_vec())))
        );
        assert_eq!(whole(b"$-1\r\n"), Ok(Value::Bulk(None)));
        assert_eq!(
            whole(b"*6\r\n:0\r\n:1\r\n:7000000\r\n:0\r\n:1797669313934364\r\n:1\r\n"),
            Ok(Value::Array(Some(
                [0, 1, 7_000_000, 0, 1_797_669_313_934_364, 1]
                    .into_iter()
                    .map(Value::Int)
                    .collect()
            )))
        );
        assert_eq!(
            whole(b"-NOSCRIPT No matching script.\r\n"),
            Ok(Value::Error(ServerError::NoScript))
        );
        for auth in [
            &b"-NOPERM this user has no permissions\r\n"[..],
            b"-WRONGPASS invalid username-password pair\r\n",
            b"-NOAUTH Authentication required.\r\n",
            b"-ERR The user executing the script can't run this command or subcommand script: x\r\n",
        ] {
            assert_eq!(whole(auth), Ok(Value::Error(ServerError::Auth)));
        }
        assert_eq!(
            whole(b"-ERR anything else\r\n"),
            Ok(Value::Error(ServerError::Other))
        );
    }

    #[test]
    fn incomplete_input_waits_for_more() {
        let full = b"*2\r\n:1\r\n$3\r\nabc\r\n";
        for n in 0..full.len() {
            assert_eq!(parse(&full[..n]), Ok(None), "prefix {n}");
        }
        assert!(parse(full).unwrap().is_some());
    }

    #[test]
    fn rejects_bad_framing() {
        for bad in [
            &b"?x\r\n"[..],
            b"+OK\n",
            b"+O\rK\r\n",
            b":01\r\n",
            b":-0\r\n",
            b":+1\r\n",
            b":1.5\r\n",
            b":99999999999999999999\r\n",
            b"$3\r\nabcd\r\n",
            b"$-2\r\n",
            b"$1025\r\n",
            b"*1\r\n*1\r\n:1\r\n",
            b"*17\r\n",
            b"*-2\r\n",
            b"\n",
        ] {
            assert_eq!(
                parse(bad),
                Err(Protocol),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}
