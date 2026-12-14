//! One bounded HTTP request per authenticated connection. No keep-alive or upgrades.
use serde::{
    de::{self, DeserializeOwned, MapAccess, SeqAccess, Visitor},
    Deserialize, Serialize,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fmt,
    io::{BufRead, BufReader, Read, Write},
};
use uuid::Uuid;

pub type Result<T> = std::result::Result<T, u16>;
pub type Reply = Result<(u16, Value)>;

pub struct Request {
    pub path: String,
    pub body: Vec<u8>,
}

pub fn parse(io: &mut impl Read) -> Result<Request> {
    let mut input = BufReader::new(io);
    let mut bytes = Vec::new();
    let mut limited = (&mut input).take(8192);
    loop {
        let count = limited.read_until(b'\n', &mut bytes).map_err(|_| 422u16)?;
        if count == 0 || !bytes.ends_with(b"\r\n") {
            return Err(422);
        }
        if count == 2 {
            break;
        }
    }
    if !bytes.is_ascii() {
        return Err(422);
    }
    let mut lines = std::str::from_utf8(&bytes)
        .map_err(|_| 422u16)?
        .split("\r\n");
    let mut line = lines.next().ok_or(422u16)?.split(' ');
    let method = line.next().ok_or(422u16)?;
    let path = line.next().ok_or(422u16)?;
    if line.next() != Some("HTTP/1.1") || line.next().is_some() {
        return Err(422);
    }
    let mut headers = BTreeMap::new();
    for row in lines.filter(|s| !s.is_empty()) {
        let (k, v) = row.split_once(':').ok_or(422u16)?;
        if k.is_empty()
            || !k.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            || v.bytes().any(|c| c.is_ascii_control())
            || headers.insert(k.to_ascii_lowercase(), v.trim()).is_some()
        {
            return Err(422);
        }
    }
    let host = headers.get("host").ok_or(422u16)?;
    if !(*host == "127.0.0.1"
        || host
            .strip_prefix("127.0.0.1:")
            .is_some_and(|p| p.parse::<u16>().is_ok()))
        || ["transfer-encoding", "content-encoding", "upgrade", "expect"]
            .iter()
            .any(|k| headers.contains_key(*k))
    {
        return Err(422);
    }
    let len = headers.get("content-length").copied().unwrap_or("0");
    if !len.bytes().all(|c| c.is_ascii_digit()) {
        return Err(422);
    }
    let n: usize = len.parse().map_err(|_| 422u16)?;
    if n > 65536 {
        // Drain at most two body limits under the same absolute TLS deadline so
        // unread records cannot reset the connection during the 422 response.
        let _ = std::io::copy(&mut input.take(n.min(131072) as u64), &mut std::io::sink());
        return Err(422);
    }
    match method {
        "POST"
            if matches!(
                path,
                "/v1/events"
                    | "/v1/receipts"
                    | "/v1/facts/read"
                    | "/management/v1/control"
                    | "/management/v1/retry"
            ) && (1..=65536).contains(&n)
                && headers
                    .get("content-type")
                    .is_some_and(|c| c.eq_ignore_ascii_case("application/json")) => {}
        "GET" if n == 0 && (path == "/v1/capabilities" || path.starts_with("/v1/deliveries/")) => {}
        _ => return Err(422),
    }
    let mut body = vec![0; n];
    input.read_exact(&mut body).map_err(|_| 422u16)?;
    Ok(Request {
        path: path.into(),
        body,
    })
}

pub fn reply(io: &mut impl Write, response: Reply) -> std::io::Result<()> {
    let (status, value) = response.unwrap_or_else(|s| (s, Value::Null));
    let data = if value.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(&value)?
    };
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        401 => "Unauthorized",
        404 => "Not Found",
        409 => "Conflict",
        422 => "Unprocessable Content",
        _ => "Service Unavailable",
    };
    let mut out = Vec::new();
    write!(
        out,
        "HTTP/1.1 {status} {reason}\r\nCache-Control: no-store\r\nConnection: close\r\n"
    )?;
    if status != 204 {
        write!(
            out,
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            data.len()
        )?;
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&data);
    io.write_all(&out)?;
    io.flush()
}

// v1 input admits only objects, lists, unsigned integers and strings.
// Detect duplicate keys before flattening (including escaped aliases).
struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: de::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Strict;
        impl<'de> Visitor<'de> for Strict {
            type Value = Unique;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("v1 data")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Unique, E> {
                if !v.is_ascii() {
                    return Err(E::custom("non-ASCII"));
                }
                Ok(Unique(json!(v)))
            }
            fn visit_u64<E: de::Error>(self, n: u64) -> std::result::Result<Unique, E> {
                Ok(Unique(n.into()))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut out = Vec::new();
                while let Some(Unique(v)) = seq.next_element()? {
                    if out.len() >= 128 {
                        return Err(de::Error::custom("too many targets"));
                    }
                    out.push(v);
                }
                Ok(Unique(Value::Array(out)))
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut out = serde_json::Map::new();
                while let Some((k, Unique(v))) = map.next_entry::<String, Unique>()? {
                    if out.insert(k, v).is_some() {
                        return Err(de::Error::custom("duplicate field"));
                    }
                }
                Ok(Unique(Value::Object(out)))
            }
        }
        d.deserialize_any(Strict)
    }
}

pub fn decode<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T> {
    let Unique(raw) = serde_json::from_slice(bytes).map_err(|_| 422u16)?;
    let value: T = serde_json::from_value(raw.clone()).map_err(|_| 422u16)?;
    // Reject ignored fields and every noncanonical UUID spelling.
    if serde_json::to_value(&value).map_err(|_| 422u16)? != raw {
        return Err(422);
    }
    Ok(value)
}

pub fn valid(id: Uuid) -> bool {
    id.get_variant() == uuid::Variant::RFC4122 && (1..=8).contains(&id.get_version_num())
}
