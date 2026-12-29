//! JSON for request bodies and answers. Strict: what has two readings is refused. Every string
//! read from a body is kept in a wiping buffer, since a body may carry a secret.

use crate::buffer::Buffer;

const MAX_DEPTH: usize = 16;

// Not every kind of value has a reader yet.
#[allow(dead_code)]
pub enum Value {
    Null,
    Bool(bool),
    Number(Buffer),
    String(Buffer),
    Array(Vec<Value>),
    Object(Object),
}

/// The members of an object, no name twice.
pub struct Object(Vec<(Buffer, Value)>);

impl Object {
    pub fn get(&self, name: &str) -> Option<&Value> {
        for (key, value) in self.0.iter() {
            if key.as_bytes() == name.as_bytes() {
                return Some(value);
            }
        }
        None
    }

    /// In the order of the body.
    pub fn members(&self) -> &[(Buffer, Value)] {
        &self.0
    }

    /// The first name that is not among `known`.
    pub fn unknown(&self, known: &[&str]) -> Option<&[u8]> {
        for (key, _) in self.0.iter() {
            if !known.iter().any(|name| name.as_bytes() == key.as_bytes()) {
                return Some(key.as_bytes());
            }
        }
        None
    }
}

/// Whether a name stands twice. The names are sorted and not each compared with all before it: a
/// body of many short names must not hold a core for long. Only references are sorted, so no
/// copy of what was read is made.
fn repeats(members: &[(Buffer, Value)]) -> bool {
    let mut names: Vec<&[u8]> = members.iter().map(|(name, _)| name.as_bytes()).collect();
    names.sort();
    names.windows(2).any(|pair| pair[0] == pair[1])
}

/// One JSON value and nothing else; `None` for anything malformed.
pub fn parse(bytes: &[u8]) -> Option<Value> {
    // Checked once: inside a string the bytes are then taken as they are.
    std::str::from_utf8(bytes).ok()?;
    let mut parser = Parser { bytes, at: 0 };
    let value = parser.value(0)?;
    parser.space();
    if parser.at == bytes.len() { Some(value) } else { None }
}

/// Appends `text` as a quoted and escaped JSON string.
pub fn push_string(out: &mut Buffer, text: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b"\"");
    for byte in text.as_bytes().iter() {
        match *byte {
            b'"' => out.push(b"\\\""),
            b'\\' => out.push(b"\\\\"),
            low if low < 0x20 => {
                let escape =
                    [b'\\', b'u', b'0', b'0', HEX[usize::from(low >> 4)], HEX[usize::from(low & 15)]];
                out.push(&escape);
            }
            plain => out.push(&[plain]),
        }
    }
    out.push(b"\"");
}

struct Parser<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        if self.at < self.bytes.len() { Some(self.bytes[self.at]) } else { None }
    }

    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.at += 1;
        Some(byte)
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.at += 1;
        }
    }

    fn take(&mut self, byte: u8) -> bool {
        self.space();
        if self.peek() != Some(byte) {
            return false;
        }
        self.at += 1;
        true
    }

    fn word(&mut self, word: &[u8]) -> Option<()> {
        for byte in word.iter() {
            if self.next()? != *byte {
                return None;
            }
        }
        Some(())
    }

    fn value(&mut self, depth: usize) -> Option<Value> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.space();
        match self.peek()? {
            b'"' => Some(Value::String(self.string()?)),
            b'{' => {
                self.at += 1;
                let mut members: Vec<(Buffer, Value)> = Vec::new();
                if self.take(b'}') {
                    return Some(Value::Object(Object(members)));
                }
                loop {
                    self.space();
                    let key = self.string()?;
                    if !self.take(b':') {
                        return None;
                    }
                    let value = self.value(depth + 1)?;
                    members.push((key, value));
                    if self.take(b'}') {
                        if repeats(&members) {
                            return None;
                        }
                        return Some(Value::Object(Object(members)));
                    }
                    if !self.take(b',') {
                        return None;
                    }
                }
            }
            b'[' => {
                self.at += 1;
                let mut items = Vec::new();
                if self.take(b']') {
                    return Some(Value::Array(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    if self.take(b']') {
                        return Some(Value::Array(items));
                    }
                    if !self.take(b',') {
                        return None;
                    }
                }
            }
            b't' => {
                self.word(b"true")?;
                Some(Value::Bool(true))
            }
            b'f' => {
                self.word(b"false")?;
                Some(Value::Bool(false))
            }
            b'n' => {
                self.word(b"null")?;
                Some(Value::Null)
            }
            _ => self.number(),
        }
    }

    /// The grammar of RFC 8259: no plus sign, no leading zero, digits on both sides of a point.
    fn number(&mut self) -> Option<Value> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        if self.peek() == Some(b'0') {
            self.at += 1;
        } else {
            self.digits()?;
        }
        if self.peek() == Some(b'.') {
            self.at += 1;
            self.digits()?;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            self.digits()?;
        }
        Some(Value::Number(Buffer::from_slice(&self.bytes[start..self.at])))
    }

    /// At least one.
    fn digits(&mut self) -> Option<()> {
        let start = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        if self.at > start { Some(()) } else { None }
    }

    fn string(&mut self) -> Option<Buffer> {
        if self.next()? != b'"' {
            return None;
        }
        let mut out = Buffer::new();
        loop {
            match self.next()? {
                b'"' => return Some(out),
                b'\\' => match self.next()? {
                    b'"' => out.push(b"\""),
                    b'\\' => out.push(b"\\"),
                    b'/' => out.push(b"/"),
                    b'b' => out.push(&[8]),
                    b'f' => out.push(&[12]),
                    b'n' => out.push(b"\n"),
                    b'r' => out.push(b"\r"),
                    b't' => out.push(b"\t"),
                    b'u' => {
                        let mut code = self.unit()?;
                        if code >= 0xD800 && code < 0xDC00 {
                            self.word(b"\\u")?;
                            let low = self.unit()?;
                            if low < 0xDC00 || low >= 0xE000 {
                                return None;
                            }
                            code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                        }
                        // A low half on its own is no character.
                        let mut encoded = [0u8; 4];
                        out.push(char::from_u32(code)?.encode_utf8(&mut encoded).as_bytes());
                    }
                    _ => return None,
                },
                low if low < 0x20 => return None,
                byte => out.push(&[byte]),
            }
        }
    }

    fn unit(&mut self) -> Option<u32> {
        let mut code = 0u32;
        for _ in 0..4 {
            let digit = match self.next()? {
                byte @ b'0'..=b'9' => byte - b'0',
                byte @ b'a'..=b'f' => byte - b'a' + 10,
                byte @ b'A'..=b'F' => byte - b'A' + 10,
                _ => return None,
            };
            code = code * 16 + u32::from(digit);
        }
        Some(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(source: &[u8]) -> Option<Vec<u8>> {
        match parse(source)? {
            Value::String(text) => Some(text.as_bytes().to_vec()),
            _ => None,
        }
    }

    #[test]
    fn what_is_well_formed_is_read() {
        let cases: &[&[u8]] = &[
            b"null",
            b" true ",
            b"false\r\n",
            b"0",
            b"-0",
            b"12",
            b"-1.5e+10",
            b"1E3",
            b"\"\"",
            b"[]",
            b"{}",
            b"[1, [true, {\"a\": null}]]",
            b"{\"a\":1,\"b\":{\"a\":2}}",
        ];
        for case in cases.iter() {
            assert!(parse(case).is_some(), "{:?}", String::from_utf8_lossy(case));
        }
    }

    #[test]
    fn what_is_malformed_is_refused() {
        let cases: &[&[u8]] = &[
            b"",
            b"  ",
            b"{} {}",
            b"{}x",
            b"1 2",
            b"{\"a\":1,}",
            b"[1,]",
            b"[1 2]",
            b"{\"a\" 1}",
            b"{a:1}",
            b"{\"a\":1,\"a\":1}",
            b"{\"a\":1,\"\\u0061\":2}",
            b"{\"a\":{\"b\":1,\"b\":2}}",
            b"'a'",
            b"tru",
            b"nul",
            b"+1",
            b"01",
            b"1.",
            b".5",
            b"1e",
            b"-",
            b"NaN",
            b"Infinity",
            b"\"a",
            b"\"\\x\"",
            b"\"\\u12\"",
            b"\"\\u12g4\"",
            b"\"\\ud800\"",
            b"\"\\ud800\\u0041\"",
            b"\"\\udc00\"",
            b"\"a\nb\"",
            b"\"a\x00b\"",
            b"\"\xff\"",
            b"\"\xc0\xaf\"",
            b"\"\xed\xa0\x80\"",
            b"\xef\xbb\xbf{}",
            b"{\"a\":1",
            b"/* */{}",
        ];
        for case in cases.iter() {
            assert!(parse(case).is_none(), "{:?}", String::from_utf8_lossy(case));
        }
    }

    #[test]
    fn escapes_are_decoded_and_written_back() {
        let decoded = text(b"\"q\\\" b\\\\ s\\/ \\n\\t\\u0001 \\u00e9 \\ud83d\\ude00 \xc3\xa9\"");
        let decoded = decoded.unwrap();
        assert_eq!(
            decoded,
            "q\" b\\ s/ \n\t\u{1} \u{e9} \u{1f600} \u{e9}".as_bytes().to_vec()
        );
        let mut written = Buffer::new();
        push_string(&mut written, std::str::from_utf8(&decoded).unwrap());
        assert_eq!(text(written.as_bytes()).unwrap(), decoded);
    }

    #[test]
    fn a_name_twice_is_refused_wherever_it_stands() {
        let object = |names: &[String]| {
            let members: Vec<String> = names.iter().map(|name| format!("\"{name}\":0")).collect();
            format!("{{{}}}", members.join(",")).into_bytes()
        };
        // Not in sorted order, and with the empty name and one that begins another.
        let mut names: Vec<String> = (0..20).map(|at| format!("k{}", at * 7 % 20)).collect();
        names.push(String::new());
        names.push("k".to_owned());
        assert!(parse(&object(&names)).is_some());
        for first in 0..names.len() {
            for second in 0..names.len() {
                if first == second {
                    continue;
                }
                let mut twice = names.clone();
                twice[second] = names[first].clone();
                assert!(parse(&object(&twice)).is_none(), "{first} again at {second}");
            }
        }
    }

    #[test]
    fn nesting_is_bounded() {
        let nested = |depth: usize| {
            let mut source = vec![b'['; depth];
            source.extend_from_slice(&vec![b']'; depth]);
            source
        };
        assert!(parse(&nested(MAX_DEPTH + 1)).is_some());
        assert!(parse(&nested(MAX_DEPTH + 2)).is_none());
        assert!(parse(&vec![b'['; 100_000]).is_none());
    }

    #[test]
    fn a_member_is_found_and_a_strange_one_is_named() {
        let Some(Value::Object(object)) = parse(b"{\"a\":1,\"b\":2}") else {
            panic!("an object");
        };
        assert!(object.get("a").is_some());
        assert!(object.get("c").is_none());
        assert!(object.unknown(&["a", "b"]).is_none());
        assert_eq!(object.unknown(&["a"]), Some(&b"b"[..]));
    }
}
