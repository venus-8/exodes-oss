//! Base64 of RFC 4648, fed and read byte by byte so that key material is not collected on the way.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Strict: whole groups of four, padding at the end only, unused bits zero. Line breaks are passed
/// over, since a YAML block value holds them.
#[derive(Default)]
pub(crate) struct Decoder {
    group: u32,
    symbols: u32,
    padding: u32,
    bad: bool,
}

impl Decoder {
    pub fn push(&mut self, byte: u8, sink: &mut dyn FnMut(u8)) {
        if byte == b'\n' || byte == b'\r' {
            return;
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => 0,
            _ => {
                self.bad = true;
                return;
            }
        };
        if byte == b'=' {
            // Only the third and fourth symbol of a group may be padding.
            self.bad |= self.symbols < 2;
            self.padding += 1;
        } else {
            self.bad |= self.padding > 0;
        }
        self.group = self.group << 6 | u32::from(value);
        self.symbols += 1;
        if self.symbols == 4 {
            let bytes = self.group.to_be_bytes();
            let len = 3 - self.padding.min(2) as usize;
            self.bad |= bytes[1 + len..].iter().any(|&unused| unused != 0);
            bytes[1..1 + len].iter().for_each(|&out| sink(out));
            self.group = 0;
            self.symbols = 0;
            // The padding stays counted, so that nothing may follow it.
        }
    }

    pub fn valid(&self) -> bool {
        !self.bad && self.symbols == 0 && self.padding <= 2
    }
}

pub(crate) fn encode(data: &[u8], sink: &mut dyn FnMut(u8)) {
    for chunk in data.chunks(3) {
        let mut group = 0u32;
        for i in 0..3 {
            group = group << 8 | u32::from(chunk.get(i).copied().unwrap_or(0));
        }
        for i in 0..4 {
            sink(if i <= chunk.len() { ALPHABET[(group >> (18 - 6 * i)) as usize & 63] } else { b'=' });
        }
    }
}
