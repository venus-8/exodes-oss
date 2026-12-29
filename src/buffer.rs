//! Bytes that may hold a secret and whose length is not known in advance. A `Vec` that grows
//! leaves its old copy in freed memory; this buffer keeps its bytes in an `envelope::Secret`, so
//! every copy it outgrows is wiped, as the last one is on drop.

use envelope::Secret;

/// Neither `Clone` nor `Debug`, like the `Secret` in it.
pub struct Buffer {
    /// The capacity; the content is the first `len` bytes.
    bytes: Secret,
    len: usize,
}

impl Buffer {
    pub fn new() -> Self {
        Self::with_capacity(0)
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self { bytes: Secret::zeroed(capacity), len: 0 }
    }

    pub fn from_slice(content: &[u8]) -> Self {
        let mut buffer = Self::with_capacity(content.len());
        buffer.push(content);
        buffer
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes.as_bytes()[..self.len]
    }

    pub fn push(&mut self, content: &[u8]) {
        let end = self.len + content.len();
        self.spare(content.len())[..content.len()].copy_from_slice(content);
        self.len = end;
    }

    /// The room after the content, at least `wanted` bytes: written in place, then `advance`.
    pub fn spare(&mut self, wanted: usize) -> &mut [u8] {
        if self.bytes.as_bytes().len() - self.len < wanted {
            let doubled = self.bytes.as_bytes().len() * 2;
            let mut larger = Secret::zeroed(doubled.max(self.len + wanted));
            larger.as_bytes_mut()[..self.len].copy_from_slice(&self.bytes.as_bytes()[..self.len]);
            // The old bytes are wiped here.
            self.bytes = larger;
        }
        &mut self.bytes.as_bytes_mut()[self.len..]
    }

    /// Counts `count` bytes of the spare room as content.
    pub fn advance(&mut self, count: usize) {
        assert!(count <= self.bytes.as_bytes().len() - self.len);
        self.len += count;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_pushed_stays_through_growth() {
        let mut buffer = Buffer::new();
        let mut expected = Vec::new();
        for length in 0..40u8 {
            let piece = vec![length; usize::from(length)];
            buffer.push(&piece);
            expected.extend_from_slice(&piece);
        }
        assert_eq!(buffer.as_bytes(), &expected[..]);
        assert_eq!(buffer.len(), expected.len());
        assert_eq!(Buffer::from_slice(b"abc").as_bytes(), &b"abc"[..]);
    }
}
