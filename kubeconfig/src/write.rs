//! The kubeconfig given to a consumer.

use envelope::Secret;

use crate::{base64, certificates_only, check_server, check_token, Error, Refusal};

/// What the issued file holds. `cluster` names the cluster and the context.
pub struct Issued<'a> {
    pub cluster: &'a str,
    pub user: &'a str,
    pub server: &'a str,
    pub ca_pem: &'a [u8],
    pub namespace: &'a str,
    pub token: &'a Secret,
}

/// One cluster, one user with the token, one context, in the form of the contract's example. What
/// [`crate::read`] would refuse is not written.
pub fn write(issued: &Issued<'_>) -> Result<Secret, Error> {
    let refuse = |refusal| Error { refusal, line: 0 };
    check_server(issued.server).map_err(refuse)?;
    check_token(issued.token.as_bytes()).map_err(refuse)?;
    if !certificates_only(issued.ca_pem) {
        return Err(refuse(Refusal::Pem));
    }
    if issued.cluster.is_empty() || issued.user.is_empty() || issued.namespace.is_empty() {
        return Err(refuse(Refusal::Value));
    }
    // Measured first: a buffer that grows would leave copies of the token behind.
    let mut len = 0;
    render(issued, &mut |_| len += 1);
    let mut out = Secret::zeroed(len);
    let mut slots = out.as_bytes_mut().iter_mut();
    render(issued, &mut |byte| {
        if let Some(slot) = slots.next() {
            *slot = byte;
        }
    });
    Ok(out)
}

fn render(issued: &Issued<'_>, sink: &mut dyn FnMut(u8)) {
    text(sink, "apiVersion: v1\nkind: Config\nclusters: [{name: ");
    quoted(sink, issued.cluster.as_bytes());
    text(sink, ", cluster: {server: ");
    quoted(sink, issued.server.as_bytes());
    text(sink, ", certificate-authority-data: ");
    base64::encode(issued.ca_pem, sink);
    text(sink, "}}]\nusers: [{name: ");
    quoted(sink, issued.user.as_bytes());
    text(sink, ", user: {token: ");
    quoted(sink, issued.token.as_bytes());
    text(sink, "}}]\ncontexts: [{name: ");
    quoted(sink, issued.cluster.as_bytes());
    text(sink, ", context: {cluster: ");
    quoted(sink, issued.cluster.as_bytes());
    text(sink, ", user: ");
    quoted(sink, issued.user.as_bytes());
    text(sink, ", namespace: ");
    quoted(sink, issued.namespace.as_bytes());
    text(sink, "}}]\ncurrent-context: ");
    quoted(sink, issued.cluster.as_bytes());
    text(sink, "\n");
}

fn text(sink: &mut dyn FnMut(u8), text: &str) {
    text.bytes().for_each(sink);
}

/// A double-quoted scalar that no value can end. `value` is UTF-8: a `str` or a checked token.
fn quoted(sink: &mut dyn FnMut(u8), value: &[u8]) {
    let hex = |sink: &mut dyn FnMut(u8), code: u32| {
        sink(b'\\');
        sink(b'u');
        for shift in [12, 8, 4, 0] {
            sink(b"0123456789abcdef"[(code >> shift) as usize & 15]);
        }
    };
    sink(b'"');
    let mut i = 0;
    while i < value.len() {
        // The characters that are not printable, or end a line for some reader.
        let (code, len) = match value[i..] {
            [byte, ..] if byte < 0x20 || byte == 0x7f => (Some(u32::from(byte)), 1),
            [0xc2, next @ 0x80..=0x9f, ..] => (Some(u32::from(next)), 2),
            [0xe2, 0x80, last @ (0xa8 | 0xa9), ..] => (Some(0x2000 + u32::from(last & 0x3f)), 3),
            [0xef, 0xbb, 0xbf, ..] => (Some(0xfeff), 3),
            [0xef, 0xbf, last @ (0xbe | 0xbf), ..] => (Some(0xffc0 + u32::from(last & 0x3f)), 3),
            _ => (None, 1),
        };
        match code {
            Some(code) => hex(sink, code),
            None => {
                if value[i] == b'"' || value[i] == b'\\' {
                    sink(b'\\');
                }
                sink(value[i]);
            }
        }
        i += len;
    }
    sink(b'"');
}
