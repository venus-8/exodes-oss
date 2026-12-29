//! Bearer tokens. A token is a prefix that says whose it is and 32 random bytes in hex: hex has
//! one length for every value and needs no big-number code, and its characters pass through
//! headers, shells and logs unchanged. The store gets the SHA-256 of the whole text only: the
//! token is random in full, so a slow password hash would add nothing.

use crate::buffer::Buffer;
use storage::{Error, SecretStore};

/// Whose token, and so which listener takes it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Consumer,
    Admin,
}

impl Role {
    fn prefix(self) -> &'static [u8] {
        match self {
            Role::Consumer => b"exo_c_",
            Role::Admin => b"exo_a_",
        }
    }
}

/// Who sends a request.
pub enum Caller {
    Consumer { id: String, name: String },
    Admin,
}

pub enum Denial {
    /// Which of the reasons it was is not told.
    Unauthorized,
    /// The store or the digest failed, so nothing is known about the token.
    Internal,
}

/// `count` random bytes as hex.
pub fn random_hex(out: &mut Buffer, count: usize) -> Result<(), envelope::Error> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut random = envelope::Secret::zeroed(count);
    envelope::random(random.as_bytes_mut())?;
    for byte in random.as_bytes().iter() {
        out.push(&[HEX[usize::from(*byte >> 4)], HEX[usize::from(*byte & 15)]]);
    }
    Ok(())
}

pub fn new_token(role: Role) -> Result<Buffer, envelope::Error> {
    let mut token = Buffer::with_capacity(role.prefix().len() + 64);
    token.push(role.prefix());
    random_hex(&mut token, 32)?;
    Ok(token)
}

/// The token of an `Authorization` value: the scheme `Bearer` in any case, one space, the token.
fn bearer(value: &[u8]) -> Option<&[u8]> {
    if value.len() <= 7 || !value[..7].eq_ignore_ascii_case(b"bearer ") {
        return None;
    }
    let token = &value[7..];
    if token.iter().all(|byte| byte.is_ascii_graphic()) { Some(token) } else { None }
}

/// The one place where a request of a listener gets its caller, and where a later rule can
/// refuse it. A token is refused from the millisecond of its expiry on.
pub fn authenticate(
    store: &dyn SecretStore,
    listener: Role,
    authorization: Option<&[u8]>,
    now_ms: i64,
) -> Result<Caller, Denial> {
    let token = authorization
        .and_then(bearer)
        .filter(|token| token.starts_with(listener.prefix()))
        .ok_or(Denial::Unauthorized)?;
    let hash = envelope::sha256(token).map_err(|_| Denial::Internal)?;
    match listener {
        Role::Admin => match store.is_admin_token(&hash) {
            Ok(true) => Ok(Caller::Admin),
            Ok(false) => Err(Denial::Unauthorized),
            Err(_) => Err(Denial::Internal),
        },
        Role::Consumer => match store.consumer_by_token(&hash) {
            Ok(consumer) => {
                if consumer.revoked_ms.is_some()
                    || consumer.expires_ms.is_some_and(|expires| now_ms >= expires)
                {
                    return Err(Denial::Unauthorized);
                }
                Ok(Caller::Consumer { id: consumer.id, name: consumer.name })
            }
            Err(Error::NotFound) => Err(Denial::Unauthorized),
            Err(_) => Err(Denial::Internal),
        },
    }
}
