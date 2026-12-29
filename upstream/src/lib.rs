//! What the server needs to call another service: an HTTPS client over libcurl, and the RS256 JWT
//! that an App signs to prove who it is.

mod http;
mod jwt;

pub use http::{Answer, Client, Error, Header, Identity, Method, Request, Trust, init};
pub use jwt::{KeyError, check_app_key, sign_app_jwt};
