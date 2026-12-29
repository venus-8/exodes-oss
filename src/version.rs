//! What `/version` answers: the build data that the image holds in a file.

use crate::buffer::Buffer;
use crate::json;

/// The file that the image build writes. A program built outside the image has none.
pub const FILE: &str = "/app/version.txt";
/// What a value is when the file, or its line, is not there.
const UNKNOWN: &str = "unknown";

pub struct Version {
    version: String,
    commit: String,
    build_time: String,
}

impl Version {
    pub fn read(path: &str) -> Self {
        Self::parse(&std::fs::read_to_string(path).unwrap_or_default())
    }

    /// The text is one `key: value` a line.
    pub fn parse(text: &str) -> Self {
        let value = |key: &str| {
            text.lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| *name == key)
                .map(|(_, value)| value.trim())
                .filter(|value| !value.is_empty())
                .unwrap_or(UNKNOWN)
                .to_owned()
        };
        Self {
            version: value("version"),
            commit: value("commitHash"),
            build_time: value("timestamp"),
        }
    }

    pub fn body(&self) -> Buffer {
        let mut out = Buffer::with_capacity(128);
        out.push(b"{\"version\":");
        json::push_string(&mut out, &self.version);
        out.push(b",\"commit\":");
        json::push_string(&mut out, &self.commit);
        out.push(b",\"build_time\":");
        json::push_string(&mut out, &self.build_time);
        out.push(b"}");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_version_file_that_is_not_there_leaves_every_value_unknown() {
        let body = Version::read("/nowhere/version.txt").body();
        assert_eq!(
            body.as_bytes(),
            b"{\"version\":\"unknown\",\"commit\":\"unknown\",\"build_time\":\"unknown\"}"
        );
    }
}
