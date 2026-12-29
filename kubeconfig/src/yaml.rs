//! The subset of YAML that kubeconfigs use: block and flow collections (JSON with them), plain and
//! quoted scalars on one line, `|` blocks, comments, one `---` at the start. Anything else is
//! refused: a parser that guesses could read another server or credential than the file's author
//! and `kubectl` see.
//!
//! Nothing is copied: a node holds ranges of the input, so no unwiped copy of a secret is made.

use std::collections::BTreeSet;

use crate::{Error, Refusal};

const MAX_DEPTH: usize = 32;

pub(crate) enum Node<'a> {
    Null,
    Scalar(Scalar<'a>),
    Sequence(Vec<Item<'a>>),
    Mapping(Vec<Entry<'a>>),
}

pub(crate) struct Item<'a> {
    pub line: u32,
    pub value: Node<'a>,
}

pub(crate) struct Entry<'a> {
    pub key: &'a str,
    pub line: u32,
    pub value: Node<'a>,
}

#[derive(Clone, Copy)]
enum Style {
    Plain,
    Single,
    Double,
    Block { indent: usize, keep_break: bool },
}

#[derive(Clone, Copy)]
pub(crate) struct Scalar<'a> {
    raw: &'a str,
    style: Style,
}

impl Scalar<'_> {
    /// The value, byte by byte, so that a secret goes straight to where it is kept.
    pub fn for_each_byte(&self, sink: &mut dyn FnMut(u8)) {
        let bytes = self.raw.as_bytes();
        match self.style {
            Style::Plain => bytes.iter().for_each(|&byte| sink(byte)),
            Style::Single => {
                let mut i = 0;
                while i < bytes.len() {
                    sink(bytes[i]);
                    // The parser let a quote in only as a pair.
                    i += if bytes[i] == b'\'' { 2 } else { 1 };
                }
            }
            Style::Double => {
                let mut i = 0;
                while i < bytes.len() {
                    if bytes[i] != b'\\' {
                        sink(bytes[i]);
                        i += 1;
                        continue;
                    }
                    // The parser checked every escape.
                    let Some((decoded, len)) = escape(&bytes[i + 1..]) else { return };
                    let mut utf8 = [0u8; 4];
                    decoded.encode_utf8(&mut utf8).bytes().for_each(&mut *sink);
                    i += 1 + len;
                }
            }
            Style::Block { indent, keep_break } => {
                if self.raw.is_empty() {
                    return;
                }
                for (number, line) in self.raw.split('\n').enumerate() {
                    if number > 0 {
                        sink(b'\n');
                    }
                    let line = line.strip_suffix('\r').unwrap_or(line).as_bytes();
                    let spaces = line.iter().take(indent).take_while(|&&byte| byte == b' ').count();
                    line[spaces..].iter().for_each(|&byte| sink(byte));
                }
                if keep_break {
                    sink(b'\n');
                }
            }
        }
    }

    pub fn len(&self) -> usize {
        let mut len = 0;
        self.for_each_byte(&mut |_| len += 1);
        len
    }

    /// A copy: not for secrets.
    pub fn text(&self) -> String {
        let mut out = Vec::with_capacity(self.raw.len());
        self.for_each_byte(&mut |byte| out.push(byte));
        String::from_utf8_lossy(&out).into_owned()
    }
}

/// The character of the escape that follows a backslash, and how many bytes of it were used.
fn escape(rest: &[u8]) -> Option<(char, usize)> {
    let simple = |c: char| Some((c, 1));
    let digits = |count: usize| {
        let hex = rest.get(1..1 + count)?;
        let mut value = 0u32;
        for &digit in hex {
            value = value * 16 + char::from(digit).to_digit(16)?;
        }
        Some((char::from_u32(value)?, 1 + count))
    };
    match *rest.first()? {
        b'\\' => simple('\\'),
        b'"' => simple('"'),
        b'/' => simple('/'),
        b'n' => simple('\n'),
        b'r' => simple('\r'),
        b't' => simple('\t'),
        b'b' => simple('\u{8}'),
        b'f' => simple('\u{c}'),
        b'0' => simple('\0'),
        b'x' => digits(2),
        b'u' => digits(4),
        b'U' => digits(8),
        _ => None,
    }
}

pub(crate) fn parse(text: &str) -> Result<Node<'_>, Error> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    check_characters(text)?;
    let mut parser = Parser { text, pos: 0, line: 1, line_start: 0 };
    loop {
        parser.spaces();
        match parser.peek() {
            Some(b'\n' | b'\r' | b'#') => parser.skip_line(),
            _ => break,
        }
    }
    if parser.pos == parser.line_start && parser.marker() && parser.text[parser.pos..].starts_with("---") {
        parser.pos += 3;
        parser.end_line()?;
    }
    if parser.next_content()?.is_none() {
        return Ok(Node::Null);
    }
    let node = parser.block_node(0)?;
    if parser.next_content()?.is_some() {
        return Err(parser.error(Refusal::Syntax));
    }
    Ok(node)
}

/// Other YAML readers take some of these for line breaks, which would give them another document.
fn check_characters(text: &str) -> Result<(), Error> {
    let mut line = 1;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let refused = match c {
            '\n' => {
                line += 1;
                false
            }
            '\t' => false,
            '\r' => chars.peek() != Some(&'\n'),
            '\u{2028}' | '\u{2029}' | '\u{feff}' => true,
            c => c.is_control(),
        };
        if refused {
            return Err(Error { refusal: Refusal::ControlCharacter, line });
        }
    }
    Ok(())
}

fn blank(byte: Option<u8>) -> bool {
    matches!(byte, None | Some(b' ' | b'\t' | b'\r' | b'\n'))
}

/// Positions move over ASCII delimiters only, so every slice starts and ends between characters.
#[derive(Clone, Copy)]
struct Parser<'a> {
    text: &'a str,
    pos: usize,
    line: u32,
    line_start: usize,
}

impl<'a> Parser<'a> {
    fn at(&self, pos: usize) -> Option<u8> {
        self.text.as_bytes().get(pos).copied()
    }

    fn peek(&self) -> Option<u8> {
        self.at(self.pos)
    }

    fn error(&self, refusal: Refusal) -> Error {
        Error { refusal, line: self.line }
    }

    fn spaces(&mut self) {
        while self.peek() == Some(b' ') {
            self.pos += 1;
        }
    }

    fn newline(&mut self) {
        self.pos += 1;
        self.line += 1;
        self.line_start = self.pos;
    }

    fn skip_line(&mut self) {
        while !matches!(self.peek(), None | Some(b'\n')) {
            self.pos += 1;
        }
        if self.peek().is_some() {
            self.newline();
        }
    }

    /// Nothing but space and perhaps a comment is left on the line.
    fn blank_rest(&self) -> bool {
        let mut pos = self.pos;
        while matches!(self.at(pos), Some(b' ' | b'\t' | b'\r')) {
            pos += 1;
        }
        matches!(self.at(pos), None | Some(b'\n' | b'#'))
    }

    fn marker(&self) -> bool {
        let rest = &self.text[self.pos..];
        (rest.starts_with("---") || rest.starts_with("...")) && blank(self.at(self.pos + 3))
    }

    /// The column of the next content, skipping empty and comment lines.
    fn next_content(&mut self) -> Result<Option<usize>, Error> {
        loop {
            self.spaces();
            match self.peek() {
                None => return Ok(None),
                Some(b'\n' | b'\r' | b'#') => self.skip_line(),
                Some(b'\t') if self.blank_rest() => self.skip_line(),
                Some(b'\t') => return Err(self.error(Refusal::Tab)),
                Some(_) => {
                    let column = self.pos - self.line_start;
                    if column == 0 && self.marker() {
                        return Err(self.error(Refusal::SeveralDocuments));
                    }
                    return Ok(Some(column));
                }
            }
        }
    }

    fn end_line(&mut self) -> Result<(), Error> {
        let before = self.pos;
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
        match self.peek() {
            None => {}
            Some(b'\n' | b'\r') => self.skip_line(),
            Some(b'#') if self.pos > before => self.skip_line(),
            Some(_) => return Err(self.error(Refusal::Syntax)),
        }
        Ok(())
    }

    fn dash(&self) -> bool {
        self.peek() == Some(b'-') && blank(self.at(self.pos + 1))
    }

    fn check_start(&self) -> Result<(), Error> {
        let refusal = match self.peek() {
            Some(b'&') => Refusal::Anchor,
            Some(b'*') => Refusal::Alias,
            Some(b'!') => Refusal::Tag,
            Some(b'\t') => Refusal::Tab,
            Some(b'>' | b'%' | b'@' | b'`' | b',' | b']' | b'}') => Refusal::Syntax,
            Some(b'?' | b':') if blank(self.at(self.pos + 1)) => Refusal::Syntax,
            _ => return Ok(()),
        };
        Err(self.error(refusal))
    }

    fn deeper(&self, depth: usize) -> Result<usize, Error> {
        if depth >= MAX_DEPTH {
            return Err(self.error(Refusal::TooDeep));
        }
        Ok(depth + 1)
    }

    /// A collection that starts here, in block context.
    fn block_node(&mut self, depth: usize) -> Result<Node<'a>, Error> {
        self.check_start()?;
        let column = self.pos - self.line_start;
        if self.dash() {
            return self.sequence(column, depth);
        }
        if matches!(self.peek(), Some(b'{' | b'[')) {
            let node = self.flow(depth)?;
            self.end_line()?;
            return Ok(node);
        }
        if self.key_ahead() {
            return self.mapping(column, depth);
        }
        Err(self.error(Refusal::Syntax))
    }

    fn sequence(&mut self, indent: usize, depth: usize) -> Result<Node<'a>, Error> {
        let depth = self.deeper(depth)?;
        let mut items = Vec::new();
        loop {
            let line = self.line;
            self.pos += 1;
            self.spaces();
            let value = if matches!(self.peek(), None | Some(b'\n' | b'\r' | b'#')) {
                self.skip_line();
                match self.next_content()? {
                    Some(column) if column > indent => self.block_node(depth)?,
                    _ => Node::Null,
                }
            } else {
                self.check_start()?;
                if self.dash() || matches!(self.peek(), Some(b'{' | b'[')) || self.key_ahead() {
                    self.block_node(depth)?
                } else {
                    self.inline(indent, depth)?
                }
            };
            items.push(Item { line, value });
            match self.next_content()? {
                Some(column) if column > indent => return Err(self.error(Refusal::Indentation)),
                Some(column) if column == indent && self.dash() => {}
                _ => return Ok(Node::Sequence(items)),
            }
        }
    }

    fn mapping(&mut self, indent: usize, depth: usize) -> Result<Node<'a>, Error> {
        let depth = self.deeper(depth)?;
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();
        loop {
            let line = self.line;
            self.check_start()?;
            let key = self.key()?;
            self.check_key(&mut seen, key)?;
            self.spaces();
            let value = if matches!(self.peek(), None | Some(b'\n' | b'\r' | b'#')) {
                self.skip_line();
                match self.next_content()? {
                    Some(column) if column > indent => self.block_node(depth)?,
                    // As kubectl writes it: the sequence at the indentation of its key.
                    Some(column) if column == indent && self.dash() => self.sequence(column, depth)?,
                    _ => Node::Null,
                }
            } else {
                self.inline(indent, depth)?
            };
            entries.push(Entry { key, line, value });
            match self.next_content()? {
                Some(column) if column > indent => return Err(self.error(Refusal::Indentation)),
                Some(column) if column == indent && !self.dash() => {}
                _ => return Ok(Node::Mapping(entries)),
            }
        }
    }

    fn check_key(&self, seen: &mut BTreeSet<&'a str>, key: &'a str) -> Result<(), Error> {
        if key == "<<" {
            return Err(self.error(Refusal::MergeKey));
        }
        if !seen.insert(key) {
            return Err(self.error(Refusal::DuplicateKey));
        }
        Ok(())
    }

    fn key_ahead(&self) -> bool {
        let mut probe = *self;
        probe.key().is_ok()
    }

    fn quoted_key(&mut self) -> Result<&'a str, Error> {
        let key = self.quoted()?;
        // A key is compared as it is written, so it may not need decoding.
        if key.len() != key.raw.len() {
            return Err(self.error(Refusal::Syntax));
        }
        Ok(key.raw)
    }

    /// A key of a block mapping and its colon.
    fn key(&mut self) -> Result<&'a str, Error> {
        match self.peek() {
            Some(b'"' | b'\'') => {
                let key = self.quoted_key()?;
                self.spaces();
                if self.peek() != Some(b':') || !blank(self.at(self.pos + 1)) {
                    return Err(self.error(Refusal::Syntax));
                }
                self.pos += 1;
                Ok(key)
            }
            Some(b'{' | b'[' | b'|' | b'#') => Err(self.error(Refusal::Syntax)),
            _ => {
                let start = self.pos;
                loop {
                    match self.peek() {
                        Some(b':') if blank(self.at(self.pos + 1)) => break,
                        None | Some(b'\n' | b'\r') => return Err(self.error(Refusal::Syntax)),
                        Some(b'#') if self.pos > start && blank(self.at(self.pos - 1)) => {
                            return Err(self.error(Refusal::Syntax))
                        }
                        Some(b'\t') => return Err(self.error(Refusal::Tab)),
                        Some(_) => self.pos += 1,
                    }
                }
                let key = self.text[start..self.pos].trim_end_matches(' ');
                self.pos += 1;
                Ok(key)
            }
        }
    }

    /// A value that starts on the line of its key or dash.
    fn inline(&mut self, parent: usize, depth: usize) -> Result<Node<'a>, Error> {
        self.check_start()?;
        let node = match self.peek() {
            Some(b'|') => return self.block_scalar(parent),
            Some(b'{' | b'[') => self.flow(depth)?,
            Some(b'"' | b'\'') => Node::Scalar(self.quoted()?),
            _ if self.dash() => return Err(self.error(Refusal::Syntax)),
            _ => self.plain_block()?,
        };
        self.end_line()?;
        Ok(node)
    }

    fn plain(&self, start: usize, end: usize) -> Node<'a> {
        match &self.text[start..end] {
            "null" | "Null" | "NULL" | "~" => Node::Null,
            raw => Node::Scalar(Scalar { raw, style: Style::Plain }),
        }
    }

    fn plain_block(&mut self) -> Result<Node<'a>, Error> {
        let start = self.pos;
        loop {
            match self.peek() {
                None | Some(b'\n' | b'\r') => break,
                Some(b'#') if matches!(self.at(self.pos - 1), Some(b' ' | b'\t')) => break,
                Some(b':') if blank(self.at(self.pos + 1)) => return Err(self.error(Refusal::Syntax)),
                Some(_) => self.pos += 1,
            }
        }
        let raw = self.text[start..self.pos].trim_end_matches([' ', '\t']);
        if raw.contains('\t') {
            return Err(self.error(Refusal::Tab));
        }
        let end = start + raw.len();
        // Back to the value's end, so that the space before a comment is seen again.
        self.pos = end;
        Ok(self.plain(start, end))
    }

    fn quoted(&mut self) -> Result<Scalar<'a>, Error> {
        let quote = self.peek();
        self.pos += 1;
        let start = self.pos;
        loop {
            match self.peek() {
                None | Some(b'\n' | b'\r') => return Err(self.error(Refusal::UnterminatedQuote)),
                Some(b'\'') if quote == Some(b'\'') && self.at(self.pos + 1) == Some(b'\'') => self.pos += 2,
                Some(b'\\') if quote == Some(b'"') => {
                    let Some((_, len)) = escape(&self.text.as_bytes()[self.pos + 1..]) else {
                        return Err(self.error(Refusal::Escape));
                    };
                    self.pos += 1 + len;
                }
                byte if byte == quote => break,
                Some(_) => self.pos += 1,
            }
        }
        let raw = &self.text[start..self.pos];
        self.pos += 1;
        let style = if quote == Some(b'"') { Style::Double } else { Style::Single };
        Ok(Scalar { raw, style })
    }

    /// `|` or `|-`. The other headers are refused.
    fn block_scalar(&mut self, parent: usize) -> Result<Node<'a>, Error> {
        self.pos += 1;
        let keep_break = self.peek() != Some(b'-');
        if !keep_break {
            self.pos += 1;
        }
        if !blank(self.peek()) || !self.blank_rest() {
            return Err(self.error(Refusal::Syntax));
        }
        self.skip_line();
        let start = self.pos;
        let mut end = start;
        let mut indent = 0;
        loop {
            let mut content = self.pos;
            while self.at(content) == Some(b' ') {
                content += 1;
            }
            match self.at(content) {
                None => break,
                Some(b'\n' | b'\r') => {
                    self.skip_line();
                    continue;
                }
                Some(_) => {}
            }
            let spaces = content - self.pos;
            if indent == 0 && spaces > parent {
                indent = spaces;
            }
            if indent == 0 || spaces < indent {
                break;
            }
            while !matches!(self.peek(), None | Some(b'\n' | b'\r')) {
                self.pos += 1;
            }
            end = self.pos;
            self.skip_line();
        }
        let raw = &self.text[start..end];
        Ok(Node::Scalar(Scalar { raw, style: Style::Block { indent, keep_break } }))
    }

    /// Space, line breaks and comments between the tokens of a flow collection.
    fn flow_space(&mut self) -> Result<(), Error> {
        loop {
            match self.peek() {
                Some(b' ' | b'\t' | b'\r') => self.pos += 1,
                Some(b'\n') => {
                    self.newline();
                    if self.marker() {
                        return Err(self.error(Refusal::SeveralDocuments));
                    }
                }
                Some(b'#') if self.pos == self.line_start || blank(self.at(self.pos - 1)) => self.skip_line(),
                _ => return Ok(()),
            }
        }
    }

    fn flow(&mut self, depth: usize) -> Result<Node<'a>, Error> {
        let depth = self.deeper(depth)?;
        let is_mapping = self.peek() == Some(b'{');
        let close = Some(if is_mapping { b'}' } else { b']' });
        self.pos += 1;
        let mut entries = Vec::new();
        let mut items = Vec::new();
        let mut seen = BTreeSet::new();
        loop {
            self.flow_space()?;
            if self.peek() == close {
                break;
            }
            let line = self.line;
            if is_mapping {
                let key = self.flow_key()?;
                self.check_key(&mut seen, key)?;
                self.flow_space()?;
                let value = if self.peek() == close || self.peek() == Some(b',') {
                    Node::Null
                } else {
                    self.flow_value(depth)?
                };
                entries.push(Entry { key, line, value });
            } else {
                let value = self.flow_value(depth)?;
                items.push(Item { line, value });
            }
            self.flow_space()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                byte if byte == close => break,
                _ => return Err(self.error(Refusal::Syntax)),
            }
        }
        self.pos += 1;
        Ok(if is_mapping { Node::Mapping(entries) } else { Node::Sequence(items) })
    }

    fn flow_key(&mut self) -> Result<&'a str, Error> {
        self.check_start()?;
        let key = if matches!(self.peek(), Some(b'"' | b'\'')) {
            let key = self.quoted_key()?;
            self.spaces();
            key
        } else {
            let start = self.pos;
            loop {
                match self.peek() {
                    Some(b':') if blank(self.at(self.pos + 1)) || matches!(self.at(self.pos + 1), Some(b',' | b'}')) => {
                        break
                    }
                    None | Some(b'\n' | b'\r' | b'\t' | b',' | b'{' | b'}' | b'[' | b']' | b'#') => {
                        return Err(self.error(Refusal::Syntax))
                    }
                    Some(_) => self.pos += 1,
                }
            }
            self.text[start..self.pos].trim_end_matches(' ')
        };
        if self.peek() != Some(b':') {
            return Err(self.error(Refusal::Syntax));
        }
        self.pos += 1;
        Ok(key)
    }

    fn flow_value(&mut self, depth: usize) -> Result<Node<'a>, Error> {
        self.check_start()?;
        match self.peek() {
            Some(b'{' | b'[') => return self.flow(depth),
            Some(b'"' | b'\'') => return Ok(Node::Scalar(self.quoted()?)),
            Some(b'|' | b'#') => return Err(self.error(Refusal::Syntax)),
            _ if self.dash() => return Err(self.error(Refusal::Syntax)),
            _ => {}
        }
        let start = self.pos;
        loop {
            match self.peek() {
                None | Some(b'\n' | b'\r' | b',' | b']' | b'}') => break,
                Some(b'#') if matches!(self.at(self.pos - 1), Some(b' ' | b'\t')) => break,
                Some(b'{' | b'[') => return Err(self.error(Refusal::Syntax)),
                Some(b':') if blank(self.at(self.pos + 1)) || matches!(self.at(self.pos + 1), Some(b',' | b']' | b'}')) => {
                    return Err(self.error(Refusal::Syntax))
                }
                Some(_) => self.pos += 1,
            }
        }
        let raw = self.text[start..self.pos].trim_end_matches([' ', '\t']);
        if raw.is_empty() {
            return Err(self.error(Refusal::Syntax));
        }
        if raw.contains('\t') {
            return Err(self.error(Refusal::Tab));
        }
        Ok(self.plain(start, start + raw.len()))
    }
}
