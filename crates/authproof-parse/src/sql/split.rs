//! Split a PostgreSQL script into top-level statements with source offsets.

/// One non-empty SQL statement slice and the location where it starts.
pub(crate) struct SqlChunk<'a> {
    pub text: &'a str,
    pub byte_start: usize,
    pub line: usize,
    pub column: usize,
}

/// Split `source` on semicolons that are not inside strings, comments, or
/// dollar-quoted bodies.
pub(crate) fn split_statements(source: &str) -> Vec<SqlChunk<'_>> {
    let bytes = source.as_bytes();
    let mut chunks = Vec::new();
    let mut start = 0;
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'\'' => index = skip_single_quote(bytes, index),
            b'"' => index = skip_double_quote(bytes, index),
            b'-' if bytes.get(index + 1) == Some(&b'-') => {
                index = skip_line_comment(bytes, index);
            }
            b'/' if bytes.get(index + 1) == Some(&b'*') => {
                index = skip_block_comment(bytes, index);
            }
            b'$' => {
                if let Some(end) = skip_dollar_quote(bytes, index) {
                    index = end;
                } else {
                    index += 1;
                }
            }
            b';' => {
                push_chunk(source, start, index, &mut chunks);
                index += 1;
                start = index;
            }
            _ => index += 1,
        }
    }
    if start < bytes.len() {
        push_chunk(source, start, bytes.len(), &mut chunks);
    }
    chunks
}

fn push_chunk<'a>(source: &'a str, start: usize, end: usize, chunks: &mut Vec<SqlChunk<'a>>) {
    let Some(raw) = source.get(start..end) else {
        return;
    };
    let leading = raw.len() - raw.trim_start().len();
    let text = raw.trim();
    if text.is_empty() {
        return;
    }
    let byte_start = start + leading;
    let (line, column) = line_column(source, byte_start);
    chunks.push(SqlChunk {
        text,
        byte_start,
        line,
        column,
    });
}

fn line_column(source: &str, byte_start: usize) -> (usize, usize) {
    let prefix = source.get(..byte_start).unwrap_or("");
    let line = prefix.bytes().filter(|byte| *byte == b'\n').count() + 1;
    let column = prefix
        .rsplit('\n')
        .next()
        .map_or(1, |tail| tail.chars().count() + 1);
    (line, column)
}

fn skip_single_quote(bytes: &[u8], start: usize) -> usize {
    let escaped = start > 0
        && matches!(bytes[start - 1], b'e' | b'E')
        && (start < 2 || !is_identifier_byte(bytes[start - 2]));
    let mut index = start + 1;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' if escaped => index += 2,
            b'\'' => {
                if bytes.get(index + 1) == Some(&b'\'') {
                    index += 2;
                } else {
                    return index + 1;
                }
            }
            _ => index += 1,
        }
    }
    bytes.len()
}

fn skip_double_quote(bytes: &[u8], start: usize) -> usize {
    let mut index = start + 1;
    while index < bytes.len() {
        if bytes[index] == b'"' {
            if bytes.get(index + 1) == Some(&b'"') {
                index += 2;
            } else {
                return index + 1;
            }
        } else {
            index += 1;
        }
    }
    bytes.len()
}

fn skip_line_comment(bytes: &[u8], start: usize) -> usize {
    let mut index = start + 2;
    while index < bytes.len() && bytes[index] != b'\n' {
        index += 1;
    }
    index
}

fn skip_block_comment(bytes: &[u8], start: usize) -> usize {
    let mut depth = 1usize;
    let mut index = start + 2;
    while index < bytes.len() && depth > 0 {
        if bytes[index] == b'/' && bytes.get(index + 1) == Some(&b'*') {
            depth += 1;
            index += 2;
        } else if bytes[index] == b'*' && bytes.get(index + 1) == Some(&b'/') {
            depth -= 1;
            index += 2;
        } else {
            index += 1;
        }
    }
    index
}

fn skip_dollar_quote(bytes: &[u8], start: usize) -> Option<usize> {
    let mut tag_end = start + 1;
    while tag_end < bytes.len() && is_identifier_byte(bytes[tag_end]) {
        tag_end += 1;
    }
    if bytes.get(tag_end) != Some(&b'$') {
        return None;
    }
    let delimiter = &bytes[start..=tag_end];
    let mut index = tag_end + 1;
    while index + delimiter.len() <= bytes.len() {
        if &bytes[index..index + delimiter.len()] == delimiter {
            return Some(index + delimiter.len());
        }
        index += 1;
    }
    Some(bytes.len())
}

fn is_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}
