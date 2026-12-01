//! The CRI container log format.
//!
//! A container's log is one file holding both streams. Every entry is
//!
//! ```text
//! 2026-11-30T17:48:02.870738000Z stdout F 12\n
//! <12 bytes of message>
//! ```
//!
//! the timestamp is RFC 3339 with nanoseconds, the stream is `stdout` or
//! `stderr`, and the tag is `F` for a complete line or `P` for a
//! fragment. A line longer than [`MAX_MESSAGE_BYTES`] is written as
//! `P` fragments of exactly that size followed by a final `F` part, so a
//! reader can reassemble it and never has to buffer more than one
//! fragment. The kubelet parses this file itself for non-terminal
//! containers, so the format is a contract, not a convenience.

/// Largest message a single frame carries. The kubelet's reader uses the
/// same bound.
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024;
/// An upper bound on the header `"…Z stdout F 65536\n"`, reserved so a
/// framed line never exceeds the reader's line limit.
const HEADER_RESERVE: usize = 100;

/// Which stream a frame belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Stdout,
    Stderr,
}

impl Stream {
    /// The CRI record stream word: `stdout` or `stderr`.
    #[must_use]
    pub fn tag(self) -> &'static str {
        match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
        }
    }

    /// The stream named by a log header.
    #[must_use]
    pub fn parse(tag: &str) -> Option<Self> {
        match tag {
            "stdout" => Some(Self::Stdout),
            "stderr" => Some(Self::Stderr),
            _ => None,
        }
    }
}

/// RFC 3339 timestamp with nanoseconds for `nanos` since the epoch.
#[must_use]
pub fn timestamp(nanos: i64) -> String {
    match jiff::Timestamp::from_nanosecond(i128::from(nanos)) {
        Ok(ts) => ts.strftime("%Y-%m-%dT%H:%M:%S.%9fZ").to_string(),
        Err(_) => "1970-01-01T00:00:00.000000000Z".to_owned(),
    }
}

/// One complete CRI log frame: `<ts> <stream> <P|F> <message>\n` — the
/// message is everything after the tag, so it must be single-line.
#[must_use]
pub fn frame(nanos: i64, stream: Stream, partial: bool, message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.len() + HEADER_RESERVE + 1);
    out.extend_from_slice(
        format!(
            "{} {} {} ",
            timestamp(nanos),
            stream.tag(),
            if partial { 'P' } else { 'F' },
        )
        .as_bytes(),
    );
    out.extend_from_slice(message);
    out.push(b'\n');
    out
}

/// A parsed frame: its stream and message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub stream: Stream,
    pub message: Vec<u8>,
}

/// Parse every complete frame in `data`, returning the frames and the
/// number of bytes consumed. Trailing bytes that do not yet form a
/// complete frame are left to the caller. Malformed data is skipped up
/// to its next newline: a reader must survive a torn write.
#[must_use]
pub fn parse(data: &[u8]) -> (Vec<Entry>, usize) {
    let mut entries = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let Some(rest) = data.get(pos..) else {
            break;
        };
        let Some(newline) = rest.iter().position(|&b| b == b'\n') else {
            break;
        };
        let Some(header_bytes) = rest.get(..newline) else {
            break;
        };
        let header = String::from_utf8_lossy(header_bytes);
        // The CRI record is `<ts> <stream> <P|F> <message>`: three
        // header words, then everything up to the record newline is
        // the message.
        let mut words = header.splitn(4, ' ');
        let (Some(_time), Some(stream), Some(tag)) = (words.next(), words.next(), words.next())
        else {
            pos += newline + 1;
            continue;
        };
        // P and F both carry a message; any other tag is a torn or
        // foreign record and is skipped to its newline.
        match tag {
            "F" | "P" => {}
            _ => {
                pos += newline + 1;
                continue;
            }
        }
        let Some(stream) = Stream::parse(stream) else {
            pos += newline + 1;
            continue;
        };
        // The message is the fourth split onward; `None` means an
        // empty message.
        let message = words.next().unwrap_or_default();
        entries.push(Entry {
            stream,
            message: message.as_bytes().to_vec(),
        });
        pos += newline + 1;
    }
    (entries, pos)
}

/// Turns raw bytes written by one container stream into framed log
/// entries. Lines are split on `\n`, which is stripped, matching what
/// the kubelet expects (`echo` output is one frame without its newline).
#[derive(Debug)]
pub struct Framer {
    stream: Stream,
    /// Bytes of a line that is still incomplete.
    line: Vec<u8>,
    /// A line has already emitted `P` fragments and still owes its `F`.
    open: bool,
}

impl Framer {
    #[must_use]
    pub const fn new(stream: Stream) -> Self {
        Self {
            stream,
            line: Vec::new(),
            open: false,
        }
    }

    /// Frame `chunk` written at `nanos`, returning the bytes to append to
    /// the log.
    pub fn push(&mut self, chunk: &[u8], nanos: i64) -> Vec<u8> {
        let mut out = Vec::new();
        let mut rest = chunk;
        while let Some(nl) = rest.iter().position(|&b| b == b'\n') {
            let (piece, tail) = rest.split_at(nl);
            rest = tail.get(1..).unwrap_or_default();
            self.line.extend_from_slice(piece);
            self.emit_rest(nanos, &mut out);
        }
        self.line.extend_from_slice(rest);
        // An over-long line is flushed in fragments as it grows, so the
        // carry never exceeds one fragment.
        while self.line.len() >= MAX_MESSAGE_BYTES {
            let tail = self.line.split_off(MAX_MESSAGE_BYTES);
            let head = std::mem::replace(&mut self.line, tail);
            out.extend_from_slice(&frame(nanos, self.stream, true, &head));
            self.open = true;
        }
        out
    }

    /// Frame whatever remains after the stream closed. A last line
    /// without a newline is still a complete entry.
    pub fn finish(&mut self, nanos: i64) -> Vec<u8> {
        let mut out = Vec::new();
        self.emit_rest(nanos, &mut out);
        out
    }

    /// Emit the end of the current line: every fragment but the last as
    /// `P`, then the remainder as the line's closing `F`.
    fn emit_rest(&mut self, nanos: i64, out: &mut Vec<u8>) {
        if !self.open && self.line.is_empty() {
            return;
        }
        while self.line.len() > MAX_MESSAGE_BYTES {
            let tail = self.line.split_off(MAX_MESSAGE_BYTES);
            let head = std::mem::replace(&mut self.line, tail);
            out.extend_from_slice(&frame(nanos, self.stream, true, &head));
        }
        let line = std::mem::take(&mut self.line);
        out.extend_from_slice(&frame(nanos, self.stream, false, &line));
        self.open = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Requirement: a line becomes one `F` frame without its newline.
    #[test]
    fn line_becomes_one_full_frame() {
        let mut framer = Framer::new(Stream::Stdout);
        let out = framer.push(b"hello\n".as_slice(), 1);
        let (entries, used) = parse(&out);
        assert_eq!(used, out.len());
        assert_eq!(
            entries,
            vec![Entry {
                stream: Stream::Stdout,
                message: b"hello".to_vec(),
            }]
        );
    }

    /// Requirement: a line split across writes is reassembled.
    #[test]
    fn split_line_is_reassembled() {
        let mut framer = Framer::new(Stream::Stderr);
        assert_eq!(framer.push(b"hel".as_slice(), 1), [] as [u8; 0]);
        let out = framer.push(b"lo\n".as_slice(), 2);
        let (entries, _) = parse(&out);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].stream, Stream::Stderr);
        assert_eq!(entries[0].message, b"hello");
    }

    /// Requirement: a line longer than the fragment limit is written as
    /// `P` fragments of exactly the limit followed by a final `F` part,
    /// and reassembles to the original.
    #[test]
    fn long_line_is_fragmented_and_reassembles() {
        let line = vec![b'x'; MAX_MESSAGE_BYTES * 2 + 5];
        let mut framer = Framer::new(Stream::Stdout);
        let mut out = framer.push(&line, 1);
        out.extend(framer.finish(1));
        let (entries, used) = parse(&out);
        assert_eq!(used, out.len());
        assert_eq!(entries.len(), 3, "two P fragments then the closing F");
        let rejoined: Vec<u8> = entries.into_iter().flat_map(|e| e.message).collect();
        assert_eq!(rejoined, line);
        let text = String::from_utf8_lossy(&out);
        assert_eq!(text.matches(" stdout P ").count(), 2);
    }

    /// Requirement: a stream that ends without a newline still logs its
    /// final line exactly once.
    #[test]
    fn unterminated_tail_is_logged_on_finish() {
        let mut framer = Framer::new(Stream::Stdout);
        let _ = framer.push(b"tail".as_slice(), 1);
        let out = framer.finish(2);
        let (entries, _) = parse(&out);
        assert_eq!(entries[0].message, b"tail");
        assert_eq!(framer.finish(3), [] as [u8; 0]);
    }

    /// Requirement: a line of exactly the fragment limit that ends
    /// after its `P` fragment was flushed still gets its closing `F`.
    #[test]
    fn flushed_fragment_always_closes_with_a_full_frame() {
        let mut framer = Framer::new(Stream::Stdout);
        let mut out = framer.push(&[b'y'; MAX_MESSAGE_BYTES], 1);
        out.extend(framer.push(b"\nnext\n".as_slice(), 2));
        let (entries, used) = parse(&out);
        assert_eq!(used, out.len());
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[1].message, [] as [u8; 0]);
        assert_eq!(entries[2].message, b"next");
    }

    /// Requirement: the header carries an RFC 3339 nanosecond
    /// timestamp, the stream name, the tag — then the message on the
    /// same line, which is what the kubelet and cri-tools parse.
    #[test]
    fn header_has_the_kubelet_format() {
        let out = frame(1_735_968_582_870_738_000, Stream::Stdout, false, b"hi");
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("2025-01-04T"), "{text}");
        assert!(text.contains("Z stdout F hi\n"), "{text}");
    }

    /// Requirement: a torn write leaves a partial frame at the end of
    /// the file; the parser returns only the complete frames before it.
    #[test]
    fn torn_tail_is_left_unconsumed() {
        let mut data = frame(1, Stream::Stdout, false, b"one");
        let torn = frame(2, Stream::Stdout, false, b"two");
        data.extend_from_slice(&torn[..torn.len() - 2]);
        let (entries, used) = parse(&data);
        assert_eq!(entries.len(), 1);
        assert_eq!(used, data.len() - (torn.len() - 2));
    }
}
