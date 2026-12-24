use log::Level;
use std::io;
use utils::eventfd::EventFd;
use vm_memory::{VolatileSlice, WriteVolatile};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::*;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;

pub trait PortInput {
    #[cfg(not(windows))]
    fn read_volatile(&mut self, buf: &mut VolatileSlice) -> Result<usize, io::Error>;

    #[cfg(windows)]
    fn read_bytes(&mut self, buf: &mut [u8]) -> Result<usize, io::Error>;

    fn wait_until_readable(&self, stopfd: Option<&EventFd>);
}

pub trait PortOutput {
    fn write_volatile(&mut self, buf: &VolatileSlice) -> Result<usize, io::Error>;

    fn wait_until_writable(&self);
}

/// Terminal properties associated with this port
pub trait PortTerminalProperties: Send + Sync {
    fn get_win_size(&self) -> (u16, u16);
}

pub fn term_fixed_size(width: u16, height: u16) -> Box<dyn PortTerminalProperties + Send + Sync> {
    Box::new(PortTerminalPropertiesFixed((width, height)))
}

pub fn output_to_log_as_err() -> Box<dyn PortOutput + Send> {
    Box::new(PortOutputLog::new())
}

struct PortTerminalPropertiesFixed((u16, u16));

impl PortTerminalProperties for PortTerminalPropertiesFixed {
    fn get_win_size(&self) -> (u16, u16) {
        self.0
    }
}

#[derive(Default)]
pub struct PortOutputLog {
    buf: Vec<u8>,
}

impl PortOutputLog {
    const FORCE_FLUSH_TRESHOLD: usize = 512;
    const LOG_TARGET: &'static str = "init_or_kernel";

    fn new() -> Self {
        Self::default()
    }

    fn force_flush(&mut self) {
        log::log!(target: PortOutputLog::LOG_TARGET, Level::Error, "[missing newline]{}", escape_line(&self.buf));
        self.buf.clear();
    }
}

/// Decodes a line of guest output, escaping the characters that could change how
/// a terminal shows it or the text around it.
fn escape_line(line: &[u8]) -> String {
    // The guest's tty layer ends lines with CR LF.
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let mut escaped = String::with_capacity(line.len());
    for ch in String::from_utf8_lossy(line).chars() {
        // The ranges are the bidirectional overrides and isolates.
        let escape = ch != '\t' && ch.is_control()
            || matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        if escape {
            escaped.extend(ch.escape_default());
        } else {
            escaped.push(ch);
        }
    }
    escaped
}

impl PortOutput for PortOutputLog {
    fn write_volatile(&mut self, buf: &VolatileSlice) -> Result<usize, io::Error> {
        self.buf.write_volatile(buf).map_err(io::Error::other)?;

        let mut start = 0;
        for (i, ch) in self.buf.iter().cloned().enumerate() {
            if ch == b'\n' {
                log::log!(target: PortOutputLog::LOG_TARGET, Level::Error, "{}", escape_line(&self.buf[start..i]));
                start = i + 1;
            }
        }
        self.buf.drain(0..start);
        // Make sure to not grow the internal buffer forever!
        if self.buf.len() > PortOutputLog::FORCE_FLUSH_TRESHOLD {
            self.force_flush()
        }
        Ok(buf.len())
    }

    fn wait_until_writable(&self) {}
}

pub struct PortInputEmpty {}

impl PortInputEmpty {
    pub fn new() -> Self {
        PortInputEmpty {}
    }
}

impl Default for PortInputEmpty {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn characters_that_alter_the_display_are_escaped() {
        for (input, expected) in [
            ("\x1b[2J", r"\u{1b}[2J"),
            ("\x1b]52;c;cm0=\x07", r"\u{1b}]52;c;cm0=\u{7}"),
            ("a\x7fb\x00c", r"a\u{7f}b\u{0}c"),
            ("fake\rline", r"fake\rline"),
            ("\u{9b}2J", r"\u{9b}2J"),
            ("\u{202a}\u{202e}txt", r"\u{202a}\u{202e}txt"),
            ("\u{2066}\u{2069}txt", r"\u{2066}\u{2069}txt"),
        ] {
            assert_eq!(escape_line(input.as_bytes()), expected);
        }
    }

    #[test]
    fn printable_text_is_unchanged() {
        let text = "[  OK  ]\tdémarré ✓ 起動";
        assert_eq!(escape_line(text.as_bytes()), text);
        assert_eq!(escape_line(b"bad \xff byte"), "bad \u{fffd} byte");
    }

    #[test]
    fn only_the_cr_of_the_line_ending_is_dropped() {
        assert_eq!(escape_line(b"line\r"), "line");
        assert_eq!(escape_line(b"a\rb\r\r"), r"a\rb\r");
        assert_eq!(escape_line(b"\r"), "");
    }
}
