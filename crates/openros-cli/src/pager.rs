//! RouterOS-style pager for the interactive console.
//!
//! Long command output (for example `/ip route print` on a full BGP table) stops after one
//! screenful and shows `-- [Q quit|D dump|up|down]` instead of flooding the terminal:
//!
//! | Key                     | Action                        |
//! |-------------------------|-------------------------------|
//! | `Space`, `PgDn`         | next page                     |
//! | `Enter`, `Down`         | next line                     |
//! | `Up`                    | previous line                 |
//! | `PgUp`, `b`             | previous page                 |
//! | `D`                     | dump the rest without paging  |
//! | `Q`, `Esc`, `Ctrl+C`    | stop                          |
//!
//! The pager logic is independent of the terminal so it can be tested with scripted keys.
//! `RawKeys` (Unix only) switches the TTY to unbuffered, no-echo input to read single keys.

use std::io::{self, Write};

/// Prompt shown on the last terminal row while paging.
pub const PAGER_PROMPT: &str = "-- [Q quit|D dump|up|down]";

const CLEAR_LINE: &str = "\r\x1b[K";

/// A key understood by the pager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagerKey {
    NextPage,
    NextLine,
    PrevLine,
    PrevPage,
    Quit,
    Dump,
    Ignore,
}

/// Map the raw bytes of one key press to a [`PagerKey`].
pub fn parse_key(bytes: &[u8]) -> PagerKey {
    match bytes {
        b" " | b"f" | b"F" | b"\x1b[6~" => PagerKey::NextPage,
        b"\r" | b"\n" | b"\x1b[B" | b"\x1bOB" => PagerKey::NextLine,
        b"\x1b[A" | b"\x1bOA" => PagerKey::PrevLine,
        b"b" | b"B" | b"\x1b[5~" => PagerKey::PrevPage,
        b"d" | b"D" => PagerKey::Dump,
        b"q" | b"Q" | b"\x03" | b"\x04" | b"\x1b" => PagerKey::Quit,
        _ => PagerKey::Ignore,
    }
}

/// Rows assumed when the terminal cannot tell its size.
pub const DEFAULT_ROWS: usize = 24;
/// Columns assumed when the terminal cannot tell its size.
pub const DEFAULT_COLS: usize = 80;

/// Parse a cursor position report `ESC [ rows ; cols R` into `(rows, cols)`.
pub fn parse_cursor_report(bytes: &[u8]) -> Option<(usize, usize)> {
    let start = bytes.windows(2).position(|w| w == b"\x1b[")? + 2;
    let end = start + bytes[start..].iter().position(|&b| b == b'R')?;
    let body = std::str::from_utf8(&bytes[start..end]).ok()?;
    let (rows, cols) = body.split_once(';')?;
    Some((rows.parse().ok()?, cols.parse().ok()?))
}

/// Turn the size reported by the terminal into a usable `(rows, cols)`.
///
/// A pty created with size 0x0 (common over SSH) is reported by `rustyline` as unlimited rows.
/// Such sizes are replaced by the terminal's own answer to a cursor position query, or by
/// 24x80 when it does not answer.
pub fn effective_size(
    rows: usize,
    cols: usize,
    queried: impl FnOnce() -> Option<(usize, usize)>,
) -> (usize, usize) {
    let sane = |n: usize| (3..=1000).contains(&n);
    let cols_ok = (10..=1000).contains(&cols);
    if sane(rows) && cols_ok {
        return (rows, cols);
    }
    if let Some((r, c)) = queried()
        && sane(r)
    {
        return (
            r,
            if (10..=1000).contains(&c) {
                c
            } else {
                DEFAULT_COLS
            },
        );
    }
    (
        if sane(rows) { rows } else { DEFAULT_ROWS },
        if cols_ok { cols } else { DEFAULT_COLS },
    )
}

/// Number of terminal rows `line` occupies at `cols` columns (ANSI escapes take no width).
pub fn visual_rows(line: &str, cols: usize) -> usize {
    let mut width = 0usize;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // Skip a CSI sequence: ESC [ ... final byte in @..~
            if chars.peek() == Some(&'[') {
                chars.next();
                for n in chars.by_ref() {
                    if ('@'..='~').contains(&n) {
                        break;
                    }
                }
            }
        } else {
            width += 1;
        }
    }
    if cols == 0 {
        return 1;
    }
    width.div_ceil(cols).max(1)
}

/// Exclusive end of the largest window starting at `top` that fits in `height` rows
/// (always at least one line).
fn fit_from(rows: &[usize], top: usize, height: usize) -> usize {
    let mut used = 0;
    let mut end = top;
    while end < rows.len() {
        if used + rows[end] > height && end > top {
            break;
        }
        used += rows[end];
        end += 1;
    }
    end
}

/// Smallest top such that the window `[top, end)` fits in `height` rows.
fn fit_back(rows: &[usize], end: usize, height: usize) -> usize {
    let mut used = 0;
    let mut top = end;
    while top > 0 {
        let next = used + rows[top - 1];
        if next > height && top < end {
            break;
        }
        used = next;
        top -= 1;
    }
    top
}

fn rows_in(rows: &[usize], top: usize, end: usize) -> usize {
    rows[top..end].iter().sum()
}

/// One step of the pager: the bytes to show (newlines are `\n`) and whether paging is over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PagerStep {
    pub out: String,
    pub done: bool,
}

/// Terminal-independent pager state: feed it keys, it answers with what to draw.
///
/// Use [`Pager::new`] and [`Pager::begin`] once, then [`Pager::key`] for every key press.
/// `page_output` drives it on a TTY, and the WinBox terminal drives it from protocol events.
pub struct Pager {
    lines: Vec<String>,
    rows: Vec<usize>,
    height: usize,
    top: usize,
    end: usize,
    printed: usize,
}

impl Pager {
    /// `None` when `text` fits on one screen and needs no paging.
    pub fn new(text: &str, screen_rows: usize, cols: usize) -> Option<Self> {
        let lines: Vec<String> = text.lines().map(str::to_string).collect();
        let height = screen_rows.saturating_sub(1).max(1);
        let rows: Vec<usize> = lines.iter().map(|l| visual_rows(l, cols)).collect();
        if rows.iter().sum::<usize>() <= height {
            return None;
        }
        let end = fit_from(&rows, 0, height);
        Some(Self {
            lines,
            rows,
            height,
            top: 0,
            end,
            printed: end,
        })
    }

    fn lines_text(&self, from: usize, to: usize) -> String {
        self.lines[from..to]
            .iter()
            .map(|l| format!("{l}\n"))
            .collect()
    }

    fn finished(&self) -> bool {
        self.end >= self.lines.len() && self.printed >= self.lines.len()
    }

    fn with_prompt(&self, mut out: String) -> PagerStep {
        if self.finished() {
            // Last line is on screen: leave the pager, like RouterOS.
            return PagerStep { out, done: true };
        }
        out.push_str(PAGER_PROMPT);
        PagerStep { out, done: false }
    }

    /// The first screenful (and the prompt, unless it is all there is).
    pub fn begin(&self) -> PagerStep {
        self.with_prompt(self.lines_text(0, self.end))
    }

    /// Handle one key press.
    pub fn key(&mut self, key: PagerKey) -> PagerStep {
        let len = self.lines.len();
        let mut out = String::from(CLEAR_LINE);
        let new_top = match key {
            PagerKey::Quit => return PagerStep { out, done: true },
            PagerKey::Dump => {
                out.push_str(&self.lines_text(self.printed, len));
                return PagerStep { out, done: true };
            }
            PagerKey::Ignore => self.top,
            PagerKey::NextLine => (self.top + 1).min(len.saturating_sub(1)),
            PagerKey::NextPage => self.end.min(len.saturating_sub(1)),
            PagerKey::PrevLine => self.top.saturating_sub(1),
            PagerKey::PrevPage => {
                fit_back(&self.rows, self.top.max(1), self.height).min(self.top.saturating_sub(1))
            }
        };
        if new_top == self.top {
            out.push_str(PAGER_PROMPT);
            return PagerStep { out, done: false };
        }
        let new_end = fit_from(&self.rows, new_top, self.height);
        if new_end > self.printed && self.end == self.printed {
            // Scrolling forward at the bottom: just append the new lines.
            out.push_str(&self.lines_text(self.printed, new_end));
            self.printed = new_end;
        } else {
            // Scrolled back (or forward inside already printed lines): repaint the window.
            let up = rows_in(&self.rows, self.top, self.end);
            out.push_str(&format!("\x1b[{up}A\r"));
            for l in &self.lines[new_top..new_end] {
                out.push_str(&format!("\x1b[K{l}\n"));
            }
            out.push_str("\x1b[J");
            self.printed = self.printed.max(new_end);
        }
        self.top = new_top;
        self.end = new_end;
        self.with_prompt(out)
    }
}

/// Write `text`, pausing with [`PAGER_PROMPT`] whenever it would scroll past one screen.
///
/// `screen_rows` and `cols` are the terminal size, and `next_key` blocks for one key press.
/// Output that fits on one screen is written unchanged, and the pager ends by itself once the
/// last line has been shown.
pub fn page_output<W: Write>(
    w: &mut W,
    text: &str,
    screen_rows: usize,
    cols: usize,
    next_key: &mut dyn FnMut() -> io::Result<PagerKey>,
) -> io::Result<()> {
    let Some(mut pager) = Pager::new(text, screen_rows, cols) else {
        return write!(w, "{text}");
    };
    let mut step = pager.begin();
    loop {
        write!(w, "{}", step.out)?;
        w.flush()?;
        if step.done {
            return Ok(());
        }
        step = pager.key(next_key()?);
    }
}

/// Unbuffered, no-echo keyboard input for the pager. Restores the terminal on drop.
#[cfg(unix)]
pub struct RawKeys {
    saved: nix::sys::termios::Termios,
}

#[cfg(unix)]
impl RawKeys {
    /// Switch stdin to single-key mode; `None` if stdin is not a terminal.
    pub fn enter() -> Option<Self> {
        use nix::sys::termios::{LocalFlags, SetArg, tcgetattr, tcsetattr};
        let stdin = io::stdin();
        let saved = tcgetattr(&stdin).ok()?;
        let mut raw = saved.clone();
        raw.local_flags
            .remove(LocalFlags::ICANON | LocalFlags::ECHO | LocalFlags::ISIG | LocalFlags::IEXTEN);
        raw.control_chars[nix::sys::termios::SpecialCharacterIndices::VMIN as usize] = 1;
        raw.control_chars[nix::sys::termios::SpecialCharacterIndices::VTIME as usize] = 0;
        tcsetattr(&stdin, SetArg::TCSANOW, &raw).ok()?;
        Some(Self { saved })
    }

    /// Ask the terminal for its size: move the cursor to the far corner, request a cursor
    /// position report, then restore the cursor. `None` if the terminal does not answer.
    pub fn query_size<W: Write>(&mut self, out: &mut W) -> Option<(usize, usize)> {
        use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
        use nix::unistd::read;
        use std::os::fd::{AsFd, AsRawFd};
        write!(out, "\x1b7\x1b[999;999H\x1b[6n\x1b8").ok()?;
        out.flush().ok()?;
        let stdin = io::stdin();
        let fd = stdin.as_raw_fd();
        let mut buf = Vec::new();
        let mut wait = 300u16;
        while buf.len() < 32 {
            let mut fds = [PollFd::new(stdin.as_fd(), PollFlags::POLLIN)];
            if poll(&mut fds, PollTimeout::from(wait)).unwrap_or(0) == 0 {
                break;
            }
            wait = 100;
            let mut b = [0u8; 1];
            if read(fd, &mut b).ok()? == 0 {
                break;
            }
            buf.push(b[0]);
            if b[0] == b'R' {
                break;
            }
        }
        parse_cursor_report(&buf)
    }

    /// Block until one key press is available and classify it.
    pub fn read_key(&mut self) -> io::Result<PagerKey> {
        use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
        use nix::unistd::read;
        use std::os::fd::{AsFd, AsRawFd};
        let stdin = io::stdin();
        let fd = stdin.as_raw_fd();
        let mut buf = [0u8; 8];
        let n = read(fd, &mut buf[..1]).map_err(io::Error::from)?;
        if n == 0 {
            return Ok(PagerKey::Quit); // EOF: the SSH session went away
        }
        let mut len = 1;
        if buf[0] == 0x1b {
            // Arrow and page keys arrive as ESC [ ... in quick succession.
            while len < buf.len() {
                let mut fds = [PollFd::new(stdin.as_fd(), PollFlags::POLLIN)];
                if poll(&mut fds, PollTimeout::from(25u16)).unwrap_or(0) == 0 {
                    break;
                }
                let got = read(fd, &mut buf[len..len + 1]).map_err(io::Error::from)?;
                if got == 0 {
                    break;
                }
                len += 1;
                if len >= 3 && (buf[len - 1] == b'~' || buf[len - 1].is_ascii_alphabetic()) {
                    break;
                }
            }
        }
        Ok(parse_key(&buf[..len]))
    }
}

#[cfg(unix)]
impl Drop for RawKeys {
    fn drop(&mut self) {
        use nix::sys::termios::{SetArg, tcsetattr};
        let _ = tcsetattr(io::stdin(), SetArg::TCSANOW, &self.saved);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(n: usize) -> String {
        (1..=n).map(|i| format!("line{i:03}\n")).collect()
    }

    /// Run the pager on `text` with scripted `keys`; returns what was written.
    fn run(text: &str, screen_rows: usize, cols: usize, keys: &[PagerKey]) -> String {
        let mut out = Vec::new();
        let mut it = keys.iter().copied();
        let mut next = || Ok(it.next().unwrap_or(PagerKey::Quit));
        page_output(&mut out, text, screen_rows, cols, &mut next).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn short_output_is_written_unchanged() {
        let t = lines(5);
        assert_eq!(run(&t, 24, 80, &[]), t);
    }

    #[test]
    fn long_output_stops_after_one_screen() {
        let out = run(&lines(100), 10, 80, &[PagerKey::Quit]);
        assert!(out.contains("line009"));
        assert!(!out.contains("line010"), "{out}");
        assert!(out.contains(PAGER_PROMPT));
    }

    #[test]
    fn space_shows_next_page_and_enter_next_line() {
        let out = run(&lines(100), 10, 80, &[PagerKey::NextPage, PagerKey::Quit]);
        assert!(out.contains("line018"));
        assert!(!out.contains("line019"), "{out}");
        let out = run(&lines(100), 10, 80, &[PagerKey::NextLine, PagerKey::Quit]);
        assert!(out.contains("line010"));
        assert!(!out.contains("line011"), "{out}");
    }

    #[test]
    fn dump_prints_everything_without_more_prompts() {
        let out = run(&lines(100), 10, 80, &[PagerKey::Dump]);
        assert!(out.contains("line100"));
        assert_eq!(out.matches(PAGER_PROMPT).count(), 1);
    }

    #[test]
    fn quit_discards_the_rest() {
        let out = run(&lines(100), 10, 80, &[PagerKey::Quit]);
        assert!(!out.contains("line100"));
    }

    #[test]
    fn paging_to_the_end_leaves_the_pager_by_itself() {
        // 25 lines, 9-row window: three pages, no further prompt after the last line.
        let keys = [PagerKey::NextPage; 10];
        let out = run(&lines(25), 10, 80, &keys);
        assert!(out.contains("line025"));
        assert_eq!(out.matches(PAGER_PROMPT).count(), 2, "{out}");
    }

    #[test]
    fn up_repaints_the_previous_window() {
        let out = run(
            &lines(100),
            10,
            80,
            &[PagerKey::NextPage, PagerKey::PrevLine, PagerKey::Quit],
        );
        // The repaint moves the cursor up over the 9-row window and redraws line 009 first.
        assert!(out.contains("\x1b[9A\r"), "{out:?}");
        assert!(out.contains("\x1b[Kline009\n"), "{out:?}");
    }

    #[test]
    fn wrapped_lines_count_every_terminal_row() {
        assert_eq!(visual_rows("short", 80), 1);
        assert_eq!(visual_rows(&"x".repeat(161), 80), 3);
        assert_eq!(visual_rows("\x1b[1;31mred\x1b[0m", 80), 1);
        assert_eq!(
            visual_rows(&format!("\x1b[32m{}\x1b[0m", "y".repeat(80)), 80),
            1
        );
    }

    #[test]
    fn cursor_report_is_parsed() {
        assert_eq!(parse_cursor_report(b"\x1b[40;132R"), Some((40, 132)));
        assert_eq!(parse_cursor_report(b"ab\x1b[24;80R"), Some((24, 80)));
        assert_eq!(parse_cursor_report(b"\x1b[24R"), None);
        assert_eq!(parse_cursor_report(b""), None);
    }

    #[test]
    fn unknown_terminal_size_falls_back_to_the_query_then_to_24_rows() {
        // rustyline reports a 0x0 pty as unlimited rows.
        assert_eq!(
            effective_size(usize::MAX, 80, || Some((50, 200))),
            (50, 200)
        );
        assert_eq!(effective_size(0, 0, || None), (DEFAULT_ROWS, DEFAULT_COLS));
        assert_eq!(
            effective_size(usize::MAX, 120, || None),
            (DEFAULT_ROWS, 120)
        );
        // A size the terminal already reported is kept and never queried.
        assert_eq!(
            effective_size(30, 100, || panic!("must not query")),
            (30, 100)
        );
    }

    #[test]
    fn keys_are_recognised() {
        assert_eq!(parse_key(b" "), PagerKey::NextPage);
        assert_eq!(parse_key(b"\r"), PagerKey::NextLine);
        assert_eq!(parse_key(b"\x1b[B"), PagerKey::NextLine);
        assert_eq!(parse_key(b"\x1b[A"), PagerKey::PrevLine);
        assert_eq!(parse_key(b"\x1b[5~"), PagerKey::PrevPage);
        assert_eq!(parse_key(b"D"), PagerKey::Dump);
        assert_eq!(parse_key(b"q"), PagerKey::Quit);
        assert_eq!(parse_key(b"\x03"), PagerKey::Quit);
        assert_eq!(parse_key(b"x"), PagerKey::Ignore);
    }
}
