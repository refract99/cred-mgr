use std::io::{BufRead, Cursor, Read};

use cred_mgr_vault::passphrase::{PROMPT, TerminalEcho, read_passphrase_from};

#[derive(Default)]
struct FakeEcho {
    calls: Vec<bool>,
    fail_off: bool,
}

impl TerminalEcho for FakeEcho {
    fn set_echo(&mut self, on: bool) -> std::io::Result<()> {
        self.calls.push(on);
        if !on && self.fail_off {
            return Err(std::io::Error::other("stty failed"));
        }
        Ok(())
    }
}

struct FailingInput;

impl Read for FailingInput {
    fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("read failed"))
    }
}

impl BufRead for FailingInput {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        Err(std::io::Error::other("read failed"))
    }

    fn consume(&mut self, _amt: usize) {}
}

#[test]
fn terminal_reads_line_with_echo_off_and_restores_it() {
    let mut input = Cursor::new(b"pass-fixture-1\r\nnext\n".to_vec());
    let mut prompt: Vec<u8> = Vec::new();
    let mut echo = FakeEcho::default();
    let got = read_passphrase_from(&mut input, &mut prompt, Some(&mut echo)).unwrap();
    assert_eq!(got.as_str(), "pass-fixture-1");
    assert_eq!(echo.calls, vec![false, true]);
    assert_eq!(String::from_utf8(prompt).unwrap(), format!("{PROMPT}\n"));
    assert_eq!(PROMPT, "recovery passphrase: ");
}

#[test]
fn pipe_reads_line_without_touching_echo() {
    let mut input = Cursor::new(b"pass-fixture-1\n".to_vec());
    let mut prompt: Vec<u8> = Vec::new();
    let got = read_passphrase_from(&mut input, &mut prompt, None).unwrap();
    assert_eq!(got.as_str(), "pass-fixture-1");
    assert_eq!(String::from_utf8(prompt).unwrap(), PROMPT);
}

#[test]
fn echo_off_failure_stops_before_reading() {
    let mut input = Cursor::new(b"pass-fixture-1\n".to_vec());
    let mut prompt: Vec<u8> = Vec::new();
    let mut echo = FakeEcho {
        fail_off: true,
        ..FakeEcho::default()
    };
    let err = read_passphrase_from(&mut input, &mut prompt, Some(&mut echo)).unwrap_err();
    assert_eq!(err.to_string(), "cannot turn off terminal echo");
    assert_eq!(input.position(), 0);
    assert_eq!(echo.calls, vec![false]);
}

#[test]
fn read_failure_restores_echo_and_returns_the_read_error() {
    let mut input = FailingInput;
    let mut prompt: Vec<u8> = Vec::new();
    let mut echo = FakeEcho::default();
    let err = read_passphrase_from(&mut input, &mut prompt, Some(&mut echo)).unwrap_err();
    assert_eq!(err.to_string(), "read failed");
    assert_eq!(echo.calls, vec![false, true]);
}
