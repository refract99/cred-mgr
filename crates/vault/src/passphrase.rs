//! Recovery passphrase prompt that keeps terminal echo off while the user types.
use std::io::{BufRead, IsTerminal, Write};
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

pub const PROMPT: &str = "recovery passphrase: ";

pub trait TerminalEcho {
    fn set_echo(&mut self, on: bool) -> std::io::Result<()>;
}

pub struct Stty;

impl TerminalEcho for Stty {
    fn set_echo(&mut self, on: bool) -> std::io::Result<()> {
        let status = Command::new("/bin/stty")
            .arg(if on { "echo" } else { "-echo" })
            .stdin(Stdio::inherit())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(std::io::Error::other("stty failed"))
        }
    }
}

pub fn read_passphrase_from(
    input: &mut dyn BufRead,
    prompt: &mut dyn Write,
    echo: Option<&mut dyn TerminalEcho>,
) -> std::io::Result<Zeroizing<String>> {
    prompt.write_all(PROMPT.as_bytes())?;
    prompt.flush()?;
    let mut line = Zeroizing::new(String::new());
    match echo {
        Some(echo) => {
            if echo.set_echo(false).is_err() {
                return Err(std::io::Error::other("cannot turn off terminal echo"));
            }
            let read = input.read_line(&mut line);
            let restored = echo.set_echo(true);
            read?;
            restored?;
            prompt.write_all(b"\n")?;
            prompt.flush()?;
        }
        None => {
            input.read_line(&mut line)?;
        }
    }
    let kept = line.trim_end_matches(['\r', '\n']).len();
    line.truncate(kept);
    Ok(line)
}

pub fn read_recovery_passphrase() -> std::io::Result<Zeroizing<String>> {
    let stdin = std::io::stdin();
    let mut stty = Stty;
    let echo: Option<&mut dyn TerminalEcho> = if stdin.is_terminal() {
        Some(&mut stty)
    } else {
        None
    };
    read_passphrase_from(&mut stdin.lock(), &mut std::io::stderr(), echo)
}
