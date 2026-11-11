//! Console prompts on OpenSSH's separate askpass pipe. Win32-OpenSSH's native
//! confirmation echo goes to stdout, which belongs to SFTP in our SSH process.

use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    os::windows::io::AsRawHandle,
    process::{Command, ExitCode},
};

use windows::Win32::{
    Foundation::HANDLE,
    System::Console::{INPUT_RECORD, KEY_EVENT, ReadConsoleInputW, WriteConsoleW},
};

const HELPER_ENV: &str = "LAZY_SSHFS_ASKPASS";

/// Only the SSH child's environment changes. Respect an explicitly configured
/// askpass program or a request never to use one, and keep headless starts headless.
pub fn configure(command: &mut Command, background: bool) -> io::Result<()> {
    if background
        || std::env::var_os("SSH_ASKPASS").is_some()
        || std::env::var("SSH_ASKPASS_REQUIRE")
            .is_ok_and(|value| value.eq_ignore_ascii_case("never"))
        || Console::open().is_err()
    {
        return Ok(());
    }
    command
        .env("SSH_ASKPASS", std::env::current_exe()?)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env_remove("SSH_ASKPASS_PROMPT")
        .env(HELPER_ENV, "1");
    Ok(())
}

/// OpenSSH invokes SSH_ASKPASS with exactly one argument: the complete prompt.
/// Dispatch before clap so prompts need neither quoting tricks nor another exe.
pub fn try_run() -> Option<ExitCode> {
    if std::env::var_os(HELPER_ENV).as_deref() != Some(std::ffi::OsStr::new("1")) {
        return None;
    }
    let mut args = std::env::args_os().skip(1);
    let prompt = args.next()?;
    if args.next().is_some() {
        return None;
    }
    let result = (|| -> anyhow::Result<()> {
        let console = Console::open()?;
        let prompt = prompt.to_string_lossy();
        if std::env::var("SSH_ASKPASS_PROMPT").is_ok_and(|hint| hint == "none") {
            console.write(&prompt.encode_utf16().collect::<Vec<_>>())?;
            console.write(&[13, 10])?;
        } else {
            let answer = console.read(&prompt)?;
            writeln!(io::stdout().lock(), "{answer}")?;
        }
        Ok(())
    })();
    Some(match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("lazy-sshfs: SSH prompt failed: {error:#}");
            ExitCode::FAILURE
        }
    })
}

// OpenSSH doesn't pass RP_ECHO to askpass. Only its fixed host-key questions
// enable echo; every other prompt, including keyboard-interactive challenges,
// defaults to secret input. A server-controlled password prompt cannot enable it
// merely by containing "yes/no".
fn echo_confirmation(prompt: &str) -> bool {
    let question = prompt.lines().last().unwrap_or("").trim_end();
    matches!(
        question,
        "Are you sure you want to continue connecting (yes/no/[fingerprint])?"
            | "Are you sure you want to continue connecting (yes/no)?"
            | "Please type 'yes' or 'no':"
            | "Please type 'yes', 'no' or the fingerprint:"
    )
}

struct Console {
    input: File,
    output: File,
}

impl Console {
    fn open() -> io::Result<Self> {
        Ok(Self {
            input: OpenOptions::new().read(true).open("CONIN$")?,
            output: OpenOptions::new().write(true).open("CONOUT$")?,
        })
    }

    fn input(&self) -> HANDLE {
        HANDLE(self.input.as_raw_handle())
    }

    fn write(&self, mut text: &[u16]) -> windows::core::Result<()> {
        while !text.is_empty() {
            let mut written = 0;
            unsafe {
                WriteConsoleW(
                    HANDLE(self.output.as_raw_handle()),
                    text,
                    Some(&mut written),
                    None,
                )?;
            }
            text = &text[written as usize..];
        }
        Ok(())
    }

    fn read(&self, prompt: &str) -> anyhow::Result<String> {
        // ReadConsoleInputW doesn't perform line editing or automatic echo. Keep
        // the shared console mode intact, including normal Ctrl+C processing.
        self.write(&prompt.encode_utf16().collect::<Vec<_>>())?;
        let echo = echo_confirmation(prompt);
        let mut answer = Vec::new();
        loop {
            let mut events = [INPUT_RECORD::default()];
            let mut count = 0;
            unsafe { ReadConsoleInputW(self.input(), &mut events, &mut count)? };
            if count == 0 || events[0].EventType as u32 != KEY_EVENT {
                continue;
            }
            let key = unsafe { events[0].Event.KeyEvent };
            if !key.bKeyDown.as_bool() {
                continue;
            }
            let ch = unsafe { key.uChar.UnicodeChar };
            for _ in 0..key.wRepeatCount {
                match ch {
                    0 => (), // Navigation and modifier keys have no text.
                    3 | 4 | 26 | 27 => {
                        self.write(&[13, 10])?;
                        anyhow::bail!("input cancelled");
                    }
                    10 | 13 => {
                        self.write(&[13, 10])?;
                        let answer = String::from_utf16(&answer)?;
                        anyhow::ensure!(answer.len() < 1024, "SSH response is too long");
                        return Ok(answer);
                    }
                    8 => {
                        if let Some(last) = answer.pop() {
                            if (0xdc00..=0xdfff).contains(&last)
                                && answer.last().is_some_and(|c| (0xd800..=0xdbff).contains(c))
                            {
                                answer.pop();
                            }
                            if echo {
                                self.write(&[8, 32, 8])?;
                            }
                        }
                    }
                    _ => {
                        anyhow::ensure!(answer.len() < 1023, "SSH response is too long");
                        answer.push(ch);
                        if echo {
                            self.write(&[ch])?;
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_openssh_host_key_questions_echo() {
        assert!(echo_confirmation(
            "The authenticity of host 'dev' can't be established.\n\
             ED25519 key fingerprint is SHA256:abc.\n\
             Are you sure you want to continue connecting (yes/no/[fingerprint])? "
        ));
        assert!(echo_confirmation("Please type 'yes' or 'no': "));
        assert!(echo_confirmation(
            "Please type 'yes', 'no' or the fingerprint: "
        ));
        for prompt in [
            "user@host's password: ",
            "Enter passphrase for key 'C:\\key': ",
            "Password (yes/no): ",
            "Verification code: ",
        ] {
            assert!(!echo_confirmation(prompt), "{prompt}");
        }
    }
}
