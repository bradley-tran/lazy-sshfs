//! Console echo, secret input and SFTP isolation, without an SSH server fixture.
mod common;

use common::{LocalDir, unique_name};
use std::{
    fs::{self, File, OpenOptions},
    os::windows::{io::AsRawHandle, process::CommandExt},
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::{
            CloseHandle, HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation, WAIT_OBJECT_0,
        },
        System::{
            Console::{
                CONSOLE_MODE, COORD, FillConsoleOutputCharacterW, FlushConsoleInputBuffer,
                GetConsoleMode, INPUT_RECORD, INPUT_RECORD_0, KEY_EVENT_RECORD, KEY_EVENT_RECORD_0,
                ReadConsoleOutputCharacterW, SetConsoleCursorPosition, WriteConsoleInputW,
            },
            Threading::{
                CREATE_NEW_CONSOLE, CreateProcessW, GetExitCodeProcess, PROCESS_INFORMATION,
                STARTF_USESHOWWINDOW, STARTF_USESTDHANDLES, STARTUPINFOW, TerminateProcess,
                WaitForSingleObject,
            },
        },
    },
    core::PWSTR,
};

#[test]
fn console_prompts_keep_echo_and_secrets_out_of_sftp() {
    let scratch = LocalDir::new(&unique_name("askpass-driver"));
    let log = File::create(scratch.0.join("driver.log")).unwrap();
    let handle = HANDLE(log.as_raw_handle());
    unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT).unwrap() };
    let startup = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        dwFlags: STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES,
        wShowWindow: 0,
        hStdOutput: handle,
        hStdError: handle,
        ..Default::default()
    };
    let command = format!(
        "\"{}\" --exact console_driver --ignored --nocapture",
        std::env::current_exe().unwrap().display()
    );
    let mut command: Vec<_> = command.encode_utf16().chain(Some(0)).collect();
    let mut process = PROCESS_INFORMATION::default();
    unsafe {
        CreateProcessW(
            None,
            PWSTR(command.as_mut_ptr()),
            None,
            None,
            true,
            CREATE_NEW_CONSOLE,
            None,
            None,
            &startup,
            &mut process,
        )
        .unwrap();
        let wait = WaitForSingleObject(process.hProcess, 60_000);
        if wait != WAIT_OBJECT_0 {
            let _ = TerminateProcess(process.hProcess, 1);
        }
        let mut code = 1;
        GetExitCodeProcess(process.hProcess, &mut code).unwrap();
        let _ = CloseHandle(process.hThread);
        let _ = CloseHandle(process.hProcess);
        assert_eq!(wait, WAIT_OBJECT_0, "console driver timed out");
        assert_eq!(
            code,
            0,
            "{}",
            fs::read_to_string(scratch.0.join("driver.log")).unwrap()
        );
    }
}

struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Console {
    input: File,
    output: File,
}
impl Console {
    fn input(&self) -> HANDLE {
        HANDLE(self.input.as_raw_handle())
    }
    fn output(&self) -> HANDLE {
        HANDLE(self.output.as_raw_handle())
    }
    fn text(&self) -> String {
        let mut chars = [0; 8192];
        let mut count = 0;
        unsafe {
            ReadConsoleOutputCharacterW(self.output(), &mut chars, COORD::default(), &mut count)
                .unwrap()
        };
        String::from_utf16_lossy(&chars[..count as usize])
    }
    fn mode(&self) -> CONSOLE_MODE {
        let mut mode = CONSOLE_MODE::default();
        unsafe { GetConsoleMode(self.input(), &mut mode).unwrap() };
        mode
    }
    fn clear(&self) {
        let mut written = 0;
        unsafe {
            FlushConsoleInputBuffer(self.input()).unwrap();
            FillConsoleOutputCharacterW(self.output(), 32, 8192, COORD::default(), &mut written)
                .unwrap();
            SetConsoleCursorPosition(self.output(), COORD::default()).unwrap();
        }
    }
    fn wait(&self, child: &mut Running, prompt: &str) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !self.text().contains(prompt) {
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "child exited before {prompt}: {}",
                self.text()
            );
            assert!(
                Instant::now() < deadline,
                "waiting for {prompt}: {}",
                self.text()
            );
            thread::sleep(Duration::from_millis(10));
        }
    }
    fn send(&self, text: &str) {
        let records: Vec<_> = text
            .encode_utf16()
            .flat_map(|ch| {
                [true, false].map(|down| INPUT_RECORD {
                    EventType: 1,
                    Event: INPUT_RECORD_0 {
                        KeyEvent: KEY_EVENT_RECORD {
                            bKeyDown: down.into(),
                            wRepeatCount: 1,
                            wVirtualKeyCode: if ch == 13 { 13 } else { 0 },
                            uChar: KEY_EVENT_RECORD_0 { UnicodeChar: ch },
                            ..Default::default()
                        },
                    },
                })
            })
            .collect();
        let mut count = 0;
        unsafe { WriteConsoleInputW(self.input(), &records, &mut count).unwrap() };
        assert_eq!(count as usize, records.len());
    }
}

// Run by the test above in its own hidden console. It never consumes keystrokes
// from the terminal running cargo test or changes that terminal's input mode.
#[test]
#[ignore]
fn console_driver() {
    let scratch = LocalDir::new(&unique_name("askpass-console"));
    let fixture = scratch.0.join("fake ssh.exe");
    let build = Command::new("rustc")
        .args(["--edition=2024", "--crate-name", "prompt_ssh"])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/prompt_ssh.rs"))
        .arg("-o")
        .arg(&fixture)
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    let executable = scratch.0.join("app with spaces").join("lazy-sshfs.exe");
    fs::create_dir(executable.parent().unwrap()).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_lazy-sshfs"), &executable).unwrap();
    let console = Console {
        input: OpenOptions::new()
            .read(true)
            .write(true)
            .open("CONIN$")
            .unwrap(),
        output: OpenOptions::new()
            .read(true)
            .write(true)
            .open("CONOUT$")
            .unwrap(),
    };
    for scenario in [
        "accept",
        "retry",
        "fingerprint",
        "decline",
        "cancel",
        "external",
        "never",
        "headless",
    ] {
        eprintln!("scenario: {scenario}");
        console.clear();
        let saved = console.mode();
        let mut command = Command::new(&executable);
        command
            .arg("--ssh")
            .arg(&fixture)
            .args(["stat", "fixture:/file"])
            .env("PROMPT_SSH_SCENARIO", scenario)
            .env_remove("SSH_ASKPASS")
            .env_remove("SSH_ASKPASS_REQUIRE")
            .env_remove("SSH_ASKPASS_PROMPT")
            .env_remove("LAZY_SSHFS_ASKPASS")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if scenario == "external" {
            command.env("SSH_ASKPASS", "user-configured-helper");
        }
        if scenario == "never" {
            command.env("SSH_ASKPASS_REQUIRE", "never");
        }
        if scenario == "headless" {
            command.creation_flags(0x0000_0008); // DETACHED_PROCESS
        }
        let mut child = Running(command.spawn().unwrap());
        if !matches!(scenario, "external" | "never" | "headless") {
            console.wait(&mut child, "(yes/no/[fingerprint])?");
            assert_eq!(
                console.mode(),
                saved,
                "confirmation changed the console mode"
            );
            console.send(match scenario {
                "retry" => "maybe\r",
                "fingerprint" => "SHA256:fixture\r",
                "decline" => "no\r",
                "cancel" => "\x03",
                _ => "yes\r",
            });
            if scenario == "retry" {
                console.wait(&mut child, "Please type 'yes', 'no' or the fingerprint:");
                console.send("yes\r");
            }
            if !matches!(scenario, "decline" | "cancel") {
                console.wait(&mut child, "fixture password:");
                assert_eq!(
                    console.mode(),
                    saved,
                    "password prompt changed the console mode"
                );
                console.send("s🔑x\x08cret\r");
                console.wait(&mut child, "Enter passphrase for key 'fixture':");
                console.send("key phrase\r");
            }
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while child.0.try_wait().unwrap().is_none() {
            assert!(
                Instant::now() < deadline,
                "{scenario} hung: {}",
                console.text()
            );
            thread::sleep(Duration::from_millis(10));
        }
        let mut stdout = String::new();
        let mut stderr = String::new();
        use std::io::Read;
        child
            .0
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut stdout)
            .unwrap();
        child
            .0
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        let success = child.0.wait().unwrap().success();
        assert_eq!(
            success,
            !matches!(scenario, "decline" | "cancel"),
            "{scenario}: {stderr}"
        );
        assert_eq!(
            console.mode(),
            saved,
            "{scenario} left the console mode changed"
        );
        let text = console.text();
        assert!(
            !text.contains("s🔑") && !text.contains("key phrase"),
            "secret echoed: {text}"
        );
        assert!(
            !stdout.contains("yes") && !stdout.contains("s🔑"),
            "response leaked to CLI stdout"
        );
        match scenario {
            "decline" => assert!(text.contains("(yes/no/[fingerprint])? no"), "{text}"),
            "cancel" | "external" | "never" | "headless" => (),
            "fingerprint" => assert!(
                text.contains("(yes/no/[fingerprint])? SHA256:fixture"),
                "{text}"
            ),
            _ => assert!(
                text.contains("? yes") || text.contains("fingerprint: yes"),
                "{text}"
            ),
        }
        if success {
            assert!(stdout.contains("42"), "SFTP stat output missing: {stdout}");
        }
    }
    // The helper fails closed with no console, even when stdin contains a response.
    let mut child = Running(
        Command::new(&executable)
            .arg("fixture password: ")
            .env("LAZY_SSHFS_ASKPASS", "1")
            .creation_flags(0x0000_0008) // DETACHED_PROCESS: no console, even a hidden one.
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.0.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "detached helper hung");
        thread::sleep(Duration::from_millis(10));
    }
    assert!(!child.0.wait().unwrap().success());
    let mut output = Vec::new();
    use std::io::Read;
    child
        .0
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut output)
        .unwrap();
    assert!(output.is_empty());
}
