//! A subprocess fixture: exercises the askpass contract, then speaks enough SFTP
//! for `stat`. It never opens a network connection or touches SSH user state.
use std::{
    env,
    io::{self, Read, Write},
    process::{Command, exit},
};

fn prompt(text: &str) -> String {
    assert_eq!(env::var("SSH_ASKPASS_REQUIRE").unwrap(), "force");
    let result = Command::new(env::var_os("SSH_ASKPASS").expect("askpass configured"))
        .arg(text)
        .output()
        .unwrap();
    if !result.status.success() {
        assert!(result.stdout.is_empty(), "cancelled input reached stdout");
        exit(255);
    }
    String::from_utf8(result.stdout)
        .unwrap()
        .trim_end_matches(['\r', '\n'])
        .to_owned()
}

fn packet(input: &mut impl Read) -> Vec<u8> {
    let mut size = [0; 4];
    input.read_exact(&mut size).unwrap();
    let mut bytes = vec![0; u32::from_be_bytes(size) as usize];
    input.read_exact(&mut bytes).unwrap();
    bytes
}

fn reply(output: &mut impl Write, bytes: &[u8]) {
    output
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .unwrap();
    output.write_all(bytes).unwrap();
    output.flush().unwrap();
}

fn main() {
    let mode = env::var("PROMPT_SSH_SCENARIO").unwrap();
    if mode == "external" {
        assert_eq!(env::var("SSH_ASKPASS").unwrap(), "user-configured-helper");
        assert!(env::var_os("LAZY_SSHFS_ASKPASS").is_none());
    } else if mode == "never" {
        assert_eq!(env::var("SSH_ASKPASS_REQUIRE").unwrap(), "never");
        assert!(env::var_os("SSH_ASKPASS").is_none());
        assert!(env::var_os("LAZY_SSHFS_ASKPASS").is_none());
    } else if mode == "headless" {
        assert!(env::var_os("SSH_ASKPASS").is_none());
        assert!(env::var_os("LAZY_SSHFS_ASKPASS").is_none());
    } else {
        let question = "The authenticity of host 'fixture' can't be established.\n\
            ED25519 key fingerprint is SHA256:fixture.\n\
            Are you sure you want to continue connecting (yes/no/[fingerprint])? ";
        let mut answer = prompt(question);
        if mode == "decline" {
            assert_eq!(answer, "no");
            exit(255);
        }
        if mode == "retry" {
            assert_eq!(answer, "maybe");
            answer = prompt("Please type 'yes', 'no' or the fingerprint: ");
        }
        assert_eq!(
            answer,
            if mode == "fingerprint" {
                "SHA256:fixture"
            } else {
                "yes"
            }
        );
        assert_eq!(prompt("fixture password: "), "s🔑cret");
        assert_eq!(prompt("Enter passphrase for key 'fixture': "), "key phrase");
    }

    let (mut input, mut output) = (io::stdin().lock(), io::stdout().lock());
    assert_eq!(packet(&mut input), [1, 0, 0, 0, 3]);
    reply(&mut output, &[2, 0, 0, 0, 3]); // VERSION 3, no extensions.
    let request = packet(&mut input);
    assert_eq!(request[0], 7); // LSTAT
    let mut attrs = vec![105];
    attrs.extend_from_slice(&request[1..5]);
    attrs.extend_from_slice(&5u32.to_be_bytes()); // size + permissions
    attrs.extend_from_slice(&42u64.to_be_bytes());
    attrs.extend_from_slice(&0o100644u32.to_be_bytes());
    reply(&mut output, &attrs);
}
