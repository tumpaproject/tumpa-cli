use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};

use anyhow::{Context, Result};
use base64::prelude::{Engine as _, BASE64_STANDARD};
use zeroize::Zeroizing;

use super::config;

/// Printed by the timer script once it has read both values.
const TIMER_READY: &str = "tpass-clip-timer-ready";

/// Clears KDE's clipboard history. Tests must not touch the real one.
const CLEAR_HISTORY: &str = if cfg!(test) {
    "true"
} else {
    "qdbus org.kde.klipper /klipper org.kde.klipper.klipper.clearClipboardHistory"
};

/// Copy data to clipboard and clear after PASSWORD_STORE_CLIP_TIME seconds.
/// Matches pass's clip() function behavior.
pub fn clip(data: &str, display_name: &str) -> Result<()> {
    let clip_time = config::clip_time();
    let x_selection = config::x_selection();

    let (copy_cmd, paste_cmd, display) = detect_clipboard(&x_selection)?;

    let sleep_argv0 = format!("password store sleep on display {}", display);

    // Kill any previous clip timer
    let _ = Command::new("pkill")
        .args(["-f", &format!("^{}", sleep_argv0)])
        .status();

    // Snapshot current clipboard content so it can be restored later
    let before = get_clipboard(&paste_cmd).unwrap_or_default();

    copy_to_clipboard(&copy_cmd, data.as_bytes())?;

    // The timer keeps running after tpass exits.
    let timer = timer_command(&copy_cmd.join(" "), &paste_cmd.join(" "), clip_time);
    if let Err(error) = start_timer(timer, data.as_bytes(), &before) {
        // Nothing would clear the password later, so take it back now.
        let outcome = match undo_copy(&copy_cmd, &paste_cmd, data.as_bytes(), &before) {
            Ok(()) => "The password was removed from the clipboard",
            Err(_) => "The password may still be on the clipboard, clear it manually",
        };
        return Err(error.context(format!(
            "Error: Could not start the timer that clears the clipboard. {outcome}"
        )));
    }

    println!(
        "Copied {} to clipboard. Will clear in {} seconds.",
        display_name, clip_time
    );

    Ok(())
}

fn copy_to_clipboard(copy_cmd: &[String], data: &[u8]) -> Result<()> {
    let mut child = Command::new(&copy_cmd[0])
        .args(&copy_cmd[1..])
        .stdin(Stdio::piped())
        .spawn()
        .context("Could not copy data to the clipboard")?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(data)?;
    }
    if !child.wait()?.success() {
        anyhow::bail!("Error: Could not copy data to the clipboard");
    }
    Ok(())
}

/// Restore the previous content, unless something else was copied since.
fn undo_copy(copy_cmd: &[String], paste_cmd: &[String], data: &[u8], before: &[u8]) -> Result<()> {
    if get_clipboard(paste_cmd)?.as_slice() == data {
        copy_to_clipboard(copy_cmd, before)?;
    }
    Ok(())
}

/// Background process that restores the clipboard after the timeout.
///
/// Other local users can read process arguments, so the password and the
/// previous clipboard content go through stdin and never into the script:
/// the base64 password is on the first line, the base64 previous content
/// follows. Inside the script only shell builtins receive them as arguments.
fn timer_command(copy_cmd: &str, paste_cmd: &str, clip_time: u64) -> Command {
    let script = format!(
        r#"
        IFS= read -r expected
        before="$(cat)" || exit 1
        [ -n "$expected" ] || exit 1
        printf '\n%s\n' {TIMER_READY}
        exec >/dev/null
        sleep {clip_time}
        now="$({paste_cmd} 2>/dev/null | base64 | tr -d '\n')"
        if [ "$now" != "$expected" ]; then
            before="$now"
        fi
        printf '%s\n' "$before" | base64 -d | {copy_cmd}
        {CLEAR_HISTORY} 2>/dev/null || true
        "#
    );
    let mut command = Command::new("bash");
    command.args(["-c", &script]);
    command
}

/// Start the timer and wait until it confirms that it has both values.
fn start_timer(mut command: Command, data: &[u8], before: &[u8]) -> Result<Child> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    if let Err(error) = hand_over(&mut child, data, before) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    Ok(child)
}

fn hand_over(child: &mut Child, data: &[u8], before: &[u8]) -> Result<()> {
    let expected = Zeroizing::new(BASE64_STANDARD.encode(data));
    let before = Zeroizing::new(BASE64_STANDARD.encode(before));
    // Dropping stdin at the end of this block lets the script continue.
    if let Some(mut stdin) = child.stdin.take() {
        for part in [expected.as_bytes(), b"\n", before.as_bytes()] {
            stdin.write_all(part)?;
        }
    }

    // A successful write only means that the pipe buffered the data. Skip
    // anything a shell startup file prints before the confirmation.
    if let Some(stdout) = child.stdout.take() {
        for line in BufReader::new(stdout).split(b'\n') {
            if line? == TIMER_READY.as_bytes() {
                return Ok(());
            }
        }
    }
    anyhow::bail!("the timer process exited early")
}

fn detect_clipboard(x_selection: &str) -> Result<(Vec<String>, Vec<String>, String)> {
    if let Ok(display) = std::env::var("WAYLAND_DISPLAY") {
        if which("wl-copy") {
            let mut copy_cmd = vec!["wl-copy".to_string()];
            let mut paste_cmd = vec!["wl-paste".to_string(), "-n".to_string()];
            if x_selection == "primary" {
                copy_cmd.push("--primary".to_string());
                paste_cmd.push("--primary".to_string());
            }
            return Ok((copy_cmd, paste_cmd, display));
        }
    }

    if let Ok(display) = std::env::var("DISPLAY") {
        if which("xclip") {
            let copy_cmd = vec![
                "xclip".to_string(),
                "-selection".to_string(),
                x_selection.to_string(),
            ];
            let paste_cmd = vec![
                "xclip".to_string(),
                "-o".to_string(),
                "-selection".to_string(),
                x_selection.to_string(),
            ];
            return Ok((copy_cmd, paste_cmd, display));
        }
    }

    // macOS
    if which("pbcopy") {
        return Ok((
            vec!["pbcopy".to_string()],
            vec!["pbpaste".to_string()],
            "macOS".to_string(),
        ));
    }

    anyhow::bail!("Error: No X11 or Wayland display and clipper detected")
}

fn which(cmd: &str) -> bool {
    Command::new("which")
        .arg(cmd)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Read the current clipboard content.
fn get_clipboard(paste_cmd: &[String]) -> Result<Zeroizing<Vec<u8>>> {
    let output = Command::new(&paste_cmd[0])
        .args(&paste_cmd[1..])
        .stderr(Stdio::null())
        .output()?;
    let content = Zeroizing::new(output.stdout);
    if !output.status.success() {
        anyhow::bail!("Could not read the clipboard");
    }
    Ok(content)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run the timer against a file standing in for the clipboard. `replaced`
    /// is content the user copies before the timeout.
    fn run_timer(data: &[u8], before: &[u8], replaced: Option<&[u8]>) -> Vec<u8> {
        let dir = tempfile::tempdir().unwrap();
        let clipboard = dir.path().join("clipboard");
        std::fs::write(&clipboard, replaced.unwrap_or(data)).unwrap();
        let path = clipboard.display();
        let command = timer_command(&format!("tee {path}"), &format!("cat {path}"), 1);
        let mut timer = start_timer(command, data, before).unwrap();
        assert!(timer.wait().unwrap().success());
        std::fs::read(&clipboard).unwrap()
    }

    #[test]
    fn restores_previous_clipboard() {
        // Longer than one wrapped base64 line, with shell metacharacters.
        let password = format!("it's $(a) \"test\" `x` \\ {}", "p".repeat(100));
        // Larger than the kernel's limit for a single argument.
        let before: Vec<u8> = (0..300_000u32).map(|i| i as u8).collect();
        assert_eq!(run_timer(password.as_bytes(), &before, None), before);
        assert_eq!(run_timer(password.as_bytes(), b"", None), b"");
    }

    #[test]
    fn keeps_content_copied_before_the_timeout() {
        assert_eq!(run_timer(b"password", b"old", Some(b"new\n")), b"new\n");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn secrets_are_not_in_process_arguments() {
        let mut timer = start_timer(
            timer_command("cat", "true", 1),
            b"s3cret-password",
            b"previous-clip",
        )
        .unwrap();
        let cmdline = std::fs::read(format!("/proc/{}/cmdline", timer.id())).unwrap();
        timer.wait().unwrap();
        let cmdline = String::from_utf8_lossy(&cmdline);
        assert!(cmdline.contains("sleep 1"), "{cmdline}");
        for secret in ["s3cret-password", "previous-clip"] {
            assert!(!cmdline.contains(secret));
            assert!(!cmdline.contains(&BASE64_STANDARD.encode(secret)));
        }
    }

    #[test]
    fn timer_that_exits_early_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let hook = dir.path().join("hook");
        // The last hook reads the values itself, so every write succeeds.
        for body in ["exit 0", "cat >/dev/null; exit 0", "cat >/dev/null"] {
            std::fs::write(&hook, body).unwrap();
            let mut command = timer_command("cat", "true", 1);
            command.env("BASH_ENV", &hook);
            assert!(start_timer(command, b"password", b"old").is_err(), "{body}");
        }
    }

    #[test]
    fn startup_output_does_not_hide_the_confirmation() {
        let dir = tempfile::tempdir().unwrap();
        let hook = dir.path().join("hook");
        std::fs::write(&hook, "printf 'welcome\\377'").unwrap();
        let mut command = timer_command("cat", "true", 0);
        command.env("BASH_ENV", &hook);
        let mut timer = start_timer(command, b"password", b"old").unwrap();
        assert!(timer.wait().unwrap().success());
    }

    #[test]
    fn undo_restores_only_while_the_password_is_present() {
        let dir = tempfile::tempdir().unwrap();
        let clipboard = dir.path().join("clipboard");
        let path = clipboard.display().to_string();
        let copy = ["cp", "/dev/stdin", &path].map(String::from);
        let paste = ["cat", &path].map(String::from);

        std::fs::write(&clipboard, "password").unwrap();
        undo_copy(&copy, &paste, b"password", b"old").unwrap();
        assert_eq!(std::fs::read(&clipboard).unwrap(), b"old");

        std::fs::write(&clipboard, "new").unwrap();
        undo_copy(&copy, &paste, b"password", b"old").unwrap();
        assert_eq!(std::fs::read(&clipboard).unwrap(), b"new");

        std::fs::remove_file(&clipboard).unwrap();
        assert!(undo_copy(&copy, &paste, b"password", b"old").is_err());
    }
}
