use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};

use anyhow::{Context, Result};
use base64::prelude::{Engine as _, BASE64_STANDARD};
use zeroize::Zeroizing;

use super::config;

/// Timer handshake messages. The countdown starts only after the copy succeeds.
const TIMER_READY: &str = "tpass-clip-timer-ready";
const TIMER_START: &str = "tpass-clip-timer-start";
const TIMER_STARTED: &str = "tpass-clip-timer-started";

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
    check_timer_commands(&paste_cmd)?;

    let timer_argv0 = format!("password store timer on display {}", display);

    // The timer restores the previous content before it exits. Wait for that
    // exit before taking a snapshot for the new copy.
    stop_previous_timer(&timer_argv0)?;

    // Snapshot current clipboard content so it can be restored later
    let before = get_clipboard(&paste_cmd).unwrap_or_default();

    // Prepare the timer before putting the password on the clipboard.
    let timer = timer_command(
        &copy_cmd.join(" "),
        &paste_cmd.join(" "),
        clip_time,
        &timer_argv0,
    );
    let mut timer = start_timer(timer, data.as_bytes(), &before)
        .context("Could not prepare the timer that clears the clipboard")?;
    if let Err(error) = copy_to_clipboard(&copy_cmd, data.as_bytes()) {
        stop_timer(&mut timer);
        // A copy command can report failure after changing the clipboard.
        let outcome = rollback_outcome(&copy_cmd, &paste_cmd, data.as_bytes(), &before);
        return Err(error.context(format!(
            "Could not finish copying to the clipboard. {outcome}"
        )));
    }
    if let Err(error) = start_countdown(&mut timer) {
        stop_timer(&mut timer);
        // Nothing would clear the password later, so take it back now.
        let outcome = rollback_outcome(&copy_cmd, &paste_cmd, data.as_bytes(), &before);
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

    let write_result = if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(data)
    } else {
        Err(std::io::Error::other("clipboard helper stdin unavailable"))
    };
    // The helper may still update the clipboard after closing its input.
    let status = child.wait();
    write_result?;
    if !status?.success() {
        anyhow::bail!("Error: Could not copy data to the clipboard");
    }
    Ok(())
}

/// Restore the previous content if the password is still present. Returns
/// whether the active clipboard was changed.
fn undo_copy(
    copy_cmd: &[String],
    paste_cmd: &[String],
    data: &[u8],
    before: &[u8],
) -> Result<bool> {
    if get_clipboard(paste_cmd)?.as_slice() == data {
        // A pre-existing copy of the password must not be restored.
        copy_to_clipboard(copy_cmd, if before == data { b"" } else { before })?;
        return Ok(true);
    }
    Ok(false)
}

fn rollback_outcome(
    copy_cmd: &[String],
    paste_cmd: &[String],
    data: &[u8],
    before: &[u8],
) -> &'static str {
    match undo_copy(copy_cmd, paste_cmd, data, before) {
        Ok(true) => "The password was removed from the active clipboard. If clipboard history is enabled, clear it manually",
        Ok(false) => "The active clipboard changed after the copy. If clipboard history is enabled, clear it manually",
        Err(_) => "The password may still be on the clipboard; clear it and any clipboard history manually",
    }
}

/// Signal the old timer and wait until its clipboard restoration is complete.
fn stop_previous_timer(timer_argv0: &str) -> Result<()> {
    let pattern = format!("^{}( |$)", escape_process_pattern(timer_argv0));
    let uid = unsafe { libc::geteuid() }.to_string();
    let status = Command::new("pkill")
        .args(["-u", &uid, "-f", &pattern])
        .status()?;
    anyhow::ensure!(
        status.success() || status.code() == Some(1),
        "Could not stop the previous clipboard timer"
    );
    loop {
        let status = Command::new("pgrep")
            .args(["-u", &uid, "-f", &pattern])
            .stdout(Stdio::null())
            .status()?;
        match status.code() {
            Some(1) => return Ok(()),
            Some(0) => std::thread::sleep(std::time::Duration::from_millis(10)),
            _ => anyhow::bail!("Could not check the previous clipboard timer"),
        }
    }
}

fn escape_process_pattern(name: &str) -> String {
    let mut pattern = String::new();
    for ch in name.chars() {
        if "\\.[]{}()*+?^$|".contains(ch) {
            pattern.push('\\');
        }
        pattern.push(ch);
    }
    pattern
}

/// Background process that conditionally restores the clipboard after the timeout.
///
/// Other local users can read process arguments, so the password and the
/// previous clipboard content go through stdin and never into the script:
/// the base64 password is on the first line, the base64 previous content
/// follows. Inside the script only shell builtins receive them as arguments.
///
/// The timer runs under `timer_argv0`. Signaling it ends the wait, then
/// restores the clipboard before the process exits.
fn timer_command(copy_cmd: &str, paste_cmd: &str, clip_time: u64, timer_argv0: &str) -> Command {
    let script = format!(
        r#"
        set +a
        unset expected before now start
        IFS= read -r expected || exit 1
        IFS= read -r before || exit 1
        [ -n "$expected" ] || exit 1
        printf '%s\n' {TIMER_READY}
        IFS= read -r start || exit 0
        [ "$start" = {TIMER_START} ] || exit 0
        trap 'kill "$sleep_pid" 2>/dev/null || true' TERM
        sleep {clip_time} </dev/null &
        sleep_pid=$!
        printf '%s\n' {TIMER_STARTED}
        exec >/dev/null
        wait "$sleep_pid" || true
        trap '' TERM
        sleep_pid=
        set -o pipefail
        if now="$({paste_cmd} 2>/dev/null | base64 | tr -d '\n')" && [ "$now" = "$expected" ]; then
            if [ "$before" = "$expected" ]; then
                before=""
            fi
            printf '%s\n' "$before" | base64 -d | {copy_cmd}
        fi
        {CLEAR_HISTORY} 2>/dev/null || true
        "#
    );
    let mut command = Command::new("bash");
    command.arg0(timer_argv0).args(["-c", &script]);
    command.env_remove("BASH_ENV");
    command
}

/// Prepare the timer and wait until it confirms that it has both values.
fn start_timer(mut command: Command, data: &[u8], before: &[u8]) -> Result<Child> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    if let Err(error) = hand_over(&mut child, data, before) {
        stop_timer(&mut child);
        return Err(error);
    }
    Ok(child)
}

fn stop_timer(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn read_timer_signal(child: &mut Child, signal: &str) -> Result<()> {
    let stdout = child
        .stdout
        .as_mut()
        .context("Timer stdout is unavailable")?;
    let mut response = vec![0; signal.len() + 1];
    stdout.read_exact(&mut response)?;
    if response != format!("{signal}\n").as_bytes() {
        anyhow::bail!("Unexpected timer response");
    }
    Ok(())
}

fn start_countdown(child: &mut Child) -> Result<()> {
    child
        .stdin
        .as_mut()
        .context("Timer stdin is unavailable")?
        .write_all(format!("{TIMER_START}\n").as_bytes())?;
    read_timer_signal(child, TIMER_STARTED)?;
    child.stdin.take();
    child.stdout.take();
    Ok(())
}

fn hand_over(child: &mut Child, data: &[u8], before: &[u8]) -> Result<()> {
    let expected = Zeroizing::new(BASE64_STANDARD.encode(data));
    let before = Zeroizing::new(BASE64_STANDARD.encode(before));
    if let Some(stdin) = child.stdin.as_mut() {
        for part in [expected.as_bytes(), b"\n", before.as_bytes(), b"\n"] {
            stdin.write_all(part)?;
        }
    }
    read_timer_signal(child, TIMER_READY)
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

fn check_timer_commands(paste_cmd: &[String]) -> Result<()> {
    for cmd in [&paste_cmd[0][..], "base64", "tr", "sleep"] {
        if !which(cmd) {
            anyhow::bail!("Clipboard timer requires the {cmd} command");
        }
    }
    Ok(())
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
        let command = timer_command(
            &format!("tee {path}"),
            &format!("cat {path}"),
            1,
            "test sleep",
        );
        let mut timer = start_timer(command, data, before).unwrap();
        start_countdown(&mut timer).unwrap();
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
    fn ending_the_wait_finishes_restoration_before_returning() {
        let dir = tempfile::tempdir().unwrap();
        let clipboard = dir.path().join("clipboard");
        std::fs::write(&clipboard, b"password").unwrap();
        let path = clipboard.display().to_string();
        // The unique path keeps the signal away from any other timer.
        let name = format!("password store timer on display {path}");
        let command = timer_command(
            &format!("(sleep 1; tee {path})"),
            &format!("cat {path}"),
            30,
            &name,
        );
        let mut timer = start_timer(command, b"password", b"old").unwrap();
        let started = std::time::Instant::now();
        start_countdown(&mut timer).unwrap();
        stop_previous_timer(&name).unwrap();
        assert!(timer.wait().unwrap().success());
        assert!(started.elapsed().as_secs() < 20);
        assert_eq!(std::fs::read(&clipboard).unwrap(), b"old");
    }

    #[test]
    fn keeps_content_copied_before_the_timeout() {
        assert_eq!(run_timer(b"password", b"old", Some(b"new\n")), b"new\n");
    }

    #[test]
    fn clears_password_that_was_already_on_the_clipboard() {
        assert_eq!(run_timer(b"password", b"password", None), b"");
    }

    #[test]
    fn failed_clipboard_read_does_not_replace_current_content() {
        let dir = tempfile::tempdir().unwrap();
        let clipboard = dir.path().join("clipboard");
        std::fs::write(&clipboard, b"password").unwrap();
        let path = clipboard.display();
        let command = timer_command(&format!("tee {path}"), "false", 0, "test sleep");
        let mut timer = start_timer(command, b"password", b"old").unwrap();
        start_countdown(&mut timer).unwrap();
        assert!(timer.wait().unwrap().success());
        assert_eq!(std::fs::read(&clipboard).unwrap(), b"password");
    }

    #[test]
    fn countdown_waits_for_start_signal() {
        let dir = tempfile::tempdir().unwrap();
        let clipboard = dir.path().join("clipboard");
        std::fs::write(&clipboard, b"password").unwrap();
        let path = clipboard.display();
        let command = timer_command(
            &format!("tee {path}"),
            &format!("cat {path}"),
            0,
            "test sleep",
        );
        let mut timer = start_timer(command, b"password", b"old").unwrap();
        assert_eq!(std::fs::read(&clipboard).unwrap(), b"password");
        start_countdown(&mut timer).unwrap();
        assert!(timer.wait().unwrap().success());
        assert_eq!(std::fs::read(&clipboard).unwrap(), b"old");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn secrets_are_not_in_process_arguments() {
        let mut timer = start_timer(
            timer_command("cat", "true", 1, "test sleep"),
            b"s3cret-password",
            b"previous-clip",
        )
        .unwrap();
        start_countdown(&mut timer).unwrap();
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
        assert!(start_timer(Command::new("false"), b"password", b"old").is_err());
    }

    #[test]
    fn timer_ignores_bash_env() {
        let command = timer_command("cat", "true", 0, "test sleep");
        assert!(command
            .get_envs()
            .any(|(name, value)| name == "BASH_ENV" && value.is_none()));
    }

    #[test]
    fn timer_does_not_export_clipboard_values() {
        let dir = tempfile::tempdir().unwrap();
        let environment = dir.path().join("environment");
        let paste = format!("env > {}; printf password", environment.display());
        let mut command = timer_command("true", &paste, 0, "test sleep");
        command.env("expected", "inherited");
        command.env("before", "inherited");
        let mut timer = start_timer(command, b"password", b"old").unwrap();
        start_countdown(&mut timer).unwrap();
        assert!(timer.wait().unwrap().success());
        let environment = std::fs::read_to_string(environment).unwrap();
        assert!(!environment
            .lines()
            .any(|line| line.starts_with("expected=") || line.starts_with("before=")));
    }

    #[test]
    fn copy_waits_for_helper_after_write_failure() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("finished");
        let script = format!("exec 0<&-; sleep 0.1; printf done > {}", marker.display());
        let copy = ["bash", "-c", &script].map(String::from);
        assert!(copy_to_clipboard(&copy, &vec![b'x'; 1_000_000]).is_err());
        assert_eq!(std::fs::read(marker).unwrap(), b"done");
    }

    #[test]
    fn undo_restores_only_while_the_password_is_present() {
        let dir = tempfile::tempdir().unwrap();
        let clipboard = dir.path().join("clipboard");
        let path = clipboard.display().to_string();
        let copy = ["cp", "/dev/stdin", &path].map(String::from);
        let paste = ["cat", &path].map(String::from);

        std::fs::write(&clipboard, "password").unwrap();
        assert!(undo_copy(&copy, &paste, b"password", b"old").unwrap());
        assert_eq!(std::fs::read(&clipboard).unwrap(), b"old");

        std::fs::write(&clipboard, "new").unwrap();
        assert!(!undo_copy(&copy, &paste, b"password", b"old").unwrap());
        assert_eq!(std::fs::read(&clipboard).unwrap(), b"new");

        std::fs::write(&clipboard, "password").unwrap();
        assert!(undo_copy(&copy, &paste, b"password", b"password").unwrap());
        assert_eq!(std::fs::read(&clipboard).unwrap(), b"");

        std::fs::remove_file(&clipboard).unwrap();
        assert!(undo_copy(&copy, &paste, b"password", b"old").is_err());
    }
}
