use std::io::Write;
use std::process::{Child, Command, Stdio};

use anyhow::{Context, Result};
use base64::prelude::{Engine as _, BASE64_STANDARD};
use zeroize::Zeroizing;

use super::config;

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
    let before = get_clipboard(&paste_cmd);

    // Copy data to clipboard
    let mut child = Command::new(&copy_cmd[0])
        .args(&copy_cmd[1..])
        .stdin(Stdio::piped())
        .spawn()
        .context("Could not copy data to the clipboard")?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(data.as_bytes())?;
    }
    let status = child.wait()?;
    if !status.success() {
        anyhow::bail!("Error: Could not copy data to the clipboard");
    }

    // The timer keeps running after tpass exits.
    start_clear_timer(
        &copy_cmd.join(" "),
        &paste_cmd.join(" "),
        clip_time,
        data.as_bytes(),
        &before,
    )
    .context("Copied to the clipboard, but could not start the timer that clears it")?;

    println!(
        "Copied {} to clipboard. Will clear in {} seconds.",
        display_name, clip_time
    );

    Ok(())
}

/// Start the background process that restores the clipboard after the timeout.
///
/// Other local users can read process arguments, so the password and the
/// previous clipboard content go through stdin and never into the script:
/// the base64 password is on the first line, the base64 previous content
/// follows. Inside the script only shell builtins receive them as arguments.
fn start_clear_timer(
    copy_cmd: &str,
    paste_cmd: &str,
    clip_time: u64,
    data: &[u8],
    before: &[u8],
) -> Result<Child> {
    let script = format!(
        r#"
        IFS= read -r expected
        before="$(cat)"
        sleep {clip_time}
        now="$({paste_cmd} 2>/dev/null | base64 | tr -d '\n')"
        if [ "$now" != "$expected" ]; then
            before="$now"
        fi
        printf '%s\n' "$before" | base64 -d | {copy_cmd}
        qdbus org.kde.klipper /klipper org.kde.klipper.klipper.clearClipboardHistory 2>/dev/null || true
        "#
    );

    let mut child = Command::new("bash")
        .args(["-c", &script])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    let expected = Zeroizing::new(BASE64_STANDARD.encode(data));
    let before = Zeroizing::new(BASE64_STANDARD.encode(before));
    // Dropping stdin at the end of this block lets the script continue.
    if let Some(mut stdin) = child.stdin.take() {
        for part in [expected.as_bytes(), b"\n", before.as_bytes()] {
            stdin.write_all(part)?;
        }
    }
    Ok(child)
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

/// Current clipboard content, or nothing if it cannot be read.
fn get_clipboard(paste_cmd: &[String]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(
        Command::new(&paste_cmd[0])
            .args(&paste_cmd[1..])
            .output()
            .map(|output| output.stdout)
            .unwrap_or_default(),
    )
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
        let mut timer = start_clear_timer(
            &format!("tee {path}"),
            &format!("cat {path}"),
            1,
            data,
            before,
        )
        .unwrap();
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
        let mut timer =
            start_clear_timer("cat", "true", 1, b"s3cret-password", b"previous-clip").unwrap();
        let cmdline = std::fs::read(format!("/proc/{}/cmdline", timer.id())).unwrap();
        timer.wait().unwrap();
        let cmdline = String::from_utf8_lossy(&cmdline);
        assert!(cmdline.contains("sleep 1"), "{cmdline}");
        for secret in ["s3cret-password", "previous-clip"] {
            assert!(!cmdline.contains(secret));
            assert!(!cmdline.contains(&BASE64_STANDARD.encode(secret)));
        }
    }
}
