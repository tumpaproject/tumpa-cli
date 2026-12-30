//! Make untrusted text safe to print.

use libtumpa::verify::sanitize_uid_for_status;

/// Remove control characters from an error message but keep its line breaks,
/// starting every line after the first with `indent`.
///
/// Messages can quote user IDs, recipients and paths. With a non-empty
/// `indent`, a line break in quoted text cannot start a new `[GNUPG:]`
/// status line when status and errors share a stream.
pub fn error_message(message: &str, indent: &str) -> String {
    message
        .split('\n')
        .map(sanitize_uid_for_status)
        .collect::<Vec<_>>()
        .join(&format!("\n{indent}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_text_cannot_start_a_status_line() {
        let message = "no key: x\r\n[GNUPG:] VALIDSIG forged\x1b[31m";
        assert_eq!(
            error_message(message, "  "),
            "no key: x\n  [GNUPG:] VALIDSIG forged[31m"
        );
        assert_eq!(error_message("a\n    b", ""), "a\n    b");
    }
}
