//! Helpers shared by the tests that run LZLab.
#![allow(clippy::unwrap_used)]

use std::path::Path;

/// Writes a shell script and makes it executable. Another process writes the file: if this one did,
/// a program that a parallel test starts at that moment could inherit the open file, and running
/// the script would fail with "Text file busy".
pub fn write_script(path: &Path, text: &str) {
    let status = std::process::Command::new("sh")
        .args(["-c", r#"printf %s "$1" > "$0" && chmod 755 "$0""#])
        .arg(path)
        .arg(text)
        .status()
        .unwrap();
    assert!(status.success(), "{status}");
}
