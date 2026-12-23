//! Writes the backup file for `.github/scripts/record_lzlab_reference.sh`.

fn main() -> std::io::Result<()> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or_else(|| std::io::Error::other("usage: reference_backup <file>"))?;
    std::fs::write(path, db2worm_archiver::lzlab_reference::reference_backup())
}
