//! Reads the PostgreSQL `system_identifier` from files the archiver can access, so `archive-wal`
//! can tell clusters apart without a database connection.

use std::fs::File;
use std::io::Read as _;
use std::path::Path;

/// `XLP_LONG_HEADER`: set on the first page of every WAL segment.
const XLP_LONG_HEADER: u16 = 0x0002;
/// Bytes of `XLogLongPageHeaderData` up to and including `xlp_seg_size`.
const LONG_HEADER_PREFIX: usize = 36;

/// Reads `xlp_sysid` from the long page header that starts every WAL segment (`.partial` segments
/// included). Returns `None` when the file is unreadable or is no plausible WAL segment.
#[must_use]
pub fn read_wal_system_identifier(wal_path: &Path) -> Option<u64> {
    parse_wal_long_header(&read_prefix::<LONG_HEADER_PREFIX>(wal_path)?)
}

/// Reads the identifier from `global/pg_control` of the data directory that contains `wal_path`
/// (`archive_command` passes `%p`, i.e. `<PGDATA>/pg_wal/<file>`).
#[must_use]
pub fn read_control_file_system_identifier(wal_path: &Path) -> Option<u64> {
    let data_dir = wal_path.parent()?.parent()?;
    let raw = read_prefix::<8>(&data_dir.join("global").join("pg_control"))?;
    Some(u64::from_le_bytes(raw)).filter(|id| *id != 0)
}

fn read_prefix<const N: usize>(path: &Path) -> Option<[u8; N]> {
    let mut buf = [0u8; N];
    File::open(path).ok()?.read_exact(&mut buf).ok()?;
    Some(buf)
}

/// Header layout (little-endian, all platforms DB2WORM supports): magic u16, info u16, timeline u32,
/// page address u64, remaining length u32, 4 bytes padding, system identifier u64, segment size u32.
fn parse_wal_long_header(raw: &[u8; LONG_HEADER_PREFIX]) -> Option<u64> {
    let info = u16::from_le_bytes([raw[2], raw[3]]);
    let system_identifier = u64::from_le_bytes([
        raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
    ]);
    let segment_size = u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]);
    let plausible = info & XLP_LONG_HEADER != 0
        && segment_size.is_power_of_two()
        && segment_size >= 1024 * 1024
        && system_identifier != 0;
    plausible.then_some(system_identifier)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn header(info: u16, system_identifier: u64, segment_size: u32) -> [u8; LONG_HEADER_PREFIX] {
        let mut raw = [0u8; LONG_HEADER_PREFIX];
        raw[2..4].copy_from_slice(&info.to_le_bytes());
        raw[24..32].copy_from_slice(&system_identifier.to_le_bytes());
        raw[32..36].copy_from_slice(&segment_size.to_le_bytes());
        raw
    }

    #[test]
    fn parses_only_plausible_long_headers() {
        let id = 7_312_345_678_901_234_567;
        assert_eq!(
            parse_wal_long_header(&header(0x0003, id, 16 << 20)),
            Some(id)
        );
        assert_eq!(
            parse_wal_long_header(&header(0x0002, id, 1 << 20)),
            Some(id)
        );
        assert_eq!(parse_wal_long_header(&header(0x0005, id, 16 << 20)), None);
        assert_eq!(parse_wal_long_header(&header(0x0002, 0, 16 << 20)), None);
        assert_eq!(parse_wal_long_header(&header(0x0002, id, 1 << 19)), None);
        assert_eq!(parse_wal_long_header(&header(0x0002, id, 3 << 20)), None);
    }

    #[test]
    fn reads_segment_and_control_file_of_a_data_directory() {
        let pgdata = tempfile::tempdir().unwrap();
        let wal_dir = pgdata.path().join("pg_wal");
        std::fs::create_dir_all(&wal_dir).unwrap();
        std::fs::create_dir_all(pgdata.path().join("global")).unwrap();
        let wal = wal_dir.join("000000010000000000000001");
        assert_eq!(read_wal_system_identifier(&wal), None);
        assert_eq!(read_control_file_system_identifier(&wal), None);

        std::fs::write(&wal, header(0x0002, 42, 16 << 20)).unwrap();
        assert_eq!(read_wal_system_identifier(&wal), Some(42));
        std::fs::write(&wal, b"too short").unwrap();
        assert_eq!(read_wal_system_identifier(&wal), None);

        let control = pgdata.path().join("global").join("pg_control");
        std::fs::write(&control, 43u64.to_le_bytes()).unwrap();
        assert_eq!(read_control_file_system_identifier(&wal), Some(43));
        std::fs::write(&control, 0u64.to_le_bytes()).unwrap();
        assert_eq!(read_control_file_system_identifier(&wal), None);
    }
}
