//! Shows and reads times in the server's time zone (`server.timezone`).
//!
//! Everything DB2WORM stores stays in UTC; schedules have their own clock in `schedule_clock`.

use chrono::{DateTime, LocalResult, NaiveDateTime, SecondsFormat, TimeZone, Utc};
use chrono_tz::Tz;
use db2worm_core::Locale;

/// Looks up an IANA time zone name such as `Europe/Berlin`; an empty name means UTC.
#[must_use]
pub fn parse_time_zone(name: &str) -> Option<Tz> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Some(Tz::UTC);
    }
    Tz::from_str_insensitive(trimmed).ok()
}

/// Time zone of the operating system, or UTC when it is unknown.
#[must_use]
pub fn system_time_zone_name() -> String {
    iana_time_zone::get_timezone()
        .ok()
        .and_then(|name| parse_time_zone(&name))
        .map_or_else(|| "UTC".to_string(), |tz| tz.name().to_string())
}

/// Shows and reads times in the server's time zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayClock {
    tz: Tz,
    locale: Locale,
}

/// Why a time typed by a user cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalTimeError {
    Unreadable,
    /// The spring change skips this time.
    Skipped,
    /// The autumn change repeats this time.
    Repeated,
}

impl DisplayClock {
    #[must_use]
    pub const fn new(tz: Tz, locale: Locale) -> Self {
        Self { tz, locale }
    }

    /// Clock for a configured zone name; an unknown name counts as UTC.
    #[must_use]
    pub fn for_zone(name: &str, locale: Locale) -> Self {
        Self::new(parse_time_zone(name).unwrap_or(Tz::UTC), locale)
    }

    #[must_use]
    pub fn zone_name(&self) -> &'static str {
        self.tz.name()
    }

    /// `2026-12-20 02:05 MEZ`
    #[must_use]
    pub fn minute(&self, utc: DateTime<Utc>) -> String {
        self.format(utc, "%Y-%m-%d %H:%M %Z")
    }

    /// `2026-12-20 02:05:07 MEZ`
    #[must_use]
    pub fn second(&self, utc: DateTime<Utc>) -> String {
        self.format(utc, "%Y-%m-%d %H:%M:%S %Z")
    }

    /// `2026-12-20`
    #[must_use]
    pub fn day(&self, utc: DateTime<Utc>) -> String {
        self.format(utc, "%Y-%m-%d")
    }

    /// Formats with a `chrono` pattern; `%Z` becomes the zone's short name in the UI language.
    #[must_use]
    pub fn format(&self, utc: DateTime<Utc>, pattern: &str) -> String {
        let local = utc.with_timezone(&self.tz);
        if self.locale == Locale::De && pattern.contains("%Z") {
            let zone = match local.format("%Z").to_string().as_str() {
                "CET" => "MEZ".to_string(),
                "CEST" => "MESZ".to_string(),
                other => other.to_string(),
            };
            return local.format(&pattern.replace("%Z", &zone)).to_string();
        }
        local.format(pattern).to_string()
    }

    /// Value for `<input type="datetime-local">`, which holds milliseconds at most. Empty for a
    /// time in the repeated autumn hour, because that input cannot tell the two passes apart.
    #[must_use]
    pub fn picker_value(&self, utc: DateTime<Utc>) -> String {
        let pattern = if utc.timestamp_subsec_millis() == 0 {
            "%Y-%m-%dT%H:%M:%S"
        } else {
            "%Y-%m-%dT%H:%M:%S%.3f"
        };
        let value = self.format(utc, pattern);
        if self.parse(&value).is_ok() {
            value
        } else {
            String::new()
        }
    }

    /// Value for an input that must keep `utc`: the picker format, or the exact text where the
    /// picker cannot hold the time. [`is_picker_value`] tells which `type` the input needs.
    #[must_use]
    pub fn input_value(&self, utc: DateTime<Utc>) -> String {
        let value = self.picker_value(utc);
        if self.parse(&value) == Ok(utc) {
            value
        } else {
            self.text_value(utc)
        }
    }

    /// Exact text that [`Self::parse`] reads back as the same moment.
    #[must_use]
    pub fn text_value(&self, utc: DateTime<Utc>) -> String {
        let value = self.format(utc, "%Y-%m-%d %H:%M:%S%.f");
        if self.parse(&value) == Ok(utc) {
            value
        } else {
            utc.with_timezone(&self.tz)
                .to_rfc3339_opts(SecondsFormat::AutoSi, true)
        }
    }

    /// Reads a time typed by a user. A time with a zone (`…Z`, `…+01:00`) is taken as it is, any
    /// other (`2026-12-20 14:30`, `20.12.2026 14:30`) is server time.
    pub fn parse(&self, raw: &str) -> Result<DateTime<Utc>, LocalTimeError> {
        let trimmed = raw.trim();
        if let Ok(t) = DateTime::parse_from_rfc3339(trimmed) {
            return Ok(t.with_timezone(&Utc));
        }
        let naive = [
            "%Y-%m-%dT%H:%M:%S%.f",
            "%Y-%m-%dT%H:%M",
            "%Y-%m-%d %H:%M:%S%.f",
            "%Y-%m-%d %H:%M",
            "%d.%m.%Y %H:%M:%S",
            "%d.%m.%Y %H:%M",
        ]
        .iter()
        .find_map(|pattern| NaiveDateTime::parse_from_str(trimmed, pattern).ok())
        .ok_or(LocalTimeError::Unreadable)?;
        match self.tz.from_local_datetime(&naive) {
            LocalResult::Single(t) => Ok(t.with_timezone(&Utc)),
            LocalResult::Ambiguous(..) => Err(LocalTimeError::Repeated),
            LocalResult::None => Err(LocalTimeError::Skipped),
        }
    }

    /// Problem and next step for a rejected time.
    #[must_use]
    pub fn explain(&self, raw: &str, err: LocalTimeError) -> String {
        let zone = self.zone_name();
        match (self.locale, err) {
            (Locale::De, LocalTimeError::Unreadable) => format!(
                "Zeitpunkt '{raw}' ist nicht lesbar. Bitte im Format 2026-12-20 14:30 angeben (Zeitzone {zone})."
            ),
            (Locale::En, LocalTimeError::Unreadable) => format!(
                "Cannot read the time '{raw}'. Enter it like 2026-12-20 14:30 (time zone {zone})."
            ),
            (Locale::De, LocalTimeError::Skipped) => format!(
                "Zeitpunkt '{raw}' gibt es in {zone} nicht, weil die Uhr bei der Umstellung auf Sommerzeit vorspringt. Bitte eine Stunde früher oder später wählen."
            ),
            (Locale::En, LocalTimeError::Skipped) => format!(
                "The time '{raw}' does not exist in {zone}, because clocks move forward for daylight saving. Pick a time one hour earlier or later."
            ),
            (Locale::De, LocalTimeError::Repeated) => format!(
                "Zeitpunkt '{raw}' gibt es in {zone} zweimal, weil die Uhr am Ende der Sommerzeit zurückgestellt wird. Bitte mit Abstand zu UTC angeben, z. B. 2026-10-25T02:30:00+02:00 (Sommerzeit) oder 2026-10-25T02:30:00+01:00 (Winterzeit)."
            ),
            (Locale::En, LocalTimeError::Repeated) => format!(
                "The time '{raw}' occurs twice in {zone}, because clocks move back at the end of daylight saving. Enter it with its UTC offset, e.g. 2026-10-25T02:30:00+02:00 (summer time) or 2026-10-25T02:30:00+01:00 (winter time)."
            ),
        }
    }
}

/// Whether `<input type="datetime-local">` accepts `value`.
#[must_use]
pub fn is_picker_value(value: &str) -> bool {
    value.is_empty()
        || (value.len() <= "2026-12-20T14:30:00.250".len()
            && NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f").is_ok())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn utc(raw: &str) -> DateTime<Utc> {
        raw.parse().unwrap()
    }

    #[test]
    fn times_are_shown_in_the_server_zone_and_language() {
        let de = DisplayClock::new(Tz::Europe__Berlin, Locale::De);
        let en = DisplayClock::new(Tz::Europe__Berlin, Locale::En);
        let t = utc("2026-12-20T01:05:07Z");
        assert_eq!(de.minute(t), "2026-12-20 02:05 MEZ");
        assert_eq!(en.second(t), "2026-12-20 02:05:07 CET");
        assert_eq!(
            de.minute(utc("2026-07-20T22:30:00Z")),
            "2026-07-21 00:30 MESZ"
        );
        assert_eq!(de.day(utc("2026-07-20T22:30:00Z")), "2026-07-21");
        let utc_clock = DisplayClock::new(Tz::UTC, Locale::De);
        assert_eq!(utc_clock.minute(t), "2026-12-20 01:05 UTC");
        assert_eq!(de.zone_name(), "Europe/Berlin");
    }

    #[test]
    fn typed_times_are_server_time_unless_they_name_a_zone() {
        let clock = DisplayClock::new(Tz::Europe__Berlin, Locale::De);
        let expected = Ok(utc("2026-12-20T13:30:00Z"));
        for raw in [
            "2026-12-20T14:30",
            "2026-12-20 14:30",
            " 2026-12-20 14:30:00 ",
            "20.12.2026 14:30",
            "2026-12-20T13:30:00Z",
            "2026-12-20T14:30:00+01:00",
        ] {
            assert_eq!(clock.parse(raw), expected, "{raw}");
        }
        assert_eq!(clock.parse("gestern"), Err(LocalTimeError::Unreadable));
        assert_eq!(
            clock.parse("2026-03-29 02:30"),
            Err(LocalTimeError::Skipped)
        );
        assert_eq!(
            clock.parse("2026-10-25 02:30"),
            Err(LocalTimeError::Repeated)
        );
    }

    #[test]
    fn text_values_read_back_as_the_same_moment() {
        let clock = DisplayClock::new(Tz::Europe__Berlin, Locale::En);
        for raw in [
            "2026-12-20T13:30:00Z",
            "2026-03-28T00:30:00.123456789Z",
            "2026-10-25T00:30:00Z",
            "2026-10-25T01:30:00Z",
        ] {
            let t = utc(raw);
            assert_eq!(clock.parse(&clock.text_value(t)), Ok(t), "{raw}");
        }
    }

    #[test]
    fn picker_values_are_plain_local_times() {
        let clock = DisplayClock::new(Tz::Europe__Berlin, Locale::En);
        for (raw, value) in [
            ("2026-12-20T13:30:00Z", "2026-12-20T14:30:00"),
            ("2026-12-20T13:30:00.250Z", "2026-12-20T14:30:00.250"),
            ("2026-10-25T00:30:00Z", ""),
        ] {
            assert_eq!(clock.picker_value(utc(raw)), value);
        }
    }

    #[test]
    fn input_values_never_lose_a_time() {
        let clock = DisplayClock::new(Tz::Europe__Berlin, Locale::En);
        for (raw, picker) in [
            ("2026-12-20T13:30:00Z", true),
            ("2026-10-25T00:30:00Z", false),
            ("2026-10-25T01:30:00Z", false),
            ("2026-12-20T13:30:00.123456Z", false),
        ] {
            let value = clock.input_value(utc(raw));
            assert_eq!(clock.parse(&value), Ok(utc(raw)));
            assert_eq!(is_picker_value(&value), picker, "{value}");
        }
        assert!(is_picker_value(""));
    }

    #[test]
    fn every_rejected_time_names_the_zone_and_a_next_step() {
        for locale in [Locale::De, Locale::En] {
            let clock = DisplayClock::new(Tz::Europe__Berlin, locale);
            for err in [
                LocalTimeError::Unreadable,
                LocalTimeError::Skipped,
                LocalTimeError::Repeated,
            ] {
                let text = clock.explain("x", err);
                assert!(text.contains("'x'") && text.contains("Europe/Berlin"));
            }
        }
    }

    #[test]
    fn zone_names_are_checked() {
        assert_eq!(parse_time_zone(""), Some(Tz::UTC));
        assert_eq!(parse_time_zone(" europe/berlin "), Some(Tz::Europe__Berlin));
        assert_eq!(parse_time_zone("Mars/Base"), None);
        assert!(parse_time_zone(&system_time_zone_name()).is_some());
    }
}
