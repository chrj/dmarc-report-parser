mod html_fmt;
mod markdown_fmt;
mod terminal_fmt;

pub use html_fmt::render as html;
pub use html_fmt::render_aggregate as html_aggregate;
pub use markdown_fmt::render as markdown;
pub use markdown_fmt::render_aggregate as markdown_aggregate;
pub use terminal_fmt::render as terminal;
pub use terminal_fmt::render_aggregate as terminal_aggregate;

use dmarc_report_parser::{Aggregate, AlignmentMode, DkimResult, DmarcResult, SpfResult};

/// Single-pass summary metrics for an aggregate: (record_count, total_messages,
/// fully-passing message count).
pub(crate) fn aggregate_summary(agg: &Aggregate) -> (usize, u64, u64) {
    let mut record_count: usize = 0;
    let mut total_messages: u64 = 0;
    let mut pass_count: u64 = 0;
    for (_, rec) in agg.records() {
        record_count += 1;
        total_messages += rec.row.count;
        if dmarc_pass(rec.row.policy_evaluated.dkim) && dmarc_pass(rec.row.policy_evaluated.spf) {
            pass_count += rec.row.count;
        }
    }
    (record_count, total_messages, pass_count)
}

/// Format a unix timestamp as a human-readable UTC datetime string.
pub(crate) fn format_timestamp(ts: i64) -> String {
    jiff::Timestamp::from_second(ts)
        .map(|t| t.strftime("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|_| ts.to_string())
}

/// Human label for alignment mode.
pub(crate) fn alignment_label(mode: &Option<AlignmentMode>) -> &'static str {
    match mode {
        Some(AlignmentMode::Relaxed) => "relaxed",
        Some(AlignmentMode::Strict) => "strict",
        None => "relaxed (default)",
    }
}

/// Whether a DmarcResult is passing.
pub(crate) fn dmarc_pass(r: DmarcResult) -> bool {
    r == DmarcResult::Pass
}

/// Whether a DkimResult is passing.
pub(crate) fn dkim_pass(r: DkimResult) -> bool {
    r == DkimResult::Pass
}

/// Whether an SpfResult is passing.
pub(crate) fn spf_pass(result: SpfResult) -> bool {
    result == SpfResult::Pass
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_timestamp_formats_as_utc() {
        let cases = [
            ("epoch", 0, "1970-01-01 00:00:00 UTC"),
            ("sample report begin", 1377993600, "2013-09-01 00:00:00 UTC"),
            ("leap day 2000", 951782400, "2000-02-29 00:00:00 UTC"),
            ("leap day 2024", 1709164800, "2024-02-29 00:00:00 UTC"),
            ("last second of 1999", 946684799, "1999-12-31 23:59:59 UTC"),
            ("before the epoch", -1, "1969-12-31 23:59:59 UTC"),
            ("out of range", i64::MAX, "9223372036854775807"),
        ];

        for (name, ts, want) in cases {
            assert_eq!(format_timestamp(ts), want, "case: {name}");
        }
    }
}
