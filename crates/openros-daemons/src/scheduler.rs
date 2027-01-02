//! Precision `/system scheduler` interval parser and async `tokio` job runner.
//!
//! Mirrors OpenROS `openros_scheduler.py`:
//! - Parses RouterOS intervals (`1w2d3h4m5s`, `00:30:00`, `0s`) up to 10 years.
//! - Computes drift-free next occurrence timestamps (`next_occurrence`).
//! - Never invokes a shell; dispatches scheduled events to an async callback.

use std::time::Duration;

/// Maximum allowed RouterOS scheduler interval (10 years in seconds).
pub const MAX_INTERVAL_SECS: u64 = 315_360_000;

/// Split the first segment of a canonical RouterOS clock duration into whole
/// weeks/days plus the trailing hours: `1w2d03` -> `(9 days in seconds, 3)`,
/// plain `03` -> `(0, 3)`. Returns `None` for anything else.
pub(crate) fn parse_clock_prefix(first: &str) -> Option<(u64, u64)> {
    let mut prefix = 0u64;
    let mut cur = 0u64;
    let mut had_digit = false;
    for ch in first.chars() {
        if let Some(d) = ch.to_digit(10) {
            cur = cur.saturating_mul(10).saturating_add(u64::from(d));
            had_digit = true;
        } else if had_digit {
            let mult = match ch {
                'w' | 'W' => 604_800,
                'd' | 'D' => 86_400,
                _ => return None,
            };
            prefix = prefix.saturating_add(cur.saturating_mul(mult));
            cur = 0;
            had_digit = false;
        } else {
            return None;
        }
    }
    had_digit.then_some((prefix, cur))
}

/// Parse a RouterOS scheduler interval (`1w2d3h4m5s`, `HH:MM:SS`, or `0s`) into seconds.
pub fn parse_interval_secs(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("scheduler interval cannot be empty".into());
    }
    // Check HH:MM:SS format
    let colon_parts: Vec<&str> = s.split(':').collect();
    if colon_parts.len() == 3 {
        // Canonical RouterOS form prefixes whole weeks/days to the clock
        // part, e.g. `1w2d03:04:05`.
        let (prefix, h) = parse_clock_prefix(colon_parts[0])
            .ok_or_else(|| format!("invalid interval hours in '{raw}'"))?;
        let m: u64 = colon_parts[1]
            .parse()
            .map_err(|_| format!("invalid interval minutes in '{raw}'"))?;
        let sec: u64 = colon_parts[2]
            .parse()
            .map_err(|_| format!("invalid interval seconds in '{raw}'"))?;
        if m >= 60 || sec >= 60 {
            return Err(format!("invalid clock interval '{raw}'"));
        }
        let total = prefix.saturating_add(h.saturating_mul(3600) + m * 60 + sec);
        if total > MAX_INTERVAL_SECS {
            return Err("interval exceeds ten years".into());
        }
        return Ok(total);
    }

    if let Ok(plain) = s.parse::<u64>() {
        if plain > MAX_INTERVAL_SECS {
            return Err("interval exceeds ten years".into());
        }
        return Ok(plain);
    }

    let mut total = 0u64;
    let mut num = 0u64;
    let mut has_digit = false;
    for ch in s.chars() {
        if let Some(d) = ch.to_digit(10) {
            num = num.saturating_mul(10).saturating_add(u64::from(d));
            has_digit = true;
        } else {
            if !has_digit {
                return Err(format!("invalid interval '{raw}'"));
            }
            let mult = match ch {
                'w' => 604_800,
                'd' => 86_400,
                'h' => 3_600,
                'm' => 60,
                's' => 1,
                _ => return Err(format!("invalid interval unit '{ch}' in '{raw}'")),
            };
            total = total.saturating_add(num.saturating_mul(mult));
            num = 0;
            has_digit = false;
        }
    }
    if has_digit {
        total = total.saturating_add(num);
    }
    if total > MAX_INTERVAL_SECS {
        return Err("interval exceeds ten years".into());
    }
    Ok(total)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledJob {
    pub name: String,
    pub on_event: String,
    pub interval_secs: u64,
    pub start_epoch_secs: u64,
    pub startup: bool,
    pub disabled: bool,
    pub run_count: u64,
}

impl ScheduledJob {
    /// Compute the next execution epoch timestamp at or after `now_secs` without drifting.
    pub fn next_occurrence(
        &self,
        now_secs: u64,
        boot_secs: u64,
        is_startup_tick: bool,
    ) -> Option<u64> {
        if self.disabled {
            return None;
        }
        if self.startup {
            if self.interval_secs == 0 {
                return if is_startup_tick {
                    Some(boot_secs.saturating_add(3))
                } else {
                    None
                };
            }
            let base = boot_secs.saturating_add(self.interval_secs);
            if base >= now_secs {
                return Some(base);
            }
            let delta = now_secs - base;
            let steps = delta.div_ceil(self.interval_secs);
            return Some(base + steps * self.interval_secs);
        }

        let base = self.start_epoch_secs;
        if base >= now_secs {
            return Some(base);
        }
        if self.interval_secs == 0 {
            return None;
        }
        let delta = now_secs - base;
        let steps = delta.div_ceil(self.interval_secs);
        Some(base + steps * self.interval_secs)
    }
}

/// Run a single scheduled job asynchronously for `max_runs` iterations (or forever if `None`).
pub async fn run_job_loop<F>(
    mut job: ScheduledJob,
    interval: Duration,
    max_runs: Option<u64>,
    mut on_trigger: F,
) -> ScheduledJob
where
    F: FnMut(&ScheduledJob),
{
    if job.disabled {
        return job;
    }
    let mut ticker = tokio::time::interval(interval);
    loop {
        ticker.tick().await;
        job.run_count += 1;
        on_trigger(&job);
        if let Some(limit) = max_runs
            && job.run_count >= limit
        {
            break;
        }
    }
    job
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_routeros_intervals() {
        assert_eq!(parse_interval_secs("0s").unwrap(), 0);
        assert_eq!(parse_interval_secs("1h30m").unwrap(), 5400);
        assert_eq!(parse_interval_secs("1w2d").unwrap(), 604_800 + 2 * 86_400);
        assert_eq!(parse_interval_secs("00:30:15").unwrap(), 1815);
        assert_eq!(parse_interval_secs("1d02:00:00").unwrap(), 93_600);
        assert_eq!(parse_interval_secs("1w2d03:04:05").unwrap(), 788_645);
        assert!(parse_interval_secs("1x02:00:00").is_err());
        assert!(parse_interval_secs("1d02:75:00").is_err());
        assert!(parse_interval_secs("00:75:00").is_err());
        assert!(parse_interval_secs("bad").is_err());
    }

    #[test]
    fn next_occurrence_skips_missed_intervals_without_drift() {
        let job = ScheduledJob {
            name: "daily".into(),
            on_event: "backup".into(),
            interval_secs: 60,
            start_epoch_secs: 1000,
            startup: false,
            disabled: false,
            run_count: 0,
        };
        assert_eq!(job.next_occurrence(1000, 900, false), Some(1000));
        assert_eq!(job.next_occurrence(1001, 900, false), Some(1060));
        assert_eq!(job.next_occurrence(1120, 900, false), Some(1120));
        assert_eq!(job.next_occurrence(1121, 900, false), Some(1180));
    }

    #[test]
    fn async_job_runner_executes_exact_count() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let job = ScheduledJob {
                name: "heartbeat".into(),
                on_event: "/system identity print".into(),
                interval_secs: 1,
                start_epoch_secs: 0,
                startup: true,
                disabled: false,
                run_count: 0,
            };
            let mut fired = Vec::new();
            let finished = run_job_loop(job, Duration::from_millis(2), Some(3), |j| {
                fired.push(j.run_count);
            })
            .await;
            assert_eq!(finished.run_count, 3);
            assert_eq!(fired, vec![1, 2, 3]);
        });
    }
}
