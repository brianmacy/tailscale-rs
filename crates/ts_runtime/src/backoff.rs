//! Delays between attempts to reconnect.

use std::time::Duration;

const FIRST: Duration = Duration::from_secs(1);
const LONGEST: Duration = Duration::from_secs(30);

/// Doubles the delay after each failure, up to a limit. Each is up to a half longer, by chance, so that nodes that
/// lost the same server do not all come back at once.
pub struct Backoff {
    next: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self { next: FIRST }
    }
}

impl Backoff {
    /// Wait before trying again. `worked_for` is how long the last connection lasted: one that
    /// lasted starts over with a short delay.
    pub async fn wait(&mut self, worked_for: Duration) {
        tokio::time::sleep(self.next_delay(worked_for)).await;
    }

    /// The delay before the next attempt, see [`Self::wait`].
    pub fn next_delay(&mut self, worked_for: Duration) -> Duration {
        if worked_for > LONGEST {
            *self = Self::default();
        }

        let delay = self.next;
        self.next = (delay * 2).min(LONGEST);
        delay.mul_f64(rand::random_range(1.0..1.5))
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn delays_grow_and_start_over() {
        let mut backoff = Backoff::default();
        let mut delays = |worked_for, n| -> Vec<_> {
            (0..n)
                .map(|_| {
                    let delay = backoff.next_delay(Duration::from_secs(worked_for));
                    let expected = delay.as_secs_f64() / 1.5;
                    let steps = [1_u32, 2, 4, 8, 16, 30];
                    let step = steps.into_iter().find(|&step| f64::from(step) > expected);
                    let step = step.unwrap();
                    assert!(delay >= Duration::from_secs(step.into()), "{delay:?}");
                    step
                })
                .collect()
        };

        assert_eq!(delays(0, 7), [1, 2, 4, 8, 16, 30, 30]);
        assert_eq!(delays(60, 1), [1]);
        assert_eq!(delays(0, 1), [2]);
    }
}
