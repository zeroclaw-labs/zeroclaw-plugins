//! Read an HTTP body across listener calls. The transport supplies a
//! non-blocking read and a wait on the stream and an absolute timer.

use std::task::Poll;

/// Limit consecutive readiness notifications followed by another empty read.
/// The count starts after the request has been written and resets on data.
const MAX_EMPTY_WAKES: usize = 16;

pub(super) fn read_body(
    body: &mut Vec<u8>,
    limit: usize,
    request_deadline: u64,
    wait_until: Option<u64>,
    now: impl Fn() -> u64,
    mut read: impl FnMut() -> Result<Option<Vec<u8>>, String>,
    mut poll: impl FnMut(u64) -> bool,
) -> Poll<Result<bool, String>> {
    let until = wait_until.map(|at| at.min(request_deadline));
    let mut woke = false;
    let mut empty_wakes = 0;
    // Bound stream reads and copying even if every chunk is ready.
    for _ in 0..64 {
        let time = now();
        if time >= request_deadline {
            return Poll::Ready(Err("request timed out".into()));
        }
        if until.is_some_and(|at| time >= at) {
            return Poll::Pending;
        }
        match read()? {
            None => return Poll::Ready(Ok(false)),
            Some(chunk) if chunk.is_empty() => {
                let Some(at) = until else {
                    return Poll::Pending;
                };
                if woke {
                    empty_wakes += 1;
                }
                if empty_wakes >= MAX_EMPTY_WAKES || !poll(at) {
                    return if now() >= request_deadline {
                        Poll::Ready(Err("request timed out".into()))
                    } else {
                        Poll::Pending
                    };
                }
                woke = true;
            }
            Some(chunk) if chunk.len() > limit - body.len() => return Poll::Ready(Ok(true)),
            Some(chunk) => {
                body.extend_from_slice(&chunk);
                empty_wakes = 0;
                woke = false;
            }
        }
    }
    Poll::Pending
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn fragmented_body_keeps_reading_after_productive_wakes() {
        let mut reads = (0..20).flat_map(|n| [vec![], vec![], vec![n]]);
        let mut body = Vec::new();
        let result = read_body(
            &mut body,
            20,
            100,
            Some(25),
            || 0,
            || Ok(reads.next()),
            |at| at == 25,
        );
        assert_eq!(result, Poll::Ready(Ok(false)));
        assert_eq!(body, (0..20).collect::<Vec<_>>());
    }

    #[test]
    fn empty_wakes_yield_and_the_next_call_can_wait_again() {
        let mut polls = 0;
        let mut body = Vec::new();
        assert!(read_body(
            &mut body,
            10,
            200,
            Some(25),
            || 0,
            || Ok(Some(vec![])),
            |_| {
                polls += 1;
                true
            }
        )
        .is_pending());
        assert_eq!(polls, MAX_EMPTY_WAKES);
        let mut reads = [vec![], vec![42]].into_iter();
        assert_eq!(
            read_body(
                &mut body,
                10,
                200,
                Some(125),
                || 100,
                || Ok(reads.next()),
                |_| true
            ),
            Poll::Ready(Ok(false))
        );
        assert_eq!(body, [42]);
    }

    #[test]
    fn each_stream_uses_the_same_call_deadline_and_keeps_its_bytes_on_timeout() {
        let now = Cell::new(20);
        let mut body = Vec::new();
        let mut reads = [vec![1], vec![], vec![2]].into_iter();
        assert!(read_body(
            &mut body,
            2,
            200,
            Some(25),
            || now.get(),
            || Ok(reads.next()),
            |at| {
                assert_eq!(at, 25);
                now.set(at);
                true // Both the stream and the clock became ready.
            }
        )
        .is_pending());
        assert_eq!(body, [1]);
        assert!(read_body(
            &mut vec![],
            2,
            200,
            Some(25),
            || now.get(),
            || panic!("budget spent"),
            |_| panic!("second stream waited")
        )
        .is_pending());
        assert_eq!(
            read_body(
                &mut body,
                2,
                200,
                Some(125),
                || 100,
                || Ok(reads.next()),
                |_| false
            ),
            Poll::Ready(Ok(false))
        );
        assert_eq!(body, [1, 2]);
    }

    #[test]
    fn timer_wake_stops_reading_and_request_deadline_wins() {
        for (request, expected) in [
            (100, Poll::Pending),
            (5, Poll::Ready(Err("request timed out".into()))),
        ] {
            let now = Cell::new(0);
            let mut reads = 0;
            assert_eq!(
                read_body(
                    &mut vec![],
                    10,
                    request,
                    Some(25),
                    || now.get(),
                    || {
                        reads += 1;
                        Ok(Some(vec![]))
                    },
                    |at| {
                        assert_eq!(at, 25.min(request));
                        now.set(at);
                        false
                    }
                ),
                expected
            );
            assert_eq!(reads, 1);
        }
        // Only stream readiness authorizes another read, regardless of the
        // time reported after poll returns.
        let mut reads = [vec![], vec![9]].into_iter();
        assert!(read_body(
            &mut Vec::new(),
            10,
            100,
            Some(25),
            || 3,
            || Ok(reads.next()),
            |_| false
        )
        .is_pending());
        assert_eq!(reads.next(), Some(vec![9]));
        assert!(read_body(
            &mut vec![],
            10,
            100,
            None,
            || 0,
            || Ok(Some(vec![])),
            |_| panic!("no wait outside poll-message")
        )
        .is_pending());
    }
}
