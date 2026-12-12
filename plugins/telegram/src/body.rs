//! Read an HTTP body across listener calls. The transport supplies a
//! non-blocking read and a wait on the stream and an absolute timer.

use std::task::Poll;

/// Limit consecutive readiness notifications followed by another empty read.
/// The count starts after the request has been written and resets on data.
const MAX_EMPTY_WAKES: usize = 16;
/// At the boundary allow one more read for EOF. A stream chunk is at most 64 KiB.
const BYTES_PER_INSPECTION: usize = 4 * 1024 * 1024;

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
    let initial_len = body.len();
    loop {
        if now() >= request_deadline {
            return Poll::Ready(Err("request timed out".into()));
        }
        match read()? {
            None => return Poll::Ready(Ok(false)),
            Some(chunk) if chunk.is_empty() => {
                if body.len() - initial_len == BYTES_PER_INSPECTION {
                    return Poll::Pending;
                }
                let Some(at) = until.filter(|&at| now() < at) else {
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
                if body.len() - initial_len > BYTES_PER_INSPECTION {
                    return Poll::Pending;
                }
                empty_wakes = 0;
                woke = false;
            }
        }
    }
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
    fn streams_read_ready_bytes_before_and_after_the_shared_wait_deadline() {
        let now = Cell::new(20);
        let mut body = Vec::new();
        let mut reads = [vec![1], vec![], vec![2], vec![], vec![3]].into_iter();
        assert!(read_body(
            &mut body,
            3,
            200,
            Some(25),
            || now.get(),
            || Ok(reads.next()),
            |at| {
                assert_eq!(at, 25);
                assert!(now.replace(at) < at);
                true // Both the stream and the clock became ready.
            }
        )
        .is_pending());
        assert_eq!(body, [1, 2]);
        let mut second = Vec::new();
        let mut ready = [vec![4]].into_iter();
        assert_eq!(
            read_body(
                &mut second,
                1,
                200,
                Some(25),
                || now.get(),
                || Ok(ready.next()),
                |_| panic!("second stream waited")
            ),
            Poll::Ready(Ok(false))
        );
        assert_eq!(second, [4]);
        assert_eq!(
            read_body(
                &mut body,
                3,
                200,
                Some(125),
                || 100,
                || Ok(reads.next()),
                |_| false
            ),
            Poll::Ready(Ok(false))
        );
        assert_eq!(body, [1, 2, 3]);
    }

    #[test]
    fn ready_body_reads_are_bounded_by_bytes_before_and_after_the_cutoff() {
        for (mib, expected_calls, late) in
            [(4, 1, false), (20, 5, false), (4, 1, true), (20, 5, true)]
        {
            for chunk in [1024, 3001, 64 * 1024] {
                let size = mib * 1024 * 1024;
                let mut remaining = size;
                let mut body = Vec::new();
                for call in 1..=expected_calls {
                    let start = call * 500;
                    let before = body.len();
                    let result = read_body(
                        &mut body,
                        size,
                        22_000,
                        Some(if late { start - 1 } else { start + 25 }),
                        || start,
                        || {
                            if remaining == 0 {
                                return Ok(None);
                            }
                            let len = chunk.min(remaining);
                            remaining -= len;
                            Ok(Some(vec![7; len]))
                        },
                        |_| panic!("ready bytes waited"),
                    );
                    if call == expected_calls {
                        assert_eq!(result, Poll::Ready(Ok(false)));
                    } else {
                        assert_eq!(result, Poll::Pending);
                        let copied = body.len() - before;
                        assert!(copied > BYTES_PER_INSPECTION);
                        assert!(copied <= BYTES_PER_INSPECTION + chunk);
                    }
                }
                assert_eq!(body.len(), size);
            }
        }
    }

    #[test]
    fn crossing_the_call_cutoff_during_productive_reads_does_not_split_the_body() {
        let now = Cell::new(0);
        let mut body = Vec::new();
        let mut chunks = (0..100).map(|n| vec![n]);
        let result = read_body(
            &mut body,
            100,
            22_000,
            Some(25),
            || now.get(),
            || {
                now.set(now.get() + 1);
                Ok(chunks.next())
            },
            |_| panic!("ready bytes waited"),
        );
        assert_eq!(result, Poll::Ready(Ok(false)));
        assert_eq!(body, (0..100).collect::<Vec<_>>());
    }

    #[test]
    fn an_empty_read_after_the_call_cutoff_yields_and_the_request_deadline_still_expires() {
        let mut body = Vec::new();
        let mut reads = [Some(vec![]), Some(vec![1]), None].into_iter();
        for expected in [Poll::Pending, Poll::Ready(Ok(false))] {
            assert_eq!(
                read_body(
                    &mut body,
                    1,
                    100,
                    Some(25),
                    || 25,
                    || Ok(reads.next().unwrap()),
                    |_| panic!("spent call waited")
                ),
                expected
            );
        }
        assert_eq!(body, [1]);
        assert_eq!(
            read_body(
                &mut body,
                1,
                25,
                Some(25),
                || 25,
                || panic!("expired file read"),
                |_| panic!("expired file waited")
            ),
            Poll::Ready(Err("request timed out".into()))
        );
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
