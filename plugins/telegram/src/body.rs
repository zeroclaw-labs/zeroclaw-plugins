//! Read an HTTP body across listener calls. The transport supplies a
//! non-blocking read and a wait on the stream and an absolute timer.

use std::task::Poll;

/// Limit consecutive readiness notifications followed by another empty read.
/// The count starts after the request has been written and resets on data.
const MAX_EMPTY_WAKES: usize = 16;
/// At the boundary allow one more read for EOF. A stream chunk is at most 64 KiB.
const FILE_BYTES_PER_INSPECTION: usize = 4 * 1024 * 1024;

pub(super) enum ReadWindow {
    Ordinary(Option<u64>),
    File(Option<u64>),
}

pub(super) fn read_body(
    body: &mut Vec<u8>,
    limit: usize,
    request_deadline: u64,
    window: ReadWindow,
    now: impl Fn() -> u64,
    mut read: impl FnMut() -> Result<Option<Vec<u8>>, String>,
    mut poll: impl FnMut(u64) -> bool,
) -> Poll<Result<bool, String>> {
    let mut time = now();
    let (file, wait_until) = match window {
        ReadWindow::Ordinary(at) => (false, at),
        ReadWindow::File(at) => (true, at.filter(|&at| time < at)),
    };
    let until = wait_until.map(|at| at.min(request_deadline));
    let mut woke = false;
    let mut empty_wakes = 0;
    let initial_len = body.len();
    let mut reads = 0;
    // A file with time left can use its byte budget even in tiny chunks.
    // The mandatory inspection after the cutoff keeps the 64-read bound.
    while (file && until.is_some()) || reads < 64 {
        if time >= request_deadline {
            return Poll::Ready(Err("request timed out".into()));
        }
        if until.is_some_and(|at| time >= at) {
            return Poll::Pending;
        }
        reads += 1;
        match read()? {
            None => return Poll::Ready(Ok(false)),
            Some(chunk) if chunk.is_empty() => {
                if file && body.len() - initial_len == FILE_BYTES_PER_INSPECTION {
                    return Poll::Pending;
                }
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
                if file && body.len() - initial_len > FILE_BYTES_PER_INSPECTION {
                    return Poll::Pending;
                }
                empty_wakes = 0;
                woke = false;
            }
        }
        time = now();
    }
    Poll::Pending
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use ReadWindow::Ordinary;

    #[test]
    fn fragmented_body_keeps_reading_after_productive_wakes() {
        let mut reads = (0..20).flat_map(|n| [vec![], vec![], vec![n]]);
        let mut body = Vec::new();
        let result = read_body(
            &mut body,
            20,
            100,
            Ordinary(Some(25)),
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
            Ordinary(Some(25)),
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
                Ordinary(Some(125)),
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
            Ordinary(Some(25)),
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
            Ordinary(Some(25)),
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
                Ordinary(Some(125)),
                || 100,
                || Ok(reads.next()),
                |_| false
            ),
            Poll::Ready(Ok(false))
        );
        assert_eq!(body, [1, 2]);
    }

    #[test]
    fn ready_file_reads_are_bounded_by_bytes_and_time_across_listener_calls() {
        for (mib, expected_calls) in [(4, 1), (20, 5)] {
            for chunk in [1024, 3001, 64 * 1024] {
                let size = mib * 1024 * 1024;
                let mut remaining = size;
                let mut body = Vec::new();
                for call in 1..=expected_calls {
                    let start = (call - 1) * 500;
                    let before = body.len();
                    let result = read_body(
                        &mut body,
                        size,
                        22_000,
                        ReadWindow::File(Some(start + 25)),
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
                        assert!(copied > FILE_BYTES_PER_INSPECTION);
                        assert!(copied <= FILE_BYTES_PER_INSPECTION + chunk);
                    }
                }
                assert_eq!(body.len(), size);
            }
        }
        let now = Cell::new(0);
        let mut body = Vec::new();
        assert!(read_body(
            &mut body,
            1000,
            22_000,
            ReadWindow::File(Some(25)),
            || now.get(),
            || {
                now.set(now.get() + 1);
                Ok(Some(vec![1]))
            },
            |_| panic!("ready bytes waited")
        )
        .is_pending());
        assert_eq!(body.len(), 25);
    }

    #[test]
    fn a_file_gets_one_bounded_nonblocking_inspection_after_the_call_deadline() {
        let mut body = Vec::new();
        let mut reads = [Some(vec![]), Some(vec![1]), None].into_iter();
        for expected in [Poll::Pending, Poll::Ready(Ok(false))] {
            assert_eq!(
                read_body(
                    &mut body,
                    1,
                    100,
                    ReadWindow::File(Some(25)),
                    || 25,
                    || Ok(reads.next().unwrap()),
                    |_| panic!("spent call waited")
                ),
                expected
            );
        }
        assert_eq!(body, [1]);
        let mut fragmented = Vec::new();
        assert!(read_body(
            &mut fragmented,
            1000,
            100,
            ReadWindow::File(Some(25)),
            || 25,
            || Ok(Some(vec![2])),
            |_| panic!("spent call waited")
        )
        .is_pending());
        assert_eq!(fragmented.len(), 64);
        assert_eq!(
            read_body(
                &mut body,
                1,
                25,
                ReadWindow::File(Some(25)),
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
                    Ordinary(Some(25)),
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
            Ordinary(Some(25)),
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
            Ordinary(None),
            || 0,
            || Ok(Some(vec![])),
            |_| panic!("no wait outside poll-message")
        )
        .is_pending());
    }
}
