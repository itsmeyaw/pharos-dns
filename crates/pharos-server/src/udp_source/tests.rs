use super::*;
use std::sync::Mutex;

// The errno of a source address the kernel cannot send from (ip(7), ipv6(7), Darwin ip(4)).
#[cfg(target_os = "linux")]
const REFUSED_SOURCE: &[i32] = &[libc::EINVAL, libc::ENETUNREACH];
#[cfg(target_vendor = "apple")]
const REFUSED_SOURCE: &[i32] = &[libc::EADDRNOTAVAIL];

/// Fail the send that names a source with `errno`: the result and the sources of each attempt.
async fn attempts(errno: i32) -> (Option<i32>, Vec<Option<IpAddr>>) {
    let reply = Reply {
        peer: "127.0.0.1:53".parse().unwrap(),
        source: Some("127.0.0.2".parse().unwrap()),
    };
    let tried = Mutex::new(Vec::new());
    let result = send_with_fallback(reply, |reply| {
        tried.lock().unwrap().push(reply.source);
        std::future::ready(match reply.source {
            Some(_) => Err(io::Error::from_raw_os_error(errno)),
            None => Ok(()),
        })
    })
    .await;
    (
        result.err().and_then(|error| error.raw_os_error()),
        tried.into_inner().unwrap(),
    )
}

// RFC 2181 §4.1: a reply that cannot be sent from the queried address may use another one.
#[tokio::test]
async fn refused_source_is_retried_from_a_kernel_chosen_address() {
    for &errno in REFUSED_SOURCE {
        let (error, tried) = attempts(errno).await;
        assert_eq!(error, None, "errno {errno}");
        assert_eq!(tried, [Some("127.0.0.2".parse().unwrap()), None]);
    }
}

// RFC 2181 §4.1: every other send failure leaves the source address as it is.
#[tokio::test]
async fn other_send_errors_are_returned_without_a_retry() {
    for errno in [
        libc::EPERM,
        libc::ENOBUFS,
        libc::EAGAIN,
        libc::EMSGSIZE,
        libc::EHOSTUNREACH,
    ] {
        let (error, tried) = attempts(errno).await;
        assert_eq!(error, Some(errno));
        assert_eq!(tried.len(), 1, "errno {errno} was retried");
    }
}
