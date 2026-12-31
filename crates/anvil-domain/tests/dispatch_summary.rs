//! `DispatchState::summarize`: the whole-request answer to "may the server
//! have processed this?", which decides whether a user is told that sending
//! again is safe.

use anvil_domain::execution::DispatchState::{self, *};

#[test]
fn one_attempt_that_may_have_reached_the_peer_decides_the_whole_request() {
    // From the most to the least certain that the request arrived.
    let ranked = [Sent, MayHaveBeenSent, Unknown, NotDispatched];
    for (i, a) in ranked.into_iter().enumerate() {
        for (j, b) in ranked.into_iter().enumerate() {
            let expected = ranked[i.min(j)];
            assert_eq!(DispatchState::summarize([a, b]), expected, "{a:?} then {b:?}");
            // Attempts that never left do not dilute the one that may have.
            assert_eq!(DispatchState::summarize([NotDispatched, a, NotDispatched, b, NotDispatched]), expected, "{a:?}, {b:?}");
        }
    }
    assert_eq!(DispatchState::summarize([]), NotDispatched, "no attempt was made");
}
