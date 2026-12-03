
use std::{
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub(crate) fn join_by<T>(
    handle: JoinHandle<T>,
    deadline: Instant,
) -> Result<thread::Result<T>, JoinHandle<T>> {
    while !handle.is_finished() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(1));
    }
    if handle.is_finished() {
        Ok(handle.join())
    } else {
        Err(handle)
    }
}
