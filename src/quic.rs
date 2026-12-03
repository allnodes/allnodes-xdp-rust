
#[cfg(target_os = "linux")]
pub(crate) mod kernel_sock;
pub(crate) mod peers;
#[cfg(target_os = "linux")]
pub(crate) mod pump;
#[cfg(target_os = "linux")]
pub(crate) mod socket;

#[cfg(target_os = "linux")]
fn precise_sleeps() {
    // SAFETY: plain prctl on the calling thread.
    unsafe { libc::prctl(libc::PR_SET_TIMERSLACK, 1 as libc::c_ulong, 0, 0, 0) };
}
