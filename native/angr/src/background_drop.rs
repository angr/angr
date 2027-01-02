//! Frees large values on a native thread.

/// The minimum number of entries of a table that we free on a native thread.
pub(crate) const BACKGROUND_DROP_MIN_LEN: usize = 10_000;

/// Frees `value` on a new native thread so that the caller does not hold the GIL while the value is freed.
pub(crate) fn drop_in_background<T: Send + 'static>(value: T) {
    #[cfg(not(target_arch = "wasm32"))]
    {
        // The value is freed on this thread if we cannot create a new thread
        let _ = std::thread::Builder::new()
            .name("angr-free".into())
            .spawn(move || drop(value));
    }
    #[cfg(target_arch = "wasm32")]
    drop(value);
}
