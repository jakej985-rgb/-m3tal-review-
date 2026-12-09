fn read(ptr: *const u8) -> u8 {
    // SAFETY: the caller guarantees ptr is valid for one byte.
    unsafe { *ptr }
}
