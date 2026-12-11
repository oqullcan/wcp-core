#![cfg(feature = "std")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

use wcp_core::{
    ENC_LEN, Envelope, Error, HEADER_LEN, KeyPair, Psk, SUITE, TAG_LEN, VERSION, info, open,
    open_capped, open_psk, open_psk_capped, seal, seal_psk,
};

// count allocated bytes so the test can prove a rejected huge envelope is not
// sized into a payload buffer. tests serialize on LOCK so the count is stable.
static ALLOCATED: AtomicUsize = AtomicUsize::new(0);
static LOCK: Mutex<()> = Mutex::new(());

struct Counting;

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            ALLOCATED.fetch_add(layout.size(), Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

fn lock() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn keys() -> KeyPair {
    KeyPair::from_ikm(&[0x42; 32]).unwrap()
}

fn ctx() -> Vec<u8> {
    info(b"app", b"capped").unwrap()
}

#[test]
fn cap_boundaries() {
    let _guard = lock();
    let keys = keys();
    let inf = ctx();
    let pt = b"0123456789";
    let env = seal(&inf, keys.public(), pt, b"aad").unwrap();

    // under, at and over the cap.
    assert_eq!(
        open_capped(&inf, keys.private(), &env, b"aad", pt.len() + 1).unwrap(),
        pt
    );
    assert_eq!(
        open_capped(&inf, keys.private(), &env, b"aad", pt.len()).unwrap(),
        pt
    );
    assert_eq!(
        open_capped(&inf, keys.private(), &env, b"aad", pt.len() - 1),
        Err(Error::TooLarge)
    );
    assert_eq!(
        open_capped(&inf, keys.private(), &env, b"aad", 0),
        Err(Error::TooLarge)
    );

    // an empty payload fits a zero cap.
    let empty = seal(&inf, keys.public(), b"", b"").unwrap();
    assert_eq!(
        open_capped(&inf, keys.private(), &empty, b"", 0).unwrap(),
        b""
    );
}

#[test]
fn psk_cap_boundaries() {
    let _guard = lock();
    let keys = keys();
    let inf = ctx();
    let psk = Psk::new(&[0x43; 32], b"device-1").unwrap();
    let pt = b"psk payload";
    let env = seal_psk(&inf, keys.public(), &psk, pt, b"aad").unwrap();

    assert_eq!(
        open_psk_capped(&inf, keys.private(), &psk, &env, b"aad", pt.len()).unwrap(),
        pt
    );
    assert_eq!(
        open_psk_capped(&inf, keys.private(), &psk, &env, b"aad", pt.len() - 1),
        Err(Error::TooLarge)
    );
}

#[test]
fn capped_matches_open() {
    let _guard = lock();
    let keys = keys();
    let inf = ctx();
    let psk = Psk::new(&[0x43; 32], b"device-1").unwrap();
    let pt = b"same plaintext";
    let env = seal(&inf, keys.public(), pt, b"aad").unwrap();
    let psk_env = seal_psk(&inf, keys.public(), &psk, pt, b"aad").unwrap();

    let plain = open(&inf, keys.private(), &env, b"aad").unwrap();
    assert_eq!(
        open_capped(&inf, keys.private(), &env, b"aad", usize::MAX).unwrap(),
        plain
    );
    assert_eq!(
        open_capped(&inf, keys.private(), &env, b"aad", pt.len()).unwrap(),
        plain
    );

    let psk_plain = open_psk(&inf, keys.private(), &psk, &psk_env, b"aad").unwrap();
    assert_eq!(
        open_psk_capped(&inf, keys.private(), &psk, &psk_env, b"aad", pt.len()).unwrap(),
        psk_plain
    );
}

#[test]
fn huge_fake_envelope_is_rejected_without_allocating() {
    let _guard = lock();
    let keys = keys();
    let inf = ctx();

    const HUGE: usize = 8 << 20;
    let mut bytes = vec![VERSION, SUITE];
    bytes.resize(HEADER_LEN + ENC_LEN + HUGE + TAG_LEN, 0);
    assert_eq!(
        Envelope::parse(&bytes).unwrap().metadata().payload_len,
        HUGE
    );

    // a cap far below the implied plaintext must reject before sizing a
    // payload buffer of HUGE bytes.
    ALLOCATED.store(0, Ordering::SeqCst);
    let err = open_capped(&inf, keys.private(), &bytes, b"", 4096).unwrap_err();
    let allocated = ALLOCATED.load(Ordering::SeqCst);

    assert_eq!(err, Error::TooLarge);
    // a few KiB of harness bookkeeping is fine; a payload-sized buffer is not.
    assert!(
        allocated < 8 << 10,
        "rejected envelope allocated {allocated} bytes"
    );
}

#[test]
fn metadata_fits_boundaries() {
    let _guard = lock();
    let keys = keys();
    let inf = ctx();
    let bytes = seal(&inf, keys.public(), b"payload", b"").unwrap();
    let meta = Envelope::parse(&bytes).unwrap().metadata();

    assert!(meta.fits(bytes.len()));
    assert!(meta.fits(usize::MAX));
    assert!(!meta.fits(bytes.len() - 1));
    // total includes the overhead, so the payload alone does not fit.
    assert!(!meta.fits(meta.payload_len));
    assert!(!meta.fits(0));

    let empty = seal(&inf, keys.public(), b"", b"").unwrap();
    let empty_meta = Envelope::parse(&empty).unwrap().metadata();
    assert_eq!(empty_meta.payload_len, 0);
    assert!(empty_meta.fits(empty.len()));
    assert!(!empty_meta.fits(empty.len() - 1));
    assert!(!empty_meta.fits(0));
}
