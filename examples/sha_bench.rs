// Scratch microbench (uncommitted): CommonCrypto vs RustCrypto SHA-256 /
// HMAC-SHA256 throughput at segment sizes, hot cache, single thread.
// Run: cargo run --release --example sha_bench
use sha2::Digest as _;

#[cfg(target_os = "macos")]
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn CC_SHA256(data: *const u8, len: u32, md: *mut u8) -> *mut u8;
    fn CCHmacInit(ctx: *mut [u32; 96], alg: u32, key: *const u8, key_len: usize);
    fn CCHmacUpdate(ctx: *mut [u32; 96], data: *const u8, len: usize);
    fn CCHmacFinal(ctx: *mut [u32; 96], mac: *mut u8);
}

fn hmac_sha2(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = sha2::Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner: [u8; 32] = inner.finalize().into();
    let mut outer = sha2::Sha256::new();
    outer.update(opad);
    outer.update(inner);
    outer.finalize().into()
}

fn main() {
    let n = 16 << 20;
    let buf: Vec<u8> = (0..n).map(|i| (i * 7 + (i >> 8)) as u8).collect();
    let key = [0x42u8; 32];
    let iters = 12.0f64;

    let t = std::time::Instant::now();
    for _ in 0..12 {
        std::hint::black_box(sha2::Sha256::digest(&buf));
    }
    let s2 = t.elapsed().as_secs_f64() / iters;

    let t = std::time::Instant::now();
    for _ in 0..12 {
        std::hint::black_box(hmac_sha2(&key, &buf));
    }
    let h2 = t.elapsed().as_secs_f64() / iters;

    #[cfg(target_os = "macos")]
    let (cc, hc) = {
        let mut md = [0u8; 32];
        let t = std::time::Instant::now();
        for _ in 0..12 {
            // SAFETY: `buf` is valid for n bytes, `md` is 32 writable bytes.
            unsafe { CC_SHA256(buf.as_ptr(), n as u32, md.as_mut_ptr()) };
            std::hint::black_box(&md);
        }
        let cc = t.elapsed().as_secs_f64() / iters;
        let mut mac = [0u8; 32];
        let t = std::time::Instant::now();
        for _ in 0..12 {
            let mut ctx = [0u32; 96];
            // SAFETY: ctx is a `CCHmacContext`-sized buffer (96 x u32, as the
            // crate uses), initialized by CCHmacInit before update/final.
            unsafe {
                CCHmacInit(&raw mut ctx, 2, key.as_ptr(), 32);
                CCHmacUpdate(&raw mut ctx, buf.as_ptr(), n);
                CCHmacFinal(&raw mut ctx, mac.as_mut_ptr());
            }
            std::hint::black_box(&mac);
        }
        let cc_secs = cc;
        (cc_secs, t.elapsed().as_secs_f64() / iters)
    };
    #[cfg(not(target_os = "macos"))]
    let (cc, hc) = (0.001, 0.001);

    let gib = n as f64 / (1u64 << 30) as f64;
    println!(
        "SHA-256  sha2 {:.2} GiB/s | CC {:.2} GiB/s   (ratio CC/sha2 {:.2})",
        gib / s2,
        gib / cc,
        cc / s2
    );
    println!(
        "HMAC256  rust {:.2} GiB/s | CC {:.2} GiB/s   (ratio CC/rust {:.2})",
        gib / h2,
        gib / hc,
        hc / h2
    );
}
