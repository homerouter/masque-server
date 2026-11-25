//! Shared cryptographic primitives backed by BoringSSL.

use std::ptr::NonNull;

use boring::memcmp;
use boring::rand;
use boring::sha::{Sha256, sha256};

const HMAC_SHA256_BLOCK_LEN: usize = 64;
const HMAC_SHA256_TAG_LEN: usize = 32;
pub const AES_256_GCM_KEY_LEN: usize = 32;
pub const AES_256_GCM_NONCE_LEN: usize = 12;
pub const AES_256_GCM_TAG_LEN: usize = 16;

/// Fill `buf` with cryptographically strong random bytes from BoringSSL.
#[inline]
pub fn rand_bytes(buf: &mut [u8]) -> Result<(), boring::error::ErrorStack> {
    rand::rand_bytes(buf)
}

/// Precomputed HMAC-SHA256 key (`ipad`/`opad` hashed once at construction time).
///
/// Cloning two `Sha256` states keeps signing and verification allocation-free on
/// hot request and packet paths while delegating SHA-256 and constant-time
/// tag comparison to BoringSSL.
#[derive(Clone)]
pub struct HmacSha256Key {
    inner_init: Sha256,
    outer_init: Sha256,
}

impl HmacSha256Key {
    /// Construct an HMAC-SHA256 key from arbitrary key bytes per RFC 2104.
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        let mut normalized = [0_u8; HMAC_SHA256_BLOCK_LEN];
        if key.len() > HMAC_SHA256_BLOCK_LEN {
            normalized[..HMAC_SHA256_TAG_LEN].copy_from_slice(&sha256(key));
        } else {
            normalized[..key.len()].copy_from_slice(key);
        }

        let mut ipad = [0_u8; HMAC_SHA256_BLOCK_LEN];
        let mut opad = [0_u8; HMAC_SHA256_BLOCK_LEN];
        for i in 0..HMAC_SHA256_BLOCK_LEN {
            ipad[i] = normalized[i] ^ 0x36;
            opad[i] = normalized[i] ^ 0x5c;
        }

        let mut inner_init = Sha256::new();
        inner_init.update(&ipad);
        let mut outer_init = Sha256::new();
        outer_init.update(&opad);
        Self {
            inner_init,
            outer_init,
        }
    }

    /// Generate a fresh random 256-bit HMAC-SHA256 key.
    pub fn generate() -> Result<Self, boring::error::ErrorStack> {
        let mut key = [0_u8; HMAC_SHA256_TAG_LEN];
        rand_bytes(&mut key)?;
        Ok(Self::new(&key))
    }

    /// Compute the 32-byte HMAC-SHA256 authentication tag for `data`.
    #[inline]
    #[must_use]
    pub fn sign(&self, data: &[u8]) -> [u8; HMAC_SHA256_TAG_LEN] {
        let mut inner = self.inner_init.clone();
        inner.update(data);
        let inner_digest = inner.finish();

        let mut outer = self.outer_init.clone();
        outer.update(&inner_digest);
        outer.finish()
    }

    /// Verify `tag` against `data` in constant time.
    #[inline]
    #[must_use]
    pub fn verify(&self, data: &[u8], tag: &[u8; HMAC_SHA256_TAG_LEN]) -> bool {
        let expected = self.sign(data);
        memcmp::eq(&expected, tag)
    }
}

/// Error returned by AES-256-GCM key setup or sealing.
#[derive(Debug, Clone, Copy)]
pub struct AeadError;

/// Pre-initialized BoringSSL AES-256-GCM AEAD context for allocation-free
/// encryption and decryption across threads without re-expanding the key.
pub struct Aes256GcmKey {
    ctx: NonNull<boring_sys::EVP_AEAD_CTX>,
}

// SAFETY: Once initialized by `EVP_AEAD_CTX_new`, BoringSSL guarantees
// `EVP_AEAD_CTX_seal` and `EVP_AEAD_CTX_open` only read immutable key-schedule
// state and are safe to invoke concurrently across threads.
unsafe impl Send for Aes256GcmKey {}
// SAFETY: Once initialized by `EVP_AEAD_CTX_new`, BoringSSL guarantees
// `EVP_AEAD_CTX_seal` and `EVP_AEAD_CTX_open` only read immutable key-schedule
// state and are safe to invoke concurrently across threads.
unsafe impl Sync for Aes256GcmKey {}

impl Drop for Aes256GcmKey {
    fn drop(&mut self) {
        // SAFETY: `self.ctx` was created by `EVP_AEAD_CTX_new` and is uniquely
        // owned until `Drop`.
        unsafe { boring_sys::EVP_AEAD_CTX_free(self.ctx.as_ptr()) };
    }
}

impl Aes256GcmKey {
    /// Initialize an AES-256-GCM key schedule.
    pub fn new(key: &[u8; AES_256_GCM_KEY_LEN]) -> Result<Self, AeadError> {
        let _ = boring::symm::Cipher::aes_256_gcm();
        // SAFETY: `key` points to 32 valid bytes matching `EVP_aead_aes_256_gcm()`
        // and `AES_256_GCM_TAG_LEN` (16) is the standard GCM tag length.
        let ctx = unsafe {
            boring_sys::EVP_AEAD_CTX_new(
                boring_sys::EVP_aead_aes_256_gcm(),
                key.as_ptr(),
                key.len(),
                AES_256_GCM_TAG_LEN,
            )
        };
        NonNull::new(ctx).map(|ctx| Self { ctx }).ok_or(AeadError)
    }

    /// Encrypt `&buf[body_offset..]` in place and append the 16-byte GCM tag.
    pub fn seal_in_place_append_tag(
        &self,
        nonce: &[u8; AES_256_GCM_NONCE_LEN],
        aad: &[u8],
        buf: &mut Vec<u8>,
        body_offset: usize,
    ) -> Result<(), AeadError> {
        let Some(plain_len) = buf.len().checked_sub(body_offset) else {
            return Err(AeadError);
        };
        let Some(max_out_len) = plain_len.checked_add(AES_256_GCM_TAG_LEN) else {
            return Err(AeadError);
        };
        buf.resize(body_offset + max_out_len, 0);
        let mut out_len = 0_usize;
        // SAFETY: `self.ctx` is a valid initialized `EVP_AEAD_CTX`; `buf` has
        // `body_offset + plain_len + 16` initialized bytes so `ptr..ptr + max_out_len`
        // is valid for both input (`plain_len`) and in-place output + tag
        // (`max_out_len`), which `EVP_AEAD_CTX_seal` explicitly permits.
        let ok = unsafe {
            let ptr = buf.as_mut_ptr().add(body_offset);
            boring_sys::EVP_AEAD_CTX_seal(
                self.ctx.as_ptr(),
                ptr,
                &mut out_len,
                max_out_len,
                nonce.as_ptr(),
                nonce.len(),
                ptr.cast_const(),
                plain_len,
                aad.as_ptr(),
                aad.len(),
            )
        };
        if ok == 1 {
            buf.truncate(body_offset + out_len);
            Ok(())
        } else {
            buf.truncate(body_offset);
            Err(AeadError)
        }
    }

    /// Authenticate and decrypt `ciphertext_and_tag` into `out`.
    pub fn open<'a>(
        &self,
        nonce: &[u8; AES_256_GCM_NONCE_LEN],
        aad: &[u8],
        ciphertext_and_tag: &[u8],
        out: &'a mut [u8],
    ) -> Option<&'a [u8]> {
        if ciphertext_and_tag.len() < AES_256_GCM_TAG_LEN {
            return None;
        }
        let mut out_len = 0_usize;
        // SAFETY: `self.ctx` is valid, `nonce` is 12 bytes, `ciphertext_and_tag`
        // and `aad` are valid read slices, and `out` is a distinct writable
        // buffer of `out.len()` bytes bounded by `max_out_len`.
        let ok = unsafe {
            boring_sys::EVP_AEAD_CTX_open(
                self.ctx.as_ptr(),
                out.as_mut_ptr(),
                &mut out_len,
                out.len(),
                nonce.as_ptr(),
                nonce.len(),
                ciphertext_and_tag.as_ptr(),
                ciphertext_and_tag.len(),
                aad.as_ptr(),
                aad.len(),
            )
        };
        (ok == 1).then(|| &out[..out_len])
    }
}

#[cfg(test)]
mod tests {
    use super::{Aes256GcmKey, HmacSha256Key};

    fn decode_hex(hex: &str) -> Vec<u8> {
        hex.as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc4231_hmac_sha256_vectors_match() {
        // Test Case 1
        let key1 = [0x0b_u8; 20];
        let tag1 = HmacSha256Key::new(&key1).sign(b"Hi There");
        assert_eq!(
            tag1.as_slice(),
            decode_hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
                .as_slice()
        );

        // Test Case 2 (Jefe)
        let key2 = b"Jefe";
        let tag2 = HmacSha256Key::new(key2).sign(b"what do ya want for nothing?");
        assert_eq!(
            tag2.as_slice(),
            decode_hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
                .as_slice()
        );

        // Test Case 6 (key > 64 bytes -> hashed down to 32 bytes first)
        let key6 = [0xaa_u8; 131];
        let checker6 = HmacSha256Key::new(&key6);
        let msg6 = b"Test Using Larger Than Block-Size Key - Hash Key First";
        let tag6 = checker6.sign(msg6);
        assert_eq!(
            tag6.as_slice(),
            decode_hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
                .as_slice()
        );
        assert!(checker6.verify(msg6, &tag6));
        let mut wrong = tag6;
        wrong[0] ^= 0x01;
        assert!(!checker6.verify(msg6, &wrong));
    }

    #[test]
    fn nist_sp_800_38d_aes_256_gcm_vector_matches() {
        // NIST SP 800-38D Test Case 16 (256-bit key, 96-bit IV, plaintext + AAD).
        let key: [u8; 32] =
            decode_hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
                .try_into()
                .unwrap();
        let iv: [u8; 12] = decode_hex("cafebabefacedbaddecaf888").try_into().unwrap();
        let pt = decode_hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let aad = decode_hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let expected_ct_tag = decode_hex(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
             8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662\
             76fc6ece0f4e1768cddf8853bb2d551b",
        );

        let aead = Aes256GcmKey::new(&key).unwrap();
        let mut buf = pt.clone();
        aead.seal_in_place_append_tag(&iv, &aad, &mut buf, 0)
            .unwrap();
        assert_eq!(buf, expected_ct_tag);

        let mut recovered = [0_u8; 128];
        let out = aead.open(&iv, &aad, &buf, &mut recovered).unwrap();
        assert_eq!(out, pt.as_slice());

        let mut tampered = buf.clone();
        tampered[0] ^= 1;
        assert!(aead.open(&iv, &aad, &tampered, &mut recovered).is_none());
    }
}
