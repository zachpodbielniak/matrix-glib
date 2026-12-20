// SPDX-License-Identifier: AGPL-3.0-or-later
//
// mvz -- C ABI over vodozemac for matrix-glib.
//
// Conventions (mirrored by include/mvz.h):
//   * Objects are opaque heap pointers created by `*_new`/`*_unpickle`/
//     `*_create_*` and released with the matching `*_free`.  Passing NULL to
//     a `*_free` is a no-op.
//   * Fallible calls return an `i32` status (MVZ_OK == 0, negative on error)
//     or NULL.  On failure a human-readable reason is available from
//     `mvz_last_error()` (thread-local, valid until the next mvz call on the
//     same thread).  It never contains key material.
//   * Strings returned to C are NUL-terminated, owned by the caller, and must
//     be released with `mvz_string_free`, which zeroes them first.  Byte
//     buffers (plaintexts) are released with `mvz_bytes_free`, which also
//     zeroes them.
//   * Every pointer argument is checked for NULL; a NULL where a value is
//     required yields MVZ_ERR_INVALID_ARG rather than a crash.
//   * Panics abort (profile panic = "abort"): unwinding into C is UB.

use std::cell::RefCell;
use std::ffi::{CStr, CString, c_char};
use std::ptr;

use vodozemac::hpke::{
    EstablishedHpkeChannel, HpkeRecipientChannel, HpkeSenderChannel,
    InitialMessage as HpkeInitialMessage, InitialResponse as HpkeInitialResponse,
    Message as HpkeMessage, UnidirectionalRecipientChannel, UnidirectionalSenderChannel,
};
use vodozemac::megolm::{
    ExportedSessionKey, GroupSession, GroupSessionPickle, InboundGroupSession,
    InboundGroupSessionPickle, MegolmMessage, SessionConfig as MegolmSessionConfig, SessionKey,
};
use vodozemac::olm::{
    Account, AccountPickle, OlmMessage, PreKeyMessage, Session, SessionConfig as OlmSessionConfig,
    SessionPickle,
};
use vodozemac::pk_encryption::{Message as PkMessage, PkDecryption, PkEncryption};
use vodozemac::sas::{EstablishedSas, Mac, Sas};
use vodozemac::{
    Curve25519PublicKey, Curve25519SecretKey, Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature,
    base64_decode,
    base64_encode,
};
use zeroize::Zeroize;

pub const MVZ_OK: i32 = 0;
pub const MVZ_ERR_INVALID_ARG: i32 = -1;
pub const MVZ_ERR_DECODE: i32 = -2;
pub const MVZ_ERR_CRYPTO: i32 = -3;
pub const MVZ_ERR_PICKLE: i32 = -4;
pub const MVZ_ERR_KEY: i32 = -5;
pub const MVZ_ERR_UNKNOWN_INDEX: i32 = -6;
pub const MVZ_ERR_SIGNATURE: i32 = -7;

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::default());
}

fn set_error(msg: impl AsRef<str>) {
    let text = msg.as_ref().replace('\0', " ");
    LAST_ERROR.with(|e| *e.borrow_mut() = CString::new(text).unwrap_or_default());
}

fn fail<T>(code: i32, msg: impl AsRef<str>) -> Result<T, i32> {
    set_error(msg);
    Err(code)
}

/// Converts an internal result into the C status convention.
fn status(r: Result<(), i32>) -> i32 {
    match r {
        Ok(()) => MVZ_OK,
        Err(code) => code,
    }
}

fn cstr<'a>(p: *const c_char, what: &str) -> Result<&'a str, i32> {
    if p.is_null() {
        return fail(MVZ_ERR_INVALID_ARG, format!("{what} is NULL"));
    }
    // SAFETY: caller guarantees a valid NUL-terminated string.
    match unsafe { CStr::from_ptr(p) }.to_str() {
        Ok(s) => Ok(s),
        Err(_) => fail(MVZ_ERR_DECODE, format!("{what} is not valid UTF-8")),
    }
}

fn bytes<'a>(p: *const u8, len: usize, what: &str) -> Result<&'a [u8], i32> {
    if len == 0 {
        return Ok(&[]);
    }
    if p.is_null() {
        return fail(MVZ_ERR_INVALID_ARG, format!("{what} is NULL"));
    }
    // SAFETY: caller guarantees `len` readable bytes at `p`.
    Ok(unsafe { std::slice::from_raw_parts(p, len) })
}

fn key32(p: *const u8, what: &str) -> Result<[u8; 32], i32> {
    let b = bytes(p, 32, what)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(b);
    Ok(out)
}

/// Copies `value` into a buffer of exactly `len + extra` capacity and
/// zeroizes `value`.  Growing or shrinking a Vec reallocates and frees the
/// old buffer as it is -- CString::new() reserves one byte for the NUL,
/// shrink_to_fit() trims the capacity -- so a key, a pickle or a
/// plaintext was left behind in freed heap memory every time either
/// moved it (VENTURE #831).  Copying into an exact allocation and wiping
/// the source leaves no unwiped copy.
fn exact_copy(value: &mut Vec<u8>, extra: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + extra);
    out.extend_from_slice(value);
    value.zeroize();
    out
}

fn out_string(dst: *mut *mut c_char, value: String) -> Result<(), i32> {
    let mut raw = value.into_bytes();
    if dst.is_null() {
        raw.zeroize();
        return fail(MVZ_ERR_INVALID_ARG, "output pointer is NULL");
    }
    let mut v = exact_copy(&mut raw, 1);
    v.push(0);
    // from_vec_with_nul() boxes the vector; its capacity is already its
    // length, so that does not reallocate either.
    let c = match CString::from_vec_with_nul(v) {
        Ok(c) => c,
        Err(e) => {
            e.into_bytes().zeroize();
            return fail(MVZ_ERR_CRYPTO, "output contained NUL");
        }
    };
    // SAFETY: dst checked non-NULL.
    unsafe { *dst = c.into_raw() };
    Ok(())
}

fn out_bytes(dst: *mut *mut u8, dst_len: *mut usize, mut value: Vec<u8>) -> Result<(), i32> {
    if dst.is_null() || dst_len.is_null() {
        value.zeroize();
        return fail(MVZ_ERR_INVALID_ARG, "output pointer is NULL");
    }
    if value.capacity() != value.len() {
        value = exact_copy(&mut value, 0);
    }
    let mut boxed = value.into_boxed_slice();
    let len = boxed.len();
    let p = boxed.as_mut_ptr();
    std::mem::forget(boxed);
    // SAFETY: both pointers checked non-NULL.
    unsafe {
        *dst = p;
        *dst_len = len;
    }
    Ok(())
}

fn obj<'a, T>(p: *const T, what: &str) -> Result<&'a T, i32> {
    if p.is_null() {
        return fail(MVZ_ERR_INVALID_ARG, format!("{what} is NULL"));
    }
    // SAFETY: caller passes a pointer obtained from this library.
    Ok(unsafe { &*p })
}

fn obj_mut<'a, T>(p: *mut T, what: &str) -> Result<&'a mut T, i32> {
    if p.is_null() {
        return fail(MVZ_ERR_INVALID_ARG, format!("{what} is NULL"));
    }
    // SAFETY: caller passes a pointer obtained from this library.
    Ok(unsafe { &mut *p })
}

fn curve_key(s: *const c_char, what: &str) -> Result<Curve25519PublicKey, i32> {
    let text = cstr(s, what)?;
    Curve25519PublicKey::from_base64(text).or_else(|e| fail(MVZ_ERR_KEY, format!("{what}: {e}")))
}

fn boxed<T>(v: T) -> *mut T {
    Box::into_raw(Box::new(v))
}

fn free_box<T>(p: *mut T) {
    if !p.is_null() {
        // SAFETY: p came from Box::into_raw in this library.
        drop(unsafe { Box::from_raw(p) });
    }
}

// ---------------------------------------------------------------- general --

/// Returns the last error message for this thread (never NULL; may be "").
#[unsafe(no_mangle)]
pub extern "C" fn mvz_last_error() -> *const c_char {
    LAST_ERROR.with(|e| e.borrow().as_ptr())
}

/// Zeroes and frees a string returned by this library.
#[unsafe(no_mangle)]
pub extern "C" fn mvz_string_free(s: *mut c_char) {
    if s.is_null() {
        return;
    }
    // SAFETY: s came from CString::into_raw in this library.
    let c = unsafe { CString::from_raw(s) };
    let mut v = c.into_bytes();
    v.zeroize();
}

/// Zeroes and frees a byte buffer returned by this library.
#[unsafe(no_mangle)]
pub extern "C" fn mvz_bytes_free(p: *mut u8, len: usize) {
    if p.is_null() {
        return;
    }
    // SAFETY: p/len came from out_bytes (a leaked Box<[u8]>).
    let mut b = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(p, len)) };
    b.zeroize();
}

/// Verifies an Ed25519 signature (strict verification).
#[unsafe(no_mangle)]
pub extern "C" fn mvz_ed25519_verify(
    public_key_b64: *const c_char,
    message: *const u8,
    message_len: usize,
    signature_b64: *const c_char,
) -> i32 {
    status((|| {
        let key = Ed25519PublicKey::from_base64(cstr(public_key_b64, "public key")?)
            .or_else(|e| fail(MVZ_ERR_KEY, format!("ed25519 key: {e}")))?;
        let sig = Ed25519Signature::from_base64(cstr(signature_b64, "signature")?)
            .or_else(|e| fail(MVZ_ERR_DECODE, format!("signature: {e}")))?;
        let msg = bytes(message, message_len, "message")?;
        key.verify(msg, &sig).or_else(|e| fail(MVZ_ERR_SIGNATURE, format!("{e}")))
    })())
}

/// Derives the unpadded base64 Ed25519 public key of a 32-byte seed
/// (cross-signing keys are stored and shared as seeds).
#[unsafe(no_mangle)]
pub extern "C" fn mvz_ed25519_public_key(seed: *const u8, public_key_out: *mut *mut c_char) -> i32 {
    status((|| {
        let mut k = key32(seed, "seed")?;
        let secret = Ed25519SecretKey::from_slice(&k);
        k.zeroize();
        out_string(public_key_out, secret.public_key().to_base64())
    })())
}

/// Signs `message` with the Ed25519 key whose 32-byte seed is `seed` and
/// writes the unpadded base64 signature.  The secret key is dropped (and
/// zeroized by vodozemac) before returning.
#[unsafe(no_mangle)]
pub extern "C" fn mvz_ed25519_sign(
    seed: *const u8,
    message: *const u8,
    message_len: usize,
    signature_out: *mut *mut c_char,
) -> i32 {
    status((|| {
        let mut k = key32(seed, "seed")?;
        let secret = Ed25519SecretKey::from_slice(&k);
        k.zeroize();
        let msg = bytes(message, message_len, "message")?;
        out_string(signature_out, secret.sign(msg).to_base64())
    })())
}

// ---------------------------------------------------------------- account --

#[unsafe(no_mangle)]
pub extern "C" fn mvz_account_new() -> *mut Account {
    boxed(Account::new())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_account_free(a: *mut Account) {
    free_box(a);
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_account_identity_keys(
    a: *const Account,
    ed25519_out: *mut *mut c_char,
    curve25519_out: *mut *mut c_char,
) -> i32 {
    status((|| {
        let keys = obj(a, "account")?.identity_keys();
        out_string(ed25519_out, keys.ed25519.to_base64())?;
        out_string(curve25519_out, keys.curve25519.to_base64())
    })())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_account_sign(
    a: *const Account,
    message: *const u8,
    message_len: usize,
    signature_out: *mut *mut c_char,
) -> i32 {
    status((|| {
        let acc = obj(a, "account")?;
        let msg = bytes(message, message_len, "message")?;
        out_string(signature_out, acc.sign(msg).to_base64())
    })())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_account_max_one_time_keys(a: *const Account) -> usize {
    obj(a, "account").map(|acc| acc.max_number_of_one_time_keys()).unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_account_generate_one_time_keys(a: *mut Account, count: usize) -> i32 {
    status((|| {
        let acc = obj_mut(a, "account")?;
        if count > acc.max_number_of_one_time_keys() {
            return fail(MVZ_ERR_INVALID_ARG, "count exceeds max one-time keys");
        }
        acc.generate_one_time_keys(count);
        Ok(())
    })())
}

fn keys_json(map: std::collections::HashMap<vodozemac::KeyId, Curve25519PublicKey>) -> String {
    let obj: serde_json::Map<String, serde_json::Value> = map
        .into_iter()
        .map(|(id, key)| (id.to_base64(), serde_json::Value::String(key.to_base64())))
        .collect();
    serde_json::Value::Object(obj).to_string()
}

/// Unpublished one-time keys as a JSON object {key_id: curve25519_b64}.
#[unsafe(no_mangle)]
pub extern "C" fn mvz_account_one_time_keys(a: *const Account, json_out: *mut *mut c_char) -> i32 {
    status((|| out_string(json_out, keys_json(obj(a, "account")?.one_time_keys())))())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_account_generate_fallback_key(a: *mut Account) -> i32 {
    status((|| {
        obj_mut(a, "account")?.generate_fallback_key();
        Ok(())
    })())
}

/// Unpublished fallback key as a JSON object {key_id: curve25519_b64}.
#[unsafe(no_mangle)]
pub extern "C" fn mvz_account_fallback_key(a: *const Account, json_out: *mut *mut c_char) -> i32 {
    status((|| out_string(json_out, keys_json(obj(a, "account")?.fallback_key())))())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_account_forget_fallback_key(a: *mut Account) -> i32 {
    status((|| {
        obj_mut(a, "account")?.forget_fallback_key();
        Ok(())
    })())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_account_mark_keys_as_published(a: *mut Account) -> i32 {
    status((|| {
        obj_mut(a, "account")?.mark_keys_as_published();
        Ok(())
    })())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_account_pickle(
    a: *const Account,
    pickle_key: *const u8,
    pickle_out: *mut *mut c_char,
) -> i32 {
    status((|| {
        let mut key = key32(pickle_key, "pickle key")?;
        let text = obj(a, "account")?.pickle().encrypt(&key);
        key.zeroize();
        out_string(pickle_out, text)
    })())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_account_unpickle(pickle: *const c_char, pickle_key: *const u8) -> *mut Account {
    let r: Result<_, i32> = (|| {
        let text = cstr(pickle, "pickle")?;
        let mut key = key32(pickle_key, "pickle key")?;
        let p = AccountPickle::from_encrypted(text, &key);
        key.zeroize();
        p.map(Account::from_pickle).or_else(|e| fail(MVZ_ERR_PICKLE, format!("{e}")))
    })();
    r.map(boxed).unwrap_or(ptr::null_mut())
}

/// Starts an Olm session to a device (claimed one-time or fallback key).
#[unsafe(no_mangle)]
pub extern "C" fn mvz_account_create_outbound_session(
    a: *const Account,
    their_identity_key: *const c_char,
    their_one_time_key: *const c_char,
) -> *mut Session {
    let r: Result<_, i32> = (|| {
        let acc = obj(a, "account")?;
        let ik = curve_key(their_identity_key, "identity key")?;
        let otk = curve_key(their_one_time_key, "one-time key")?;
        acc.create_outbound_session(OlmSessionConfig::version_1(), ik, otk)
            .or_else(|e| fail(MVZ_ERR_CRYPTO, format!("{e}")))
    })();
    r.map(boxed).unwrap_or(ptr::null_mut())
}

/// Creates an inbound session from a pre-key message (type 0), returning
/// the session and the decrypted first plaintext.  The used one-time key is
/// removed from the account, so the caller must persist the account after.
#[unsafe(no_mangle)]
pub extern "C" fn mvz_account_create_inbound_session(
    a: *mut Account,
    their_identity_key: *const c_char,
    prekey_message_b64: *const c_char,
    plaintext_out: *mut *mut u8,
    plaintext_len_out: *mut usize,
) -> *mut Session {
    let r: Result<_, i32> = (|| {
        let acc = obj_mut(a, "account")?;
        let ik = curve_key(their_identity_key, "identity key")?;
        let msg = PreKeyMessage::from_base64(cstr(prekey_message_b64, "message")?)
            .or_else(|e| fail(MVZ_ERR_DECODE, format!("pre-key message: {e}")))?;
        let res = acc
            .create_inbound_session(OlmSessionConfig::version_1(), ik, &msg)
            .or_else(|e| fail(MVZ_ERR_CRYPTO, format!("{e}")))?;
        out_bytes(plaintext_out, plaintext_len_out, res.plaintext)?;
        Ok(res.session)
    })();
    r.map(boxed).unwrap_or(ptr::null_mut())
}

// ---------------------------------------------------------------- session --

#[unsafe(no_mangle)]
pub extern "C" fn mvz_session_free(s: *mut Session) {
    free_box(s);
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_session_id(s: *const Session, id_out: *mut *mut c_char) -> i32 {
    status((|| out_string(id_out, obj(s, "session")?.session_id()))())
}

/// Returns 1 if the pre-key message belongs to this session, 0 if not.
#[unsafe(no_mangle)]
pub extern "C" fn mvz_session_matches_prekey(s: *const Session, prekey_message_b64: *const c_char) -> i32 {
    let r: Result<_, i32> = (|| {
        let sess = obj(s, "session")?;
        let msg = PreKeyMessage::from_base64(cstr(prekey_message_b64, "message")?)
            .or_else(|e| fail(MVZ_ERR_DECODE, format!("pre-key message: {e}")))?;
        Ok(if msg.session_id() == sess.session_id() { 1 } else { 0 })
    })();
    r.unwrap_or_else(|code| code)
}

/// Encrypts; writes the Olm message type (0 pre-key, 1 normal) and the
/// unpadded base64 body exactly as carried in m.room.encrypted.
#[unsafe(no_mangle)]
pub extern "C" fn mvz_session_encrypt(
    s: *mut Session,
    plaintext: *const u8,
    plaintext_len: usize,
    type_out: *mut u32,
    ciphertext_out: *mut *mut c_char,
) -> i32 {
    status((|| {
        if type_out.is_null() {
            return fail(MVZ_ERR_INVALID_ARG, "type output is NULL");
        }
        let sess = obj_mut(s, "session")?;
        let pt = bytes(plaintext, plaintext_len, "plaintext")?;
        let msg = sess.encrypt(pt).or_else(|e| fail(MVZ_ERR_CRYPTO, format!("{e}")))?;
        let (t, body) = msg.to_parts();
        // SAFETY: checked non-NULL above.
        unsafe { *type_out = t as u32 };
        out_string(ciphertext_out, base64_encode(body))
    })())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_session_decrypt(
    s: *mut Session,
    message_type: u32,
    ciphertext_b64: *const c_char,
    plaintext_out: *mut *mut u8,
    plaintext_len_out: *mut usize,
) -> i32 {
    status((|| {
        let sess = obj_mut(s, "session")?;
        let raw = base64_decode(cstr(ciphertext_b64, "ciphertext")?)
            .or_else(|e| fail(MVZ_ERR_DECODE, format!("ciphertext: {e}")))?;
        let msg = OlmMessage::from_parts(message_type as usize, &raw)
            .or_else(|e| fail(MVZ_ERR_DECODE, format!("olm message: {e}")))?;
        let pt = sess.decrypt(&msg).or_else(|e| fail(MVZ_ERR_CRYPTO, format!("{e}")))?;
        out_bytes(plaintext_out, plaintext_len_out, pt)
    })())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_session_pickle(
    s: *const Session,
    pickle_key: *const u8,
    pickle_out: *mut *mut c_char,
) -> i32 {
    status((|| {
        let mut key = key32(pickle_key, "pickle key")?;
        let text = obj(s, "session")?.pickle().encrypt(&key);
        key.zeroize();
        out_string(pickle_out, text)
    })())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_session_unpickle(pickle: *const c_char, pickle_key: *const u8) -> *mut Session {
    let r: Result<_, i32> = (|| {
        let text = cstr(pickle, "pickle")?;
        let mut key = key32(pickle_key, "pickle key")?;
        let p = SessionPickle::from_encrypted(text, &key);
        key.zeroize();
        p.map(Session::from_pickle).or_else(|e| fail(MVZ_ERR_PICKLE, format!("{e}")))
    })();
    r.map(boxed).unwrap_or(ptr::null_mut())
}

// ---------------------------------------------------- megolm (outbound) --

#[unsafe(no_mangle)]
pub extern "C" fn mvz_group_session_new() -> *mut GroupSession {
    boxed(GroupSession::new(MegolmSessionConfig::version_1()))
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_group_session_free(g: *mut GroupSession) {
    free_box(g);
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_group_session_id(g: *const GroupSession, id_out: *mut *mut c_char) -> i32 {
    status((|| out_string(id_out, obj(g, "group session")?.session_id()))())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_group_session_message_index(g: *const GroupSession) -> u32 {
    obj(g, "group session").map(|s| s.message_index()).unwrap_or(0)
}

/// The m.room_key session_key for the current ratchet position.
#[unsafe(no_mangle)]
pub extern "C" fn mvz_group_session_key(g: *const GroupSession, key_out: *mut *mut c_char) -> i32 {
    status((|| out_string(key_out, obj(g, "group session")?.session_key().to_base64()))())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_group_session_encrypt(
    g: *mut GroupSession,
    plaintext: *const u8,
    plaintext_len: usize,
    ciphertext_out: *mut *mut c_char,
) -> i32 {
    status((|| {
        let sess = obj_mut(g, "group session")?;
        let pt = bytes(plaintext, plaintext_len, "plaintext")?;
        out_string(ciphertext_out, sess.encrypt(pt).to_base64())
    })())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_group_session_pickle(
    g: *const GroupSession,
    pickle_key: *const u8,
    pickle_out: *mut *mut c_char,
) -> i32 {
    status((|| {
        let mut key = key32(pickle_key, "pickle key")?;
        let text = obj(g, "group session")?.pickle().encrypt(&key);
        key.zeroize();
        out_string(pickle_out, text)
    })())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_group_session_unpickle(pickle: *const c_char, pickle_key: *const u8) -> *mut GroupSession {
    let r: Result<_, i32> = (|| {
        let text = cstr(pickle, "pickle")?;
        let mut key = key32(pickle_key, "pickle key")?;
        let p = GroupSessionPickle::from_encrypted(text, &key);
        key.zeroize();
        p.map(GroupSession::from_pickle).or_else(|e| fail(MVZ_ERR_PICKLE, format!("{e}")))
    })();
    r.map(boxed).unwrap_or(ptr::null_mut())
}

// ----------------------------------------------------- megolm (inbound) --

/// From an m.room_key session_key (signed by the sender's Ed25519 key).
#[unsafe(no_mangle)]
pub extern "C" fn mvz_inbound_group_session_new(session_key_b64: *const c_char) -> *mut InboundGroupSession {
    let r: Result<_, i32> = (|| {
        let key = SessionKey::from_base64(cstr(session_key_b64, "session key")?)
            .or_else(|e| fail(MVZ_ERR_DECODE, format!("session key: {e}")))?;
        Ok(InboundGroupSession::new(&key, MegolmSessionConfig::version_1()))
    })();
    r.map(boxed).unwrap_or(ptr::null_mut())
}

/// From an exported (forwarded/backed-up) session key, which is NOT signed:
/// callers must apply their forwarded-key trust policy before importing.
#[unsafe(no_mangle)]
pub extern "C" fn mvz_inbound_group_session_import(exported_key_b64: *const c_char) -> *mut InboundGroupSession {
    let r: Result<_, i32> = (|| {
        let key = ExportedSessionKey::from_base64(cstr(exported_key_b64, "exported key")?)
            .or_else(|e| fail(MVZ_ERR_DECODE, format!("exported key: {e}")))?;
        Ok(InboundGroupSession::import(&key, MegolmSessionConfig::version_1()))
    })();
    r.map(boxed).unwrap_or(ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_inbound_group_session_free(g: *mut InboundGroupSession) {
    free_box(g);
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_inbound_group_session_id(g: *const InboundGroupSession, id_out: *mut *mut c_char) -> i32 {
    status((|| out_string(id_out, obj(g, "inbound group session")?.session_id()))())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_inbound_group_session_first_known_index(g: *const InboundGroupSession) -> u32 {
    obj(g, "inbound group session").map(|s| s.first_known_index()).unwrap_or(0)
}

/// Decrypts a Megolm body; the message index is returned so the caller can
/// enforce replay protection (same index, different event id => reject).
#[unsafe(no_mangle)]
pub extern "C" fn mvz_inbound_group_session_decrypt(
    g: *mut InboundGroupSession,
    ciphertext_b64: *const c_char,
    plaintext_out: *mut *mut u8,
    plaintext_len_out: *mut usize,
    message_index_out: *mut u32,
) -> i32 {
    status((|| {
        if message_index_out.is_null() {
            return fail(MVZ_ERR_INVALID_ARG, "index output is NULL");
        }
        let sess = obj_mut(g, "inbound group session")?;
        let msg = MegolmMessage::from_base64(cstr(ciphertext_b64, "ciphertext")?)
            .or_else(|e| fail(MVZ_ERR_DECODE, format!("megolm message: {e}")))?;
        let res = sess.decrypt(&msg).or_else(|e| match e {
            vodozemac::megolm::DecryptionError::UnknownMessageIndex(..) => {
                fail(MVZ_ERR_UNKNOWN_INDEX, format!("{e}"))
            }
            _ => fail(MVZ_ERR_CRYPTO, format!("{e}")),
        })?;
        // SAFETY: checked non-NULL above.
        unsafe { *message_index_out = res.message_index };
        out_bytes(plaintext_out, plaintext_len_out, res.plaintext)
    })())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_inbound_group_session_export_at(
    g: *mut InboundGroupSession,
    index: u32,
    exported_out: *mut *mut c_char,
) -> i32 {
    status((|| {
        let sess = obj_mut(g, "inbound group session")?;
        match sess.export_at(index) {
            Some(k) => out_string(exported_out, k.to_base64()),
            None => fail(MVZ_ERR_UNKNOWN_INDEX, "index precedes first known index"),
        }
    })())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_inbound_group_session_pickle(
    g: *const InboundGroupSession,
    pickle_key: *const u8,
    pickle_out: *mut *mut c_char,
) -> i32 {
    status((|| {
        let mut key = key32(pickle_key, "pickle key")?;
        let text = obj(g, "inbound group session")?.pickle().encrypt(&key);
        key.zeroize();
        out_string(pickle_out, text)
    })())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_inbound_group_session_unpickle(
    pickle: *const c_char,
    pickle_key: *const u8,
) -> *mut InboundGroupSession {
    let r: Result<_, i32> = (|| {
        let text = cstr(pickle, "pickle")?;
        let mut key = key32(pickle_key, "pickle key")?;
        let p = InboundGroupSessionPickle::from_encrypted(text, &key);
        key.zeroize();
        p.map(InboundGroupSession::from_pickle).or_else(|e| fail(MVZ_ERR_PICKLE, format!("{e}")))
    })();
    r.map(boxed).unwrap_or(ptr::null_mut())
}

// -------------------------------------------------------------------- SAS --

#[unsafe(no_mangle)]
pub extern "C" fn mvz_sas_new() -> *mut Sas {
    boxed(Sas::new())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_sas_free(s: *mut Sas) {
    free_box(s);
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_sas_public_key(s: *const Sas, key_out: *mut *mut c_char) -> i32 {
    status((|| out_string(key_out, obj(s, "sas")?.public_key().to_base64()))())
}

/// Consumes @s (always freed, even on failure) and returns the established
/// SAS, or NULL if their key is invalid or non-contributory.
#[unsafe(no_mangle)]
pub extern "C" fn mvz_sas_diffie_hellman(s: *mut Sas, their_public_key: *const c_char) -> *mut EstablishedSas {
    if s.is_null() {
        set_error("sas is NULL");
        return ptr::null_mut();
    }
    // SAFETY: s came from mvz_sas_new; ownership is transferred here.
    let sas = unsafe { Box::from_raw(s) };
    let r: Result<_, i32> = (|| {
        let key = curve_key(their_public_key, "their public key")?;
        sas.diffie_hellman(key).or_else(|e| fail(MVZ_ERR_KEY, format!("{e}")))
    })();
    r.map(boxed).unwrap_or(ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_established_sas_free(s: *mut EstablishedSas) {
    free_box(s);
}

/// Seven emoji indices (0..63) for the spec's SAS emoji table.
#[unsafe(no_mangle)]
pub extern "C" fn mvz_established_sas_emoji(s: *const EstablishedSas, info: *const c_char, out: *mut u8) -> i32 {
    status((|| {
        let sas = obj(s, "sas")?;
        let info = cstr(info, "info")?;
        if out.is_null() {
            return fail(MVZ_ERR_INVALID_ARG, "output is NULL");
        }
        let idx = sas.bytes(info).emoji_indices();
        // SAFETY: caller provides room for 7 bytes.
        unsafe { ptr::copy_nonoverlapping(idx.as_ptr(), out, 7) };
        Ok(())
    })())
}

/// Three decimal numbers (1000..9191).
#[unsafe(no_mangle)]
pub extern "C" fn mvz_established_sas_decimals(s: *const EstablishedSas, info: *const c_char, out: *mut u16) -> i32 {
    status((|| {
        let sas = obj(s, "sas")?;
        let info = cstr(info, "info")?;
        if out.is_null() {
            return fail(MVZ_ERR_INVALID_ARG, "output is NULL");
        }
        let (a, b, c) = sas.bytes(info).decimals();
        // SAFETY: caller provides room for 3 u16.
        unsafe {
            *out = a;
            *out.add(1) = b;
            *out.add(2) = c;
        }
        Ok(())
    })())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_established_sas_calculate_mac(
    s: *const EstablishedSas,
    input: *const c_char,
    info: *const c_char,
    mac_out: *mut *mut c_char,
) -> i32 {
    status((|| {
        let sas = obj(s, "sas")?;
        let mac = sas.calculate_mac(cstr(input, "input")?, cstr(info, "info")?);
        out_string(mac_out, mac.to_base64())
    })())
}

/// Constant-time MAC check; MVZ_OK if valid, MVZ_ERR_SIGNATURE if not.
#[unsafe(no_mangle)]
pub extern "C" fn mvz_established_sas_verify_mac(
    s: *const EstablishedSas,
    input: *const c_char,
    info: *const c_char,
    mac_b64: *const c_char,
) -> i32 {
    status((|| {
        let sas = obj(s, "sas")?;
        let mac = Mac::from_base64(cstr(mac_b64, "mac")?)
            .or_else(|e| fail(MVZ_ERR_DECODE, format!("mac: {e}")))?;
        sas.verify_mac(cstr(input, "input")?, cstr(info, "info")?, &mac)
            .or_else(|e| fail(MVZ_ERR_SIGNATURE, format!("{e}")))
    })())
}

// ------------------------------------------------------------ pk (backup) --

#[unsafe(no_mangle)]
pub extern "C" fn mvz_pk_decryption_new() -> *mut PkDecryption {
    boxed(PkDecryption::new())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_pk_decryption_from_secret_key(secret_key: *const u8) -> *mut PkDecryption {
    match key32(secret_key, "secret key") {
        Ok(mut k) => {
            let d = PkDecryption::from_key(Curve25519SecretKey::from_slice(&k));
            k.zeroize();
            boxed(d)
        }
        Err(_) => ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_pk_decryption_free(d: *mut PkDecryption) {
    free_box(d);
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_pk_decryption_public_key(d: *const PkDecryption, key_out: *mut *mut c_char) -> i32 {
    status((|| out_string(key_out, obj(d, "pk decryption")?.public_key().to_base64()))())
}

/// Copies the 32-byte secret key into @out (for SSSS storage).
#[unsafe(no_mangle)]
pub extern "C" fn mvz_pk_decryption_secret_key(d: *const PkDecryption, out: *mut u8) -> i32 {
    status((|| {
        let dec = obj(d, "pk decryption")?;
        if out.is_null() {
            return fail(MVZ_ERR_INVALID_ARG, "output is NULL");
        }
        // to_bytes() is a copy of the secret key in a Box of our own;
        // vodozemac zeroizes its key on drop, but this copy is ours to
        // wipe (VENTURE #831).
        let mut k = dec.secret_key().to_bytes();
        // SAFETY: caller provides 32 bytes.
        unsafe { ptr::copy_nonoverlapping(k.as_ptr(), out, 32) };
        k.zeroize();
        Ok(())
    })())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_pk_decryption_decrypt(
    d: *const PkDecryption,
    ciphertext_b64: *const c_char,
    mac_b64: *const c_char,
    ephemeral_b64: *const c_char,
    plaintext_out: *mut *mut u8,
    plaintext_len_out: *mut usize,
) -> i32 {
    status((|| {
        let dec = obj(d, "pk decryption")?;
        let msg = PkMessage::from_base64(
            cstr(ciphertext_b64, "ciphertext")?,
            cstr(mac_b64, "mac")?,
            cstr(ephemeral_b64, "ephemeral")?,
        )
        .or_else(|e| fail(MVZ_ERR_DECODE, format!("{e}")))?;
        let pt = dec.decrypt(&msg).or_else(|e| fail(MVZ_ERR_CRYPTO, format!("{e}")))?;
        out_bytes(plaintext_out, plaintext_len_out, pt)
    })())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_pk_encrypt(
    public_key_b64: *const c_char,
    plaintext: *const u8,
    plaintext_len: usize,
    ciphertext_out: *mut *mut c_char,
    mac_out: *mut *mut c_char,
    ephemeral_out: *mut *mut c_char,
) -> i32 {
    status((|| {
        let key = curve_key(public_key_b64, "public key")?;
        let pt = bytes(plaintext, plaintext_len, "plaintext")?;
        let msg = PkEncryption::from_key(key)
            .encrypt(pt)
            .or_else(|e| fail(MVZ_ERR_CRYPTO, format!("{e}")))?;
        out_string(ciphertext_out, base64_encode(&msg.ciphertext))?;
        out_string(mac_out, base64_encode(&msg.mac))?;
        out_string(ephemeral_out, msg.ephemeral_key.to_base64())
    })())
}

// ------------------------------------------------------ dehydrated device --

/// Encrypts a fresh account as an MSC3814 dehydrated device with the
/// 32-byte `key` (ChaCha20-Poly1305, vodozemac's dehydrated-device pickle).
/// Writes the unpadded base64 ciphertext and 12-byte nonce.  The account
/// must not have Olm sessions (the format does not store them).
#[unsafe(no_mangle)]
pub extern "C" fn mvz_account_to_dehydrated_device(
    a: *const Account,
    key: *const u8,
    ciphertext_out: *mut *mut c_char,
    nonce_out: *mut *mut c_char,
) -> i32 {
    status((|| {
        let acc = obj(a, "account")?;
        let mut k = key32(key, "dehydration key")?;
        let res = acc.to_dehydrated_device(&k);
        k.zeroize();
        let res = res.or_else(|e| fail(MVZ_ERR_PICKLE, format!("{e}")))?;
        out_string(ciphertext_out, res.ciphertext)?;
        out_string(nonce_out, res.nonce)
    })())
}

/// Decrypts an MSC3814 dehydrated device back into an account.  A wrong
/// key, a tampered ciphertext or a bad nonce all fail with MVZ_ERR_PICKLE.
#[unsafe(no_mangle)]
pub extern "C" fn mvz_account_from_dehydrated_device(
    ciphertext: *const c_char,
    nonce: *const c_char,
    key: *const u8,
) -> *mut Account {
    let r: Result<_, i32> = (|| {
        let ct = cstr(ciphertext, "ciphertext")?;
        let n = cstr(nonce, "nonce")?;
        let mut k = key32(key, "dehydration key")?;
        let acc = Account::from_dehydrated_device(ct, n, &k);
        k.zeroize();
        acc.or_else(|e| fail(MVZ_ERR_PICKLE, format!("{e}")))
    })();
    r.map(boxed).unwrap_or(ptr::null_mut())
}

// ------------------------------------------------------------------ HPKE --
//
// The MSC4388 secure channel (sign in with QR): HPKE base mode with
// DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305, info
// "MATRIX_QR_CODE_LOGIN", bidirectional per RFC 9458.  One opaque handle
// walks through the states below; a transition consumes the old state, so
// a failed transition leaves the handle Spent (every later call fails).
//
//   generator (QR shown):  Recipient --accept--> RecipientUni --respond--> Established
//   scanner   (QR read):   Sender    --initiate--> SenderUni --finish--> Established

const QR_LOGIN_INFO: &str = "MATRIX_QR_CODE_LOGIN";

pub enum MvzHpke {
    Recipient(HpkeRecipientChannel),
    RecipientUni(UnidirectionalRecipientChannel),
    Sender(HpkeSenderChannel),
    SenderUni(UnidirectionalSenderChannel),
    Established(EstablishedHpkeChannel),
    Spent,
}

fn hpke_take<'a>(h: *mut MvzHpke) -> Result<(&'a mut MvzHpke, MvzHpke), i32> {
    let slot: &'a mut MvzHpke = obj_mut(h, "hpke channel")?;
    let state = std::mem::replace(slot, MvzHpke::Spent);
    Ok((slot, state))
}

fn wrong_state<T>() -> Result<T, i32> {
    fail(MVZ_ERR_INVALID_ARG, "the channel is not in the state this call needs")
}

/// A generator (recipient) channel with a fresh ephemeral key.
#[unsafe(no_mangle)]
pub extern "C" fn mvz_hpke_new_recipient() -> *mut MvzHpke {
    boxed(MvzHpke::Recipient(HpkeRecipientChannel::with_info(QR_LOGIN_INFO)))
}

/// A scanner (sender) channel; its ephemeral key is made by `initiate`.
#[unsafe(no_mangle)]
pub extern "C" fn mvz_hpke_new_sender() -> *mut MvzHpke {
    boxed(MvzHpke::Sender(HpkeSenderChannel::with_info(QR_LOGIN_INFO)))
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_hpke_free(h: *mut MvzHpke) {
    free_box(h);
}

/// Our ephemeral public key (generator before and after establishment, or
/// either side once established), unpadded base64.
#[unsafe(no_mangle)]
pub extern "C" fn mvz_hpke_public_key(h: *const MvzHpke, key_out: *mut *mut c_char) -> i32 {
    status((|| {
        let key = match obj(h, "hpke channel")? {
            MvzHpke::Recipient(r) => r.public_key(),
            MvzHpke::Established(c) => c.public_key(),
            _ => return wrong_state(),
        };
        out_string(key_out, key.to_base64())
    })())
}

/// Scanner: encapsulates to the generator's key and seals `plaintext`;
/// writes the initial message (base64 of enc || ciphertext).
#[unsafe(no_mangle)]
pub extern "C" fn mvz_hpke_sender_initiate(
    h: *mut MvzHpke,
    their_public_key: *const c_char,
    plaintext: *const u8,
    plaintext_len: usize,
    aad: *const u8,
    aad_len: usize,
    message_out: *mut *mut c_char,
) -> i32 {
    status((|| {
        let (slot, state) = hpke_take(h)?;
        let MvzHpke::Sender(sender) = state else { return wrong_state() };
        let key = curve_key(their_public_key, "their public key")?;
        let pt = bytes(plaintext, plaintext_len, "plaintext")?;
        let ad = bytes(aad, aad_len, "aad")?;
        let res = sender
            .establish_channel(key, pt, ad)
            .or_else(|e| fail(MVZ_ERR_CRYPTO, format!("{e}")))?;
        out_string(message_out, res.message.encode())?;
        *slot = MvzHpke::SenderUni(res.channel);
        Ok(())
    })())
}

/// Generator: opens the scanner's initial message.
#[unsafe(no_mangle)]
pub extern "C" fn mvz_hpke_recipient_accept(
    h: *mut MvzHpke,
    message_b64: *const c_char,
    aad: *const u8,
    aad_len: usize,
    plaintext_out: *mut *mut u8,
    plaintext_len_out: *mut usize,
) -> i32 {
    status((|| {
        let (slot, state) = hpke_take(h)?;
        let MvzHpke::Recipient(recipient) = state else { return wrong_state() };
        let msg = HpkeInitialMessage::decode(cstr(message_b64, "message")?)
            .or_else(|e| fail(MVZ_ERR_DECODE, format!("initial message: {e}")))?;
        let ad = bytes(aad, aad_len, "aad")?;
        let res = recipient
            .establish_channel(&msg, ad)
            .or_else(|e| fail(MVZ_ERR_CRYPTO, format!("{e}")))?;
        out_bytes(plaintext_out, plaintext_len_out, res.message)?;
        *slot = MvzHpke::RecipientUni(res.channel);
        Ok(())
    })())
}

/// Generator: seals the initial response, establishing the channel.
#[unsafe(no_mangle)]
pub extern "C" fn mvz_hpke_recipient_respond(
    h: *mut MvzHpke,
    plaintext: *const u8,
    plaintext_len: usize,
    aad: *const u8,
    aad_len: usize,
    message_out: *mut *mut c_char,
) -> i32 {
    status((|| {
        let (slot, state) = hpke_take(h)?;
        let MvzHpke::RecipientUni(uni) = state else { return wrong_state() };
        let pt = bytes(plaintext, plaintext_len, "plaintext")?;
        let ad = bytes(aad, aad_len, "aad")?;
        let res = uni.establish_bidirectional_channel(pt, ad);
        out_string(message_out, res.message.encode())?;
        *slot = MvzHpke::Established(res.channel);
        Ok(())
    })())
}

/// Scanner: opens the generator's initial response, establishing the channel.
#[unsafe(no_mangle)]
pub extern "C" fn mvz_hpke_sender_finish(
    h: *mut MvzHpke,
    message_b64: *const c_char,
    aad: *const u8,
    aad_len: usize,
    plaintext_out: *mut *mut u8,
    plaintext_len_out: *mut usize,
) -> i32 {
    status((|| {
        let (slot, state) = hpke_take(h)?;
        let MvzHpke::SenderUni(uni) = state else { return wrong_state() };
        let msg = HpkeInitialResponse::decode(cstr(message_b64, "message")?)
            .or_else(|e| fail(MVZ_ERR_DECODE, format!("initial response: {e}")))?;
        let ad = bytes(aad, aad_len, "aad")?;
        let res = uni
            .establish_bidirectional_channel(&msg, ad)
            .or_else(|e| fail(MVZ_ERR_CRYPTO, format!("{e}")))?;
        out_bytes(plaintext_out, plaintext_len_out, res.message)?;
        *slot = MvzHpke::Established(res.channel);
        Ok(())
    })())
}

/// The two raw check-code bytes of an established channel.
#[unsafe(no_mangle)]
pub extern "C" fn mvz_hpke_check_code(h: *const MvzHpke, out: *mut u8) -> i32 {
    status((|| {
        let MvzHpke::Established(c) = obj(h, "hpke channel")? else { return wrong_state() };
        if out.is_null() {
            return fail(MVZ_ERR_INVALID_ARG, "output pointer is NULL");
        }
        let b = c.check_code().as_bytes();
        // SAFETY: caller provides 2 writable bytes.
        unsafe { std::ptr::copy_nonoverlapping(b.as_ptr(), out, 2) };
        Ok(())
    })())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_hpke_seal(
    h: *mut MvzHpke,
    plaintext: *const u8,
    plaintext_len: usize,
    aad: *const u8,
    aad_len: usize,
    message_out: *mut *mut c_char,
) -> i32 {
    status((|| {
        let MvzHpke::Established(c) = obj_mut(h, "hpke channel")? else { return wrong_state() };
        let pt = bytes(plaintext, plaintext_len, "plaintext")?;
        let ad = bytes(aad, aad_len, "aad")?;
        out_string(message_out, c.seal(pt, ad).encode())
    })())
}

#[unsafe(no_mangle)]
pub extern "C" fn mvz_hpke_open(
    h: *mut MvzHpke,
    message_b64: *const c_char,
    aad: *const u8,
    aad_len: usize,
    plaintext_out: *mut *mut u8,
    plaintext_len_out: *mut usize,
) -> i32 {
    status((|| {
        let MvzHpke::Established(c) = obj_mut(h, "hpke channel")? else { return wrong_state() };
        let msg = HpkeMessage::decode(cstr(message_b64, "message")?)
            .or_else(|e| fail(MVZ_ERR_DECODE, format!("message: {e}")))?;
        let ad = bytes(aad, aad_len, "aad")?;
        let pt = c.open(&msg, ad).or_else(|e| fail(MVZ_ERR_CRYPTO, format!("{e}")))?;
        out_bytes(plaintext_out, plaintext_len_out, pt)
    })())
}
