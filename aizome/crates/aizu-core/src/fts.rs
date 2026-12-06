//! Registers a compatible `signal_tokenizer` FTS5 tokenizer on a `rusqlite` SQLCipher
//! connection so Signal-Desktop's `messages_fts` table and `messages_on_{insert,update,delete}`
//! triggers work seamlessly in pure Rust without `@signalapp/sqlcipher`'s custom build.

use std::ffi::{CStr, CString, c_char, c_int, c_void};

use rusqlite::Connection;
use rusqlite::ffi;

#[repr(C)]
struct Fts5Tokenizer {
    _unused: [u8; 0],
}

type XTokenizeCallback = unsafe extern "C" fn(
    p_ctx: *mut c_void,
    tflags: c_int,
    p_token: *const c_char,
    n_token: c_int,
    i_start: c_int,
    i_end: c_int,
) -> c_int;

#[repr(C)]
struct Fts5TokenizerVtable {
    x_create: unsafe extern "C" fn(
        p_ctx: *mut c_void,
        az_arg: *mut *const c_char,
        n_arg: c_int,
        pp_out: *mut *mut Fts5Tokenizer,
    ) -> c_int,
    x_delete: unsafe extern "C" fn(p_tok: *mut Fts5Tokenizer),
    x_tokenize: unsafe extern "C" fn(
        p_tok: *mut Fts5Tokenizer,
        p_ctx: *mut c_void,
        flags: c_int,
        p_text: *const c_char,
        n_text: c_int,
        x_token: XTokenizeCallback,
    ) -> c_int,
}

#[repr(C)]
struct Fts5Api {
    i_version: c_int,
    x_create_tokenizer: unsafe extern "C" fn(
        p_api: *mut Fts5Api,
        z_name: *const c_char,
        p_context: *mut c_void,
        p_tokenizer: *mut Fts5TokenizerVtable,
        x_destroy: Option<unsafe extern "C" fn(*mut c_void)>,
    ) -> c_int,
}

static mut DUMMY_TOKENIZER: u8 = 0;

unsafe extern "C" fn tok_create(
    _p_ctx: *mut c_void,
    _az_arg: *mut *const c_char,
    _n_arg: c_int,
    pp_out: *mut *mut Fts5Tokenizer,
) -> c_int {
    unsafe {
        *pp_out = (&raw mut DUMMY_TOKENIZER) as *mut Fts5Tokenizer;
    }
    ffi::SQLITE_OK
}

unsafe extern "C" fn tok_delete(_p_tok: *mut Fts5Tokenizer) {}

/// Simple Unicode word tokenizer matching Signal-Desktop's `signal_tokenizer`:
/// emits lowercased alphanumeric/emoji word spans separated by whitespace or punctuation.
unsafe extern "C" fn tok_tokenize(
    _p_tok: *mut Fts5Tokenizer,
    p_ctx: *mut c_void,
    _flags: c_int,
    p_text: *const c_char,
    n_text: c_int,
    x_token: XTokenizeCallback,
) -> c_int {
    if p_text.is_null() || n_text <= 0 {
        return ffi::SQLITE_OK;
    }
    let bytes = unsafe { std::slice::from_raw_parts(p_text as *const u8, n_text as usize) };
    let mut token_start: Option<usize> = None;
    let mut token_buf = String::new();
    let mut base_off = 0usize;

    // Walk raw UTF-8 chunks so `i_start` and `i_end` always match exact byte offsets
    // within `0..=bytes.len()`, even if invalid UTF-8 bytes are present.
    for chunk in bytes.utf8_chunks() {
        let valid = chunk.valid();
        for (rel_idx, ch) in valid.char_indices() {
            let idx = base_off + rel_idx;
            let is_word = ch.is_alphanumeric() || ch == '_' || ch == '\'';
            if is_word {
                if token_start.is_none() {
                    token_start = Some(idx);
                    token_buf.clear();
                }
                for lc in ch.to_lowercase() {
                    token_buf.push(lc);
                }
            } else if let Some(start) = token_start.take() {
                if !token_buf.is_empty() {
                    let rc = unsafe {
                        x_token(
                            p_ctx,
                            0,
                            token_buf.as_ptr() as *const c_char,
                            token_buf.len() as c_int,
                            start as c_int,
                            idx as c_int,
                        )
                    };
                    if rc != ffi::SQLITE_OK {
                        return rc;
                    }
                }
                token_buf.clear();
            }
        }
        base_off += valid.len();
        let invalid = chunk.invalid();
        if !invalid.is_empty() {
            if let Some(start) = token_start.take()
                && !token_buf.is_empty()
            {
                let rc = unsafe {
                    x_token(
                        p_ctx,
                        0,
                        token_buf.as_ptr() as *const c_char,
                        token_buf.len() as c_int,
                        start as c_int,
                        base_off as c_int,
                    )
                };
                if rc != ffi::SQLITE_OK {
                    return rc;
                }
                token_buf.clear();
            }
            base_off += invalid.len();
        }
    }

    if let Some(start) = token_start
        && !token_buf.is_empty()
    {
        let rc = unsafe {
            x_token(
                p_ctx,
                0,
                token_buf.as_ptr() as *const c_char,
                token_buf.len() as c_int,
                start as c_int,
                bytes.len() as c_int,
            )
        };
        if rc != ffi::SQLITE_OK {
            return rc;
        }
    }

    ffi::SQLITE_OK
}

static mut SIGNAL_TOKENIZER_VTABLE: Fts5TokenizerVtable = Fts5TokenizerVtable {
    x_create: tok_create,
    x_delete: tok_delete,
    x_tokenize: tok_tokenize,
};

/// Register `signal_tokenizer` on `conn` via SQLite's `fts5()` pointer interface.
pub fn register_signal_tokenizer(conn: &Connection) -> Result<(), String> {
    let mut api_ptr: *mut Fts5Api = std::ptr::null_mut();
    let sql = CString::new("SELECT fts5(?1)").unwrap();
    let ptr_type = CString::new("fts5_api_ptr").unwrap();
    let tok_name = CString::new("signal_tokenizer").unwrap();

    unsafe {
        let db = conn.handle();
        let mut stmt: *mut ffi::sqlite3_stmt = std::ptr::null_mut();
        let rc = ffi::sqlite3_prepare_v2(db, sql.as_ptr(), -1, &mut stmt, std::ptr::null_mut());
        if rc != ffi::SQLITE_OK {
            let msg = CStr::from_ptr(ffi::sqlite3_errmsg(db)).to_string_lossy().into_owned();
            return Err(format!("fts5 prepare failed: {msg}"));
        }

        let rc = ffi::sqlite3_bind_pointer(
            stmt,
            1,
            (&mut api_ptr as *mut *mut Fts5Api) as *mut c_void,
            ptr_type.as_ptr(),
            None,
        );
        if rc != ffi::SQLITE_OK {
            ffi::sqlite3_finalize(stmt);
            return Err(format!("fts5 bind_pointer failed (rc={rc})"));
        }

        ffi::sqlite3_step(stmt);
        ffi::sqlite3_finalize(stmt);

        if api_ptr.is_null() {
            return Err("fts5_api pointer was null (FTS5 not enabled?)".into());
        }

        let rc = ((*api_ptr).x_create_tokenizer)(
            api_ptr,
            tok_name.as_ptr(),
            std::ptr::null_mut(),
            &raw mut SIGNAL_TOKENIZER_VTABLE,
            None,
        );
        if rc != ffi::SQLITE_OK {
            return Err(format!("xCreateTokenizer(signal_tokenizer) failed (rc={rc})"));
        }
    }

    Ok(())
}
