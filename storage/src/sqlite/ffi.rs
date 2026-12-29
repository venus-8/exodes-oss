//! The binding to `libsqlite3`. Every `unsafe` of the implementation is here.

use std::ffi::{c_char, c_int, c_void, CString};
use std::fs::OpenOptions;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::ptr;
use std::slice;

use crate::api::Error;

#[repr(C)]
struct Sqlite3 {
    _private: [u8; 0],
}

#[repr(C)]
struct Sqlite3Stmt {
    _private: [u8; 0],
}

unsafe extern "C" {
    fn sqlite3_open_v2(
        filename: *const c_char,
        db: *mut *mut Sqlite3,
        flags: c_int,
        vfs: *const c_char,
    ) -> c_int;
    fn sqlite3_close(db: *mut Sqlite3) -> c_int;
    fn sqlite3_busy_timeout(db: *mut Sqlite3, milliseconds: c_int) -> c_int;
    fn sqlite3_exec(
        db: *mut Sqlite3,
        sql: *const c_char,
        callback: *const c_void,
        argument: *mut c_void,
        message: *mut *mut c_char,
    ) -> c_int;
    fn sqlite3_prepare_v2(
        db: *mut Sqlite3,
        sql: *const c_char,
        length: c_int,
        statement: *mut *mut Sqlite3Stmt,
        tail: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_bind_null(statement: *mut Sqlite3Stmt, index: c_int) -> c_int;
    fn sqlite3_bind_int64(statement: *mut Sqlite3Stmt, index: c_int, value: i64) -> c_int;
    // The last argument is a C function pointer; it is declared as the integer of the same size,
    // because the one value passed, SQLITE_TRANSIENT, is -1 and no function.
    fn sqlite3_bind_text(
        statement: *mut Sqlite3Stmt,
        index: c_int,
        text: *const c_char,
        length: c_int,
        destructor: isize,
    ) -> c_int;
    fn sqlite3_bind_blob(
        statement: *mut Sqlite3Stmt,
        index: c_int,
        data: *const c_void,
        length: c_int,
        destructor: isize,
    ) -> c_int;
    fn sqlite3_bind_zeroblob(statement: *mut Sqlite3Stmt, index: c_int, length: c_int) -> c_int;
    fn sqlite3_step(statement: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_finalize(statement: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_column_type(statement: *mut Sqlite3Stmt, column: c_int) -> c_int;
    fn sqlite3_column_int64(statement: *mut Sqlite3Stmt, column: c_int) -> i64;
    fn sqlite3_column_text(statement: *mut Sqlite3Stmt, column: c_int) -> *const u8;
    fn sqlite3_column_blob(statement: *mut Sqlite3Stmt, column: c_int) -> *const c_void;
    fn sqlite3_column_bytes(statement: *mut Sqlite3Stmt, column: c_int) -> c_int;
    fn sqlite3_changes(db: *mut Sqlite3) -> c_int;
    fn sqlite3_last_insert_rowid(db: *mut Sqlite3) -> i64;
}

const OK: c_int = 0;
const CORRUPT: c_int = 11;
const CONSTRAINT: c_int = 19;
const NOT_A_DATABASE: c_int = 26;
const ROW: c_int = 100;
const DONE: c_int = 101;
const OPEN_READWRITE: c_int = 2;
const TYPE_NULL: c_int = 5;
const TRANSIENT: isize = -1;
const BUSY_MILLISECONDS: c_int = 5000;

fn failure(code: c_int) -> Error {
    match code {
        CONSTRAINT => Error::Conflict,
        CORRUPT | NOT_A_DATABASE => Error::Corrupt,
        _ => Error::Unavailable,
    }
}

fn check(code: c_int) -> Result<(), Error> {
    if code == OK {
        Ok(())
    } else {
        Err(failure(code))
    }
}

/// A value to bind to a `?`.
#[derive(Clone, Copy)]
pub(super) enum Value<'a> {
    Null,
    Int(i64),
    Text(&'a str),
    Blob(&'a [u8]),
}

impl<'a> Value<'a> {
    pub(super) fn opt_int(value: Option<i64>) -> Self {
        match value {
            Some(value) => Value::Int(value),
            None => Value::Null,
        }
    }

    pub(super) fn opt_text(value: Option<&'a str>) -> Self {
        match value {
            Some(value) => Value::Text(value),
            None => Value::Null,
        }
    }
}

/// One connection. Drop closes it.
pub(super) struct Database {
    raw: *mut Sqlite3,
}

// SAFETY: a connection is not tied to the thread that opened it. It has no `Sync`, so only one
// thread uses it at a time; the stores share it through a `Mutex`.
unsafe impl Send for Database {}

impl Database {
    /// Opens the file, creating it with mode 0600, and brings its schema up to date. The schema
    /// version is the number of migrations applied; each migration sets it itself. A file with a
    /// higher version than `migrations` reaches is a `Conflict` and is not changed.
    pub(super) fn open(path: &Path, migrations: &[&str]) -> Result<Database, Error> {
        // `create_new`, so that an existing database is never opened here: closing a second
        // descriptor of a database file drops the locks that this process holds on it.
        match OpenOptions::new().write(true).create_new(true).mode(0o600).open(path) {
            Ok(file) => drop(file),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(Error::Unavailable),
        }
        let name = CString::new(path.as_os_str().as_bytes()).map_err(|_| Error::Unavailable)?;
        let mut raw: *mut Sqlite3 = ptr::null_mut();
        // SAFETY: `name` is NUL-terminated and lives through the call, `raw` is a valid place for
        // the handle, and a null VFS name is the default one.
        let code = unsafe { sqlite3_open_v2(name.as_ptr(), &mut raw, OPEN_READWRITE, ptr::null()) };
        if raw.is_null() {
            return Err(Error::Unavailable);
        }
        // A failed open still returns a handle, which the drop closes.
        let db = Database { raw };
        check(code)?;
        // SAFETY: `db.raw` is the open connection.
        check(unsafe { sqlite3_busy_timeout(db.raw, BUSY_MILLISECONDS) })?;
        if db.schema_version()? > migrations.len() as i64 {
            return Err(Error::Conflict);
        }
        db.use_write_ahead_log()?;
        db.script("PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;")?;
        db.migrate(migrations)?;
        Ok(db)
    }

    fn use_write_ahead_log(&self) -> Result<(), Error> {
        let mut statement = self.query("PRAGMA journal_mode = WAL", &[])?;
        // The pragma answers with the mode in force, which stays the old one if it cannot change.
        if statement.step()? && statement.text(0)? == "wal" {
            Ok(())
        } else {
            Err(Error::Unavailable)
        }
    }

    fn schema_version(&self) -> Result<i64, Error> {
        let mut statement = self.query("PRAGMA user_version", &[])?;
        if statement.step()? {
            Ok(statement.int(0))
        } else {
            Err(Error::Corrupt)
        }
    }

    fn migrate(&self, migrations: &[&str]) -> Result<(), Error> {
        let transaction = self.begin()?;
        let version = self.schema_version()?;
        if version < 0 || version > migrations.len() as i64 {
            return Err(Error::Conflict);
        }
        for migration in migrations.iter().skip(version as usize) {
            self.script(migration)?;
        }
        transaction.commit()
    }

    /// Runs trusted statements that take no values.
    pub(super) fn script(&self, sql: &str) -> Result<(), Error> {
        let sql = CString::new(sql).map_err(|_| Error::Unavailable)?;
        // SAFETY: `self.raw` is open and `sql` is NUL-terminated. With no callback the argument is
        // unused, and a null message pointer asks for no message.
        check(unsafe {
            sqlite3_exec(self.raw, sql.as_ptr(), ptr::null(), ptr::null_mut(), ptr::null_mut())
        })
    }

    /// Prepares one statement and binds `values` to its `?`s in order.
    pub(super) fn query(&self, sql: &str, values: &[Value]) -> Result<Statement<'_>, Error> {
        let length = c_int::try_from(sql.len()).map_err(|_| Error::Unavailable)?;
        let mut raw: *mut Sqlite3Stmt = ptr::null_mut();
        // SAFETY: `self.raw` is open, `sql` has `length` bytes, which are all that is read, `raw`
        // is a valid place for the statement, and a null tail is not written.
        let code = unsafe {
            sqlite3_prepare_v2(self.raw, sql.as_ptr().cast::<c_char>(), length, &mut raw, ptr::null_mut())
        };
        check(code)?;
        if raw.is_null() {
            return Err(Error::Unavailable);
        }
        // From here the drop finalizes, also when a bind fails.
        let statement = Statement { raw, database: self };
        let mut index: c_int = 1;
        for value in values {
            statement.bind(index, *value)?;
            index += 1;
        }
        Ok(statement)
    }

    /// Runs one statement and returns the number of rows that it changed.
    pub(super) fn run(&self, sql: &str, values: &[Value]) -> Result<u64, Error> {
        let mut statement = self.query(sql, values)?;
        while statement.step()? {}
        // SAFETY: `self.raw` is open.
        let changed = unsafe { sqlite3_changes(self.raw) };
        Ok(changed.max(0) as u64)
    }

    pub(super) fn last_insert_id(&self) -> i64 {
        // SAFETY: `self.raw` is open.
        unsafe { sqlite3_last_insert_rowid(self.raw) }
    }

    /// Takes the write lock at once. Dropping the transaction without `commit` rolls it back.
    pub(super) fn begin(&self) -> Result<Transaction<'_>, Error> {
        self.script("BEGIN IMMEDIATE")?;
        Ok(Transaction { database: self, committed: false })
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        // SAFETY: `raw` came from `sqlite3_open_v2` and is closed once. No statement is left,
        // since each one borrows the database.
        unsafe { sqlite3_close(self.raw) };
    }
}

pub(super) struct Transaction<'d> {
    database: &'d Database,
    committed: bool,
}

impl<'d> Transaction<'d> {
    pub(super) fn commit(mut self) -> Result<(), Error> {
        self.database.script("COMMIT")?;
        self.committed = true;
        Ok(())
    }
}

impl<'d> Drop for Transaction<'d> {
    fn drop(&mut self) {
        if !self.committed {
            // A failed rollback leaves the next `BEGIN` to fail, which refuses further writes.
            let _ = self.database.script("ROLLBACK");
        }
    }
}

/// A prepared statement. Drop finalizes it.
pub(super) struct Statement<'d> {
    raw: *mut Sqlite3Stmt,
    database: &'d Database,
}

impl<'d> Statement<'d> {
    fn bind(&self, index: c_int, value: Value) -> Result<(), Error> {
        // SAFETY (all arms): `raw` is a live statement. SQLite checks the index. TRANSIENT makes
        // it copy text and blobs before the call returns, so they need not outlive it.
        let code = match value {
            Value::Null => unsafe { sqlite3_bind_null(self.raw, index) },
            Value::Int(number) => unsafe { sqlite3_bind_int64(self.raw, index, number) },
            Value::Text(text) => {
                let length = c_int::try_from(text.len()).map_err(|_| Error::Unavailable)?;
                // A null pointer would bind NULL, so empty text points at a NUL.
                let start = if text.is_empty() { b"\0".as_ptr() } else { text.as_ptr() };
                unsafe {
                    sqlite3_bind_text(self.raw, index, start.cast::<c_char>(), length, TRANSIENT)
                }
            }
            Value::Blob(bytes) => {
                let length = c_int::try_from(bytes.len()).map_err(|_| Error::Unavailable)?;
                if bytes.is_empty() {
                    unsafe { sqlite3_bind_zeroblob(self.raw, index, 0) }
                } else {
                    unsafe {
                        sqlite3_bind_blob(
                            self.raw,
                            index,
                            bytes.as_ptr().cast::<c_void>(),
                            length,
                            TRANSIENT,
                        )
                    }
                }
            }
        };
        check(code)
    }

    /// Moves to the next row; false after the last one.
    pub(super) fn step(&mut self) -> Result<bool, Error> {
        // SAFETY: `raw` is a live statement of an open connection.
        match unsafe { sqlite3_step(self.raw) } {
            ROW => Ok(true),
            DONE => Ok(false),
            code => Err(failure(code)),
        }
    }

    pub(super) fn is_null(&self, column: c_int) -> bool {
        // SAFETY: `raw` is a live statement; a column that does not exist reads as NULL.
        unsafe { sqlite3_column_type(self.raw, column) == TYPE_NULL }
    }

    pub(super) fn int(&self, column: c_int) -> i64 {
        // SAFETY: as in `is_null`.
        unsafe { sqlite3_column_int64(self.raw, column) }
    }

    pub(super) fn opt_int(&self, column: c_int) -> Option<i64> {
        if self.is_null(column) {
            None
        } else {
            Some(self.int(column))
        }
    }

    /// A copy of the column's bytes, taken before the statement moves on.
    fn copy(&self, column: c_int, start: *const u8) -> Result<Vec<u8>, Error> {
        // SAFETY: `raw` is a live statement. The length is asked after the pointer, as SQLite
        // requires, and belongs to it.
        let length = unsafe { sqlite3_column_bytes(self.raw, column) };
        if length == 0 {
            return Ok(Vec::new());
        }
        if start.is_null() || length < 0 {
            return Err(Error::Unavailable);
        }
        // SAFETY: `start` points at `length` bytes that stay until the next step, type conversion
        // or finalize of this statement, and they are copied before any of those.
        let bytes: &[u8] = unsafe { slice::from_raw_parts(start, length as usize) };
        Ok(bytes.to_vec())
    }

    /// The bytes of a column that holds a value; NULL is corrupt data.
    pub(super) fn blob(&self, column: c_int) -> Result<Vec<u8>, Error> {
        if self.is_null(column) {
            return Err(Error::Corrupt);
        }
        // SAFETY: `raw` is a live statement that is on a row.
        let start = unsafe { sqlite3_column_blob(self.raw, column) };
        self.copy(column, start.cast::<u8>())
    }

    pub(super) fn text(&self, column: c_int) -> Result<String, Error> {
        if self.is_null(column) {
            return Err(Error::Corrupt);
        }
        // SAFETY: as in `blob`.
        let start = unsafe { sqlite3_column_text(self.raw, column) };
        String::from_utf8(self.copy(column, start)?).map_err(|_| Error::Corrupt)
    }

    pub(super) fn opt_text(&self, column: c_int) -> Result<Option<String>, Error> {
        if self.is_null(column) {
            Ok(None)
        } else {
            self.text(column).map(Some)
        }
    }
}

impl<'d> Drop for Statement<'d> {
    fn drop(&mut self) {
        // SAFETY: `raw` came from a successful prepare and is finalized once. The result repeats
        // the error of the last step, which was already returned.
        unsafe { sqlite3_finalize(self.raw) };
    }
}
