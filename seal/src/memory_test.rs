//! What a sealed process and the database files still hold. A separate process is unsealed, opens a
//! stored value and is sealed; this one, which knows the key, the shares and the value, then looks
//! for them through the other's whole memory.
//!
//! The other process is this test program run again. It gets the share texts over a pipe, read
//! straight into the secure heap, so that the test itself leaves no copy there. Its one difference
//! from a server is that it lets itself be dumped again, or nothing but root could read it.

use std::fs::File;
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Arc;

use envelope::{PublicKey, Secret};
use storage::sqlite::SqliteSecretStore;
use storage::*;

use crate::share::{self, TEXT_LEN};
use crate::tests::{scratch, write_value};
use crate::{protect_process, record, Seal};

const PR_SET_DUMPABLE: i32 = 4;

unsafe extern "C" {
    fn prctl(option: i32, a: u64, b: u64, c: u64, d: u64) -> i32;
    fn read(file: i32, buffer: *mut u8, count: usize) -> isize;
    fn write(file: i32, buffer: *const u8, count: usize) -> isize;
    fn pipe(ends: *mut i32) -> i32;
    fn fork() -> i32;
    fn dup2(from: i32, to: i32) -> i32;
    fn close(file: i32) -> i32;
    fn execv(path: *const u8, arguments: *const *const u8) -> i32;
    fn waitpid(process: i32, status: *mut i32, options: i32) -> i32;
    fn _exit(status: i32) -> !;
}

/// The other process, with the two ends of its pipes that are ours.
struct Other {
    id: i32,
    input: i32,
    output: i32,
}

impl Other {
    /// Runs this program again, so that nothing of this process's memory is in the other: the id
    /// of this test for the harness, then the directory.
    fn start(directory: &Path) -> Other {
        let c_string = |text: &str| [text.as_bytes(), b"\0"].concat();
        let program = c_string(std::env::current_exe().unwrap().to_str().unwrap());
        let test = c_string(&std::env::args().nth(1).unwrap());
        let directory = c_string(directory.to_str().unwrap());
        let arguments = [program.as_ptr(), test.as_ptr(), directory.as_ptr(), std::ptr::null()];
        let (mut to, mut from) = ([0; 2], [0; 2]);
        // SAFETY: each call writes two descriptors into an array of two.
        assert_eq!(unsafe { (pipe(to.as_mut_ptr()), pipe(from.as_mut_ptr())) }, (0, 0));
        // SAFETY: the new process only moves descriptors and execs, with strings made before.
        let id = unsafe { fork() };
        if id == 0 {
            unsafe {
                dup2(to[0], 0);
                dup2(from[1], 1);
                for end in [to[0], to[1], from[0], from[1]] {
                    close(end);
                }
                execv(program.as_ptr(), arguments.as_ptr());
                _exit(127);
            }
        }
        assert!(id > 0);
        // SAFETY: the other process has its own copies of these two.
        unsafe { (close(to[0]), close(from[1])) };
        Other { id, input: to[1], output: from[0] }
    }

    fn send(&self, bytes: &[u8]) {
        // SAFETY: the pointer and the length are those of one live slice. A pipe takes this little at once.
        let count = unsafe { write(self.input, bytes.as_ptr(), bytes.len()) };
        assert_eq!(count, bytes.len() as isize);
    }

    fn line(&self) -> String {
        let mut line = Vec::new();
        loop {
            let mut byte = 0u8;
            // SAFETY: room for one byte.
            let count = unsafe { read(self.output, &mut byte, 1) };
            assert_eq!(count, 1, "the other process ended");
            if byte == b'\n' {
                return String::from_utf8(line).unwrap();
            }
            line.push(byte);
        }
    }

    /// The exit code, or -1 for one that a signal ended.
    fn end(self) -> i32 {
        let mut status = 0;
        // SAFETY: the process is our child and `status` is writable.
        assert_eq!(unsafe { waitpid(self.id, &mut status, 0) }, self.id);
        if status & 0x7f == 0 { status >> 8 } else { -1 }
    }
}

/// Fills `buffer` from standard input with no buffer in between.
fn receive(buffer: &mut [u8]) {
    let mut filled = 0;
    while filled < buffer.len() {
        let rest = &mut buffer[filled..];
        // SAFETY: the pointer and the length are those of one live, writable slice.
        let count = unsafe { read(0, rest.as_mut_ptr(), rest.len()) };
        assert!(count > 0, "the input ended");
        filled += count as usize;
    }
}

fn report(line: &str) {
    println!("{line}");
    std::io::stdout().flush().unwrap();
}

fn sealed_process(directory: &Path) {
    protect_process().unwrap();
    // SAFETY: the option takes no pointer.
    assert_eq!(unsafe { prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) }, 0);
    let store = Arc::new(SqliteSecretStore::open(&directory.join("secrets.db")).unwrap());
    let seal = Seal::new(store.clone());
    for _ in 0..2 {
        let mut text = Secret::locked(TEXT_LEN).unwrap();
        receive(text.as_bytes_mut());
        seal.submit(text.as_bytes()).unwrap();
    }
    seal.with_openers(|keys| {
        let KvFound::Found(mut values) = store.kv_read("known", Some("k")).unwrap() else {
            panic!("no value");
        };
        let value = values.remove(0);
        let sealed = envelope::Sealed {
            key_id: value.sealed.key_id,
            wrapped_key: value.sealed.wrapped_key,
            body: value.sealed.body,
        };
        let opened = envelope::open(keys, &record(Kind::KvValue, "known:k", value.version), &sealed).unwrap();
        assert_eq!(opened.as_bytes().len(), 48);
    })
    .unwrap();
    report("unsealed");

    let mut command = [0u8];
    receive(&mut command);
    seal.seal();
    report("sealed");
    receive(&mut command);
}

/// The names of the needles found anywhere in the readable memory of the process. A page that is
/// neither in memory nor swapped out was never written and is left out: the runtime reserves far
/// more than it touches.
fn in_memory(process: u32, needles: &[(String, Vec<u8>)]) -> Vec<String> {
    const PAGE: u64 = 4096;
    let maps = std::fs::read_to_string(format!("/proc/{process}/maps")).unwrap();
    let memory = File::open(format!("/proc/{process}/mem")).unwrap();
    let pages = File::open(format!("/proc/{process}/pagemap")).unwrap();
    let mut found = vec![false; needles.len()];
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let (range, access) = (fields.next().unwrap(), fields.next().unwrap());
        // The kernel's own pages cannot be read this way, and hold nothing of the process.
        if !access.starts_with('r') || line.contains("[vvar") || line.contains("[vsyscall]") {
            continue;
        }
        let (from, to) = range.split_once('-').unwrap();
        let from = u64::from_str_radix(from, 16).unwrap();
        let to = u64::from_str_radix(to, 16).unwrap();
        // One entry of 8 bytes a page. The two top bits say present and swapped.
        let mut entries = vec![0u8; ((to - from) / PAGE * 8) as usize];
        pages.read_exact_at(&mut entries, from / PAGE * 8).unwrap();
        let touched: Vec<bool> = entries.chunks_exact(8).map(|entry| entry[7] & 0xc0 != 0).collect();
        // Each run of touched pages at once, so that nothing is cut at a page border.
        let mut first = 0;
        while first < touched.len() {
            let run = touched[first..].iter().take_while(|&&page| page).count();
            if run != 0 {
                let mut bytes = vec![0u8; run * PAGE as usize];
                let at = from + first as u64 * PAGE;
                memory.read_exact_at(&mut bytes, at).unwrap_or_else(|error| panic!("{line}: {error}"));
                search(&bytes, needles, &mut found);
            }
            first += run + 1;
        }
    }
    names(needles, &found)
}

fn search(bytes: &[u8], needles: &[(String, Vec<u8>)], found: &mut [bool]) {
    let mut starts = [false; 256];
    for (_, needle) in needles {
        starts[needle[0] as usize] = true;
    }
    for at in 0..bytes.len() {
        if starts[bytes[at] as usize] {
            for ((_, needle), found) in needles.iter().zip(found.iter_mut()) {
                *found = *found || bytes[at..].starts_with(needle);
            }
        }
    }
}

fn names(needles: &[(String, Vec<u8>)], found: &[bool]) -> Vec<String> {
    needles.iter().zip(found).filter(|(_, &found)| found).map(|((name, _), _)| name.clone()).collect()
}

fn in_files(directory: &Path, needles: &[(String, Vec<u8>)]) -> Vec<String> {
    let mut found = vec![false; needles.len()];
    for entry in std::fs::read_dir(directory).unwrap() {
        search(&std::fs::read(entry.unwrap().path()).unwrap(), needles, &mut found);
    }
    names(needles, &found)
}

#[test]
fn a_sealed_process_and_its_files_hold_no_secret() {
    if let Some(directory) = std::env::args().nth(2) {
        sealed_process(Path::new(&directory));
        return;
    }
    protect_process().unwrap();
    let directory = scratch("search");
    let store = Arc::new(SqliteSecretStore::open(&directory.join("secrets.db")).unwrap());
    let shares = Seal::new(store.clone()).initialise(3, 2, b"admin").unwrap();
    let data = store.seal_data().unwrap().unwrap();
    let known = Secret::random(48).unwrap();
    write_value(&*store, &PublicKey::from_bytes(&data.public_key).unwrap(), "known", known.as_bytes());

    let parsed: Vec<_> = shares.iter().map(|text| share::parse(text.as_bytes()).unwrap()).collect();
    let key = share::rebuild(&parsed[..2]).unwrap();
    let mut needles = vec![
        // Without its first and last byte, which X25519 changes in the copy it computes with.
        ("private key".to_owned(), key.as_bytes()[1..31].to_vec()),
        ("known value".to_owned(), known.as_bytes().to_vec()),
    ];
    for (index, (share, text)) in parsed.iter().zip(&shares).enumerate() {
        needles.push((format!("value of share {index}"), share.value.as_bytes().to_vec()));
        needles.push((format!("text of share {index}"), text.as_bytes()[10..].to_vec()));
    }

    let other = Other::start(&directory);
    for text in &shares[..2] {
        other.send(text.as_bytes());
    }
    assert_eq!(other.line(), "unsealed");
    // The search can find something: the same one, while the key is in use.
    let before = in_memory(other.id as u32, &needles);
    assert!(before.contains(&"private key".to_owned()), "{before:?}");

    other.send(b"s");
    assert_eq!(other.line(), "sealed");
    assert_eq!(in_memory(other.id as u32, &needles), Vec::<String>::new());

    assert_eq!(in_files(&directory, &needles), Vec::<String>::new());
    let id = [("key id".to_owned(), data.key_id.into_bytes())];
    assert_eq!(in_files(&directory, &id), ["key id"]);

    other.send(b"q");
    // A harness exits with 50 after a test that passed.
    assert_eq!(other.end(), 50);
    std::fs::remove_dir_all(&directory).unwrap();
}
