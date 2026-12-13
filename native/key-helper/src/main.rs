//! Cyber Mouse key helper: a separate process that holds one SSH private
//! key and serves the ssh-agent protocol on a Unix socket, so the Electron
//! main/renderer processes never read the private key and never sign.
//!
//! Control channel (stdin/stdout, line based; never argv/env for secrets):
//!   stdin  line 1: base64 passphrase (may be empty), sent once by Electron
//!   stdout: "READY" once the socket is listening
//!           "ERROR <code>" (need-passphrase | bad-passphrase | unsupported | io)
//!           "SIGN_REQUEST <id>" when --require-approval and a sign arrives
//!   stdin  later lines: "APPROVE <id>" / "DENY <id>" (Touch ID gate in Electron)
//!
//! The passphrase buffer is zeroized right after decryption; the decrypted
//! key lives only in this process (ssh-key zeroizes on drop).

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use signature::Signer;
use ssh_key::private::{KeypairData, PrivateKey};
use ssh_key::{Algorithm, Signature};
use zeroize::Zeroize;

const AGENT_FAILURE: u8 = 5;
const AGENT_REQUEST_IDENTITIES: u8 = 11;
const AGENT_IDENTITIES_ANSWER: u8 = 12;
const AGENT_SIGN_REQUEST: u8 = 13;
const AGENT_SIGN_RESPONSE: u8 = 14;
// RSA signature flags (ssh-agent protocol)
const FLAG_RSA_SHA2_256: u32 = 2;
const FLAG_RSA_SHA2_512: u32 = 4;

struct Approval {
    pending: Mutex<HashMap<u64, Option<bool>>>,
    changed: Condvar,
    next_id: AtomicU64,
    required: bool,
}

impl Approval {
    /// Ask Electron (Touch ID) and wait up to 60s. Deny on timeout.
    fn request(&self) -> bool {
        if !self.required {
            return true;
        }
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        self.pending.lock().unwrap().insert(id, None);
        println!("SIGN_REQUEST {id}");
        let _ = std::io::stdout().flush();
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        let mut guard = self.pending.lock().unwrap();
        loop {
            match guard.get(&id) {
                Some(Some(decision)) => {
                    let decision = *decision;
                    guard.remove(&id);
                    return decision;
                }
                _ => {
                    let left = deadline.saturating_duration_since(std::time::Instant::now());
                    if left.is_zero() {
                        guard.remove(&id);
                        return false;
                    }
                    let (g, _) = self.changed.wait_timeout(guard, left).unwrap();
                    guard = g;
                }
            }
        }
    }

    fn decide(&self, id: u64, decision: bool) {
        let mut guard = self.pending.lock().unwrap();
        if guard.contains_key(&id) {
            guard.insert(id, Some(decision));
            self.changed.notify_all();
        }
    }
}

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn get_string<'a>(buf: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    if buf.len() < *pos + 4 {
        return None;
    }
    let len = u32::from_be_bytes(buf[*pos..*pos + 4].try_into().ok()?) as usize;
    *pos += 4;
    if buf.len() < *pos + len {
        return None;
    }
    let value = &buf[*pos..*pos + len];
    *pos += len;
    Some(value)
}

fn b64_decode(input: &str) -> Vec<u8> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = input.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let mut acc: u32 = 0;
        let mut n = 0;
        for &c in chunk {
            if c == b'=' {
                break;
            }
            match val(c) {
                Some(v) => {
                    acc = (acc << 6) | v as u32;
                    n += 1;
                }
                None => return Vec::new(),
            }
        }
        let acc = acc << (24 - 6 * n);
        if n >= 2 {
            out.push((acc >> 16) as u8);
        }
        if n >= 3 {
            out.push((acc >> 8) as u8);
        }
        if n >= 4 {
            out.push(acc as u8);
        }
    }
    out
}

/// Sign `data`. RSA honours the agent SHA-2 flags by choosing the digest
/// (ssh-key's default RSA digest is SHA-512); the label always comes from
/// the signature actually produced. Flags are ignored for non-RSA keys.
fn sign(key: &PrivateKey, data: &[u8], flags: u32) -> Option<Vec<u8>> {
    let signature: Signature = match key.key_data() {
        KeypairData::Ed25519(kp) => kp.sign(data),
        KeypairData::Ecdsa(kp) => kp.try_sign(data).ok()?,
        KeypairData::Rsa(kp) => {
            let hash = if flags & FLAG_RSA_SHA2_512 != 0 {
                Some(ssh_key::HashAlg::Sha512)
            } else if flags & FLAG_RSA_SHA2_256 != 0 {
                Some(ssh_key::HashAlg::Sha256)
            } else {
                None // legacy ssh-rsa (SHA-1): refused, modern servers ask SHA-2
            };
            (kp, hash).try_sign(data).ok()?
        }
        KeypairData::MlDsa44Ed25519(kp) => kp.sign(data),
        _ => return None,
    };
    let mut blob = Vec::new();
    put_string(&mut blob, signature.algorithm().as_str().as_bytes());
    put_string(&mut blob, signature.as_bytes());
    Some(blob)
}

fn handle(stream: &mut UnixStream, key: &PrivateKey, approval: &Approval) -> bool {
    let mut header = [0u8; 4];
    if stream.read_exact(&mut header).is_err() {
        return false;
    }
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > 1_048_576 {
        return false;
    }
    let mut payload = vec![0u8; len];
    if stream.read_exact(&mut payload).is_err() {
        return false;
    }
    let reply: Vec<u8> = match payload[0] {
        AGENT_REQUEST_IDENTITIES => {
            let public = key.public_key();
            let blob = match public.to_bytes() {
                Ok(blob) => blob,
                Err(_) => vec![AGENT_FAILURE],
            };
            if blob.is_empty() || blob[0] == AGENT_FAILURE && blob.len() == 1 {
                vec![AGENT_FAILURE]
            } else {
                let mut out = vec![AGENT_IDENTITIES_ANSWER];
                out.extend_from_slice(&1u32.to_be_bytes());
                put_string(&mut out, &blob);
                put_string(&mut out, public.comment().as_bytes());
                out
            }
        }
        AGENT_SIGN_REQUEST => {
            let mut pos = 1usize;
            let parsed = (|| {
                let key_blob = get_string(&payload, &mut pos)?;
                let data = get_string(&payload, &mut pos)?;
                if payload.len() < pos + 4 {
                    return None;
                }
                let flags = u32::from_be_bytes(payload[pos..pos + 4].try_into().ok()?);
                // only sign for the key we hold, never an arbitrary blob
                if key.public_key().to_bytes().ok().as_deref() != Some(key_blob) {
                    return None;
                }
                Some((data.to_vec(), flags))
            })();
            match parsed {
                Some((data, flags)) if approval.request() => match sign(key, &data, flags) {
                    Some(blob) => {
                        let mut out = vec![AGENT_SIGN_RESPONSE];
                        put_string(&mut out, &blob);
                        out
                    }
                    None => vec![AGENT_FAILURE],
                },
                _ => vec![AGENT_FAILURE],
            }
        }
        _ => vec![AGENT_FAILURE],
    };
    let _ = stream.write_all(&(reply.len() as u32).to_be_bytes());
    let _ = stream.write_all(&reply);
    let _ = stream.flush();
    true
}

/// Only processes of our own user may ask for signatures.
fn peer_is_own_user(stream: &UnixStream) -> bool {
    use std::os::unix::io::AsRawFd;
    #[cfg(target_os = "macos")]
    unsafe {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) == 0 && uid == libc::getuid()
    }
    #[cfg(target_os = "linux")]
    unsafe {
        let mut cred: libc::ucred = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        ) == 0
            && cred.uid == libc::getuid()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = stream;
        true
    }
}

fn fail(code: &str) -> ! {
    println!("ERROR {code}");
    let _ = std::io::stdout().flush();
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut key_path = String::new();
    let mut socket_path = String::new();
    let mut require_approval = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--key" => {
                i += 1;
                key_path = args.get(i).cloned().unwrap_or_default();
            }
            "--socket" => {
                i += 1;
                socket_path = args.get(i).cloned().unwrap_or_default();
            }
            "--require-approval" => require_approval = true,
            _ => {}
        }
        i += 1;
    }
    if key_path.is_empty() || socket_path.is_empty() {
        fail("io");
    }

    // passphrase arrives once on stdin (base64), never argv/env
    let mut reader = BufReader::new(std::io::stdin());
    let mut first = String::new();
    if reader.read_line(&mut first).is_err() {
        fail("io");
    }
    let mut passphrase = b64_decode(first.trim());
    first.zeroize();

    let pem = match std::fs::read_to_string(&key_path) {
        Ok(pem) => pem,
        Err(_) => fail("io"),
    };
    let parsed = match PrivateKey::from_openssh(&pem) {
        Ok(key) => key,
        Err(_) => fail("unsupported"),
    };
    let key = if parsed.is_encrypted() {
        if passphrase.is_empty() {
            passphrase.zeroize();
            fail("need-passphrase");
        }
        match parsed.decrypt(&passphrase) {
            Ok(key) => key,
            Err(_) => {
                passphrase.zeroize();
                fail("bad-passphrase");
            }
        }
    } else {
        parsed
    };
    passphrase.zeroize();
    drop(pem);

    // socket must never exist with loose permissions, even briefly
    unsafe { libc::umask(0o077) };
    let _ = std::fs::remove_file(&socket_path);
    let listener = match UnixListener::bind(&socket_path) {
        Ok(listener) => listener,
        Err(_) => fail("io"),
    };
    let _ = std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600));

    let approval = Arc::new(Approval {
        pending: Mutex::new(HashMap::new()),
        changed: Condvar::new(),
        next_id: AtomicU64::new(1),
        required: require_approval,
    });

    // control lines from Electron: APPROVE/DENY; EOF means Electron is gone
    {
        let approval = Arc::clone(&approval);
        let socket_path = socket_path.clone();
        std::thread::spawn(move || {
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => {
                        // socket must never exist with loose permissions, even briefly
    unsafe { libc::umask(0o077) };
    let _ = std::fs::remove_file(&socket_path);
                        std::process::exit(0);
                    }
                    Ok(_) => {
                        let mut parts = line.split_whitespace();
                        if let (Some(cmd), Some(id)) = (parts.next(), parts.next()) {
                            if let Ok(id) = id.parse::<u64>() {
                                approval.decide(id, cmd == "APPROVE");
                            }
                        }
                    }
                }
            }
        });
    }

    println!("READY");
    let _ = std::io::stdout().flush();
    let key = Arc::new(key);
    for stream in listener.incoming() {
        match stream {
            Ok(mut stream) => {
                if !peer_is_own_user(&stream) {
                    continue;
                }
                let key = Arc::clone(&key);
                let approval = Arc::clone(&approval);
                std::thread::spawn(move || {
                    // an agent connection may carry several requests
                    while handle(&mut stream, &key, &approval) {}
                });
            }
            Err(_) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64_roundtrip_cases() {
        assert_eq!(b64_decode("dGVzdHBhc3MxMjM="), b"testpass123");
        assert_eq!(b64_decode("aGVsbG8="), b"hello");
        assert_eq!(b64_decode("aGk="), b"hi");
        assert_eq!(b64_decode(""), b"");
        assert_eq!(b64_decode("!!!"), b"");
    }

    #[test]
    fn string_framing() {
        let mut out = Vec::new();
        put_string(&mut out, b"ssh-ed25519");
        let mut pos = 0;
        assert_eq!(get_string(&out, &mut pos), Some(&b"ssh-ed25519"[..]));
        assert_eq!(get_string(&out, &mut pos), None);
        assert_eq!(get_string(&[0, 0, 0, 9, 1], &mut 0), None);
    }
}
