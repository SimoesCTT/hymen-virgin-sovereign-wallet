//! HYMEN Virgin Sovereign Wallet core: an offline, encrypted vault.
//! "Virgin" = untouched by any network. "HYMEN" = your keys, your device,
//! nobody else's cloud. This is a custody vault for secrets you already hold
//! (seed phrases, private keys, passwords, recovery notes). It does NOT trade,
//! send, receive, price or move any asset, and it never touches a network.
//!
//! Format HVSW: magic | salt(16) | nonce(12) | iterations(u32 LE) |
//! ChaCha20 ciphertext | HMAC-SHA256(header|ciphertext).
//! Key: PBKDF2-HMAC-SHA256(password, salt, iterations), split into
//! encryption and MAC keys by labelled HMAC. Encrypt-then-MAC.
//! Std only, zero dependencies, so the whole crypto path is auditable here.

pub mod pro;
#[cfg(feature = "jni")]
mod jni_bridge;

use std::fs;
use std::io::Read;
use std::path::Path;

pub const FREE_ENTRY_LIMIT: usize = 10;
pub const DEFAULT_ITERATIONS: u32 = 210_000;
const MAGIC: &[u8; 4] = b"HVSW";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub title: String,
    pub kind: String, // seed-phrase | private-key | password | note | other
    pub secret: String,
    pub note: String,
    pub created: String,
}

#[derive(Clone, Debug, Default)]
pub struct Vault {
    pub entries: Vec<Entry>,
}

// ---------- SHA-256 (FIPS 180-4) ----------
const K: [u32; 64] = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    let bitlen = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 { w[i] = u32::from_be_bytes([chunk[4*i],chunk[4*i+1],chunk[4*i+2],chunk[4*i+3]]); }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let (mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut hh) = (h[0],h[1],h[2],h[3],h[4],h[5],h[6],h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh=g; g=f; f=e; e=d.wrapping_add(t1); d=c; c=b; b=a; a=t1.wrapping_add(t2);
        }
        for (i,v) in [a,b,c,d,e,f,g,hh].iter().enumerate() { h[i] = h[i].wrapping_add(*v); }
    }
    let mut out = [0u8; 32];
    for i in 0..8 { out[4*i..4*i+4].copy_from_slice(&h[i].to_be_bytes()); }
    out
}

pub fn hex(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{:02x}", b)).collect() }
pub fn sha256_hex(data: &[u8]) -> String { hex(&sha256(data)) }

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = if key.len() > 64 { sha256(key).to_vec() } else { key.to_vec() };
    k.resize(64, 0);
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = ipad; inner.extend_from_slice(data);
    let ih = sha256(&inner);
    let mut outer = opad; outer.extend_from_slice(&ih);
    sha256(&outer)
}

fn pbkdf2(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut block = salt.to_vec();
    block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &block);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for i in 0..32 { out[i] ^= u[i]; }
    }
    out
}

// ---------- ChaCha20 (RFC 8439) ----------
fn quarter(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]); s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]); s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]); s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]); s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn chacha20(key: &[u8; 32], nonce: &[u8; 12], data: &mut [u8]) {
    let consts: [u32; 4] = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];
    let mut counter: u32 = 0;
    for chunk in data.chunks_mut(64) {
        let mut st = [0u32; 16];
        st[0..4].copy_from_slice(&consts);
        for i in 0..8 { st[4+i] = u32::from_le_bytes([key[4*i],key[4*i+1],key[4*i+2],key[4*i+3]]); }
        st[12] = counter;
        for i in 0..3 { st[13+i] = u32::from_le_bytes([nonce[4*i],nonce[4*i+1],nonce[4*i+2],nonce[4*i+3]]); }
        let orig = st;
        for _ in 0..10 {
            quarter(&mut st,0,4,8,12); quarter(&mut st,1,5,9,13);
            quarter(&mut st,2,6,10,14); quarter(&mut st,3,7,11,15);
            quarter(&mut st,0,5,10,15); quarter(&mut st,1,6,11,12);
            quarter(&mut st,2,7,8,13); quarter(&mut st,3,4,9,14);
        }
        let mut ks = [0u8; 64];
        for i in 0..16 { ks[4*i..4*i+4].copy_from_slice(&st[i].wrapping_add(orig[i]).to_le_bytes()); }
        for (i, b) in chunk.iter_mut().enumerate() { *b ^= ks[i]; }
        counter += 1;
    }
}

fn random_bytes(n: usize) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; n];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .map_err(|e| format!("cannot read system randomness: {}", e))?;
    Ok(buf)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for i in 0..a.len() { diff |= a[i] ^ b[i]; }
    diff == 0
}

// ---------- Serialization ----------
fn put_field(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}
fn get_field(data: &[u8], pos: &mut usize) -> Result<String, String> {
    if *pos + 4 > data.len() { return Err("corrupt vault".into()); }
    let len = u32::from_le_bytes([data[*pos],data[*pos+1],data[*pos+2],data[*pos+3]]) as usize;
    *pos += 4;
    if *pos + len > data.len() { return Err("corrupt vault".into()); }
    let s = String::from_utf8(data[*pos..*pos+len].to_vec()).map_err(|_| "corrupt vault".to_string())?;
    *pos += len;
    Ok(s)
}

impl Vault {
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        for e in &self.entries {
            put_field(&mut out, &e.title);
            put_field(&mut out, &e.kind);
            put_field(&mut out, &e.secret);
            put_field(&mut out, &e.note);
            put_field(&mut out, &e.created);
        }
        out
    }
    pub fn deserialize(data: &[u8]) -> Result<Vault, String> {
        if data.len() < 4 { return Err("corrupt vault".into()); }
        let count = u32::from_le_bytes([data[0],data[1],data[2],data[3]]) as usize;
        if count > 100_000 { return Err("corrupt vault".into()); }
        let mut pos = 4;
        let mut entries = Vec::new();
        for _ in 0..count {
            entries.push(Entry {
                title: get_field(data, &mut pos)?,
                kind: get_field(data, &mut pos)?,
                secret: get_field(data, &mut pos)?,
                note: get_field(data, &mut pos)?,
                created: get_field(data, &mut pos)?,
            });
        }
        Ok(Vault { entries })
    }

    pub fn add(&mut self, entry: Entry, pro: bool) -> Result<(), String> {
        if entry.title.trim().is_empty() { return Err("title is required".into()); }
        if entry.secret.is_empty() { return Err("secret is required".into()); }
        if self.entries.iter().any(|e| e.title.eq_ignore_ascii_case(&entry.title)) {
            return Err(format!("an entry titled '{}' already exists", entry.title));
        }
        if !pro && self.entries.len() >= FREE_ENTRY_LIMIT {
            return Err(format!(
                "Free limit reached: {} entries. HYMEN Virgin Sovereign Wallet Pro is US$9/month for unlimited entries, tags and multiple vaults. Email amexsimoes@gmail.com to subscribe; your unlock code arrives by email.",
                FREE_ENTRY_LIMIT));
        }
        self.entries.push(entry);
        Ok(())
    }
    pub fn find(&self, title: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.title.eq_ignore_ascii_case(title))
    }
    pub fn remove(&mut self, title: &str) -> Result<Entry, String> {
        let i = self.entries.iter().position(|e| e.title.eq_ignore_ascii_case(title))
            .ok_or_else(|| format!("no entry titled '{}'", title))?;
        Ok(self.entries.remove(i))
    }
    pub fn search(&self, query: &str) -> Vec<&Entry> {
        let q = query.to_lowercase();
        self.entries.iter().filter(|e| e.title.to_lowercase().contains(&q) || e.kind.to_lowercase().contains(&q)).collect()
    }
}

// ---------- Encrypted file ----------
pub fn check_password_strength(password: &str) -> Result<(), String> {
    if password.chars().count() < 8 {
        return Err("password must be at least 8 characters (12+ strongly recommended). If you lose it, the vault cannot be recovered - by anyone, including us.".into());
    }
    Ok(())
}

pub fn encrypt_vault(vault: &Vault, password: &str) -> Result<Vec<u8>, String> {
    encrypt_vault_iters(vault, password, DEFAULT_ITERATIONS)
}

pub fn encrypt_vault_iters(vault: &Vault, password: &str, iterations: u32) -> Result<Vec<u8>, String> {
    check_password_strength(password)?;
    let salt = random_bytes(16)?;
    let nonce_vec = random_bytes(12)?;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_vec);
    let master = pbkdf2(password.as_bytes(), &salt, iterations);
    let enc_key = hmac_sha256(&master, b"HVSW encryption key");
    let mac_key = hmac_sha256(&master, b"HVSW mac key");
    let mut header = Vec::new();
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    header.extend_from_slice(&iterations.to_le_bytes());
    let mut cipher = vault.serialize();
    chacha20(&enc_key, &nonce, &mut cipher);
    let mut mac_data = header.clone();
    mac_data.extend_from_slice(&cipher);
    let mac = hmac_sha256(&mac_key, &mac_data);
    let mut out = header;
    out.extend_from_slice(&cipher);
    out.extend_from_slice(&mac);
    Ok(out)
}

pub fn decrypt_vault(data: &[u8], password: &str) -> Result<Vault, String> {
    if data.len() < 4 + 16 + 12 + 4 + 32 || &data[0..4] != MAGIC {
        return Err("not a HYMEN Virgin Sovereign Wallet vault file".into());
    }
    let salt = &data[4..20];
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&data[20..32]);
    let iterations = u32::from_le_bytes([data[32],data[33],data[34],data[35]]);
    if iterations == 0 || iterations > 5_000_000 { return Err("corrupt vault header".into()); }
    let cipher = &data[36..data.len()-32];
    let mac = &data[data.len()-32..];
    let master = pbkdf2(password.as_bytes(), salt, iterations);
    let enc_key = hmac_sha256(&master, b"HVSW encryption key");
    let mac_key = hmac_sha256(&master, b"HVSW mac key");
    let expected = hmac_sha256(&mac_key, &data[..data.len()-32]);
    if !ct_eq(&expected, mac) {
        return Err("wrong password or vault has been tampered with".into());
    }
    let mut plain = cipher.to_vec();
    chacha20(&enc_key, &nonce, &mut plain);
    Vault::deserialize(&plain)
}

pub fn save_vault(path: &Path, vault: &Vault, password: &str) -> Result<(), String> {
    let bytes = encrypt_vault(vault, password)?;
    // Write to a temp file then rename, so a crash cannot half-write the vault.
    let tmp = path.with_extension("svw.tmp");
    fs::write(&tmp, &bytes).map_err(|e| format!("cannot write vault: {}", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path).map_err(|e| format!("cannot write vault: {}", e))
}

pub fn load_vault(path: &Path, password: &str) -> Result<Vault, String> {
    let data = fs::read(path).map_err(|e| format!("cannot read vault {}: {}", path.display(), e))?;
    decrypt_vault(&data, password)
}

/// Verify a monthly Pro unlock code. Returns the YYYYMM it unlocks through,
/// if the code is genuine and not expired relative to `today_yyyymm`.
pub fn verify_pro_code(code: &str, today_yyyymm: &str) -> Option<String> {
    let code = code.trim().to_uppercase();
    let hash = sha256_hex(code.as_bytes());
    for (yyyymm, expected) in pro::PRO_CODE_HASHES {
        if ct_eq(hash.as_bytes(), expected.as_bytes()) {
            if *yyyymm >= today_yyyymm {
                return Some(yyyymm.to_string());
            } else {
                return None;
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vault {
        Vault { entries: vec![
            Entry { title: "Cold seed".into(), kind: "seed-phrase".into(),
                    secret: "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima".into(),
                    note: "paper backup in safe".into(), created: "2026-12-26".into() },
            Entry { title: "Bank".into(), kind: "password".into(), secret: "hunter2-example".into(),
                    note: "".into(), created: "2026-12-26".into() },
        ]}
    }

    #[test]
    fn sha256_known_vector() {
        assert_eq!(sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    #[test]
    fn chacha20_rfc8439_vector() {
        // RFC 8439 A.1 test vector #1: zero key/nonce keystream starts 76b8e0ada0f13d90405d6ae55386bd28...
        let mut data = vec![0u8; 64];
        chacha20(&[0u8; 32], &[0u8; 12], &mut data);
        assert_eq!(hex(&data[..16]), "76b8e0ada0f13d90405d6ae55386bd28");
    }

    #[test]
    fn vault_round_trip() {
        let v = sample();
        let bytes = encrypt_vault_iters(&v, "correct horse battery", 1_000).unwrap();
        assert!(!bytes.windows(5).any(|w| w == b"alpha"), "plaintext leaked");
        let back = decrypt_vault(&bytes, "correct horse battery").unwrap();
        assert_eq!(back.entries, v.entries);
    }

    #[test]
    fn wrong_password_rejected() {
        let bytes = encrypt_vault_iters(&sample(), "correct horse battery", 1_000).unwrap();
        assert!(decrypt_vault(&bytes, "wrong password here").is_err());
    }

    #[test]
    fn tampering_detected() {
        let mut bytes = encrypt_vault_iters(&sample(), "correct horse battery", 1_000).unwrap();
        let i = bytes.len() - 40;
        bytes[i] ^= 0x01;
        assert!(decrypt_vault(&bytes, "correct horse battery").is_err());
    }

    #[test]
    fn weak_password_rejected() {
        assert!(encrypt_vault_iters(&sample(), "short", 1_000).is_err());
    }

    #[test]
    fn free_limit_enforced() {
        let mut v = Vault::default();
        for i in 0..FREE_ENTRY_LIMIT {
            v.add(Entry { title: format!("e{}", i), kind: "note".into(), secret: "x".into(),
                          note: "".into(), created: "".into() }, false).unwrap();
        }
        let extra = Entry { title: "one too many".into(), kind: "note".into(), secret: "x".into(),
                            note: "".into(), created: "".into() };
        assert!(v.add(extra.clone(), false).is_err());
        assert!(v.add(extra, true).is_ok(), "Pro is unlimited");
    }

    #[test]
    fn duplicate_title_rejected_and_search_works() {
        let mut v = sample();
        assert!(v.add(v.entries[0].clone(), true).is_err());
        assert_eq!(v.search("seed").len(), 1);
        assert_eq!(v.search("COLD").len(), 1);
        assert!(v.remove("bank").is_ok());
        assert_eq!(v.entries.len(), 1);
    }

    #[test]
    fn pro_code_hashes_present_and_garbage_rejected() {
        assert!(pro::PRO_CODE_HASHES.len() >= 24);
        assert!(verify_pro_code("HVSW202612-XXXX-XXXX-XXXX", "202612").is_none());
        assert!(verify_pro_code("", "202612").is_none());
    }

    #[test]
    fn empty_vault_round_trip() {
        let bytes = encrypt_vault_iters(&Vault::default(), "long enough password", 1_000).unwrap();
        assert_eq!(decrypt_vault(&bytes, "long enough password").unwrap().entries.len(), 0);
    }
}
