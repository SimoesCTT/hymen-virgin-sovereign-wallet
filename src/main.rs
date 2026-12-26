//! HYMEN Virgin Sovereign Wallet - Linux CLI.
//! Offline encrypted vault. No network code exists in this program at all.

use std::env;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use hymen_wallet_core::{load_vault, save_vault, verify_pro_code, Entry, Vault, FREE_ENTRY_LIMIT};

const SUPPORT: &str = "amexsimoes@gmail.com";

fn vault_path(args: &[String]) -> PathBuf {
    if let Some(i) = args.iter().position(|a| a == "--vault") {
        if let Some(p) = args.get(i + 1) { return PathBuf::from(p); }
    }
    if let Ok(p) = env::var("HVSW_VAULT") { return PathBuf::from(p); }
    let home = env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".hymen-virgin-sovereign-wallet").join("vault.hvsw")
}

fn pro_marker() -> PathBuf {
    let home = env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".hymen-virgin-sovereign-wallet").join("pro-until.txt")
}

fn today_yyyymm() -> String {
    // Days since epoch -> civil date (Howard Hinnant's algorithm), no deps.
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let z = (secs / 86400) as i64 + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe/1460 + doe/36524 - doe/146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365*yoe + yoe/4 - yoe/100);
    let mp = (5*doy + 2)/153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let d = doy - (153*mp + 2)/5 + 1;
    format!("{:04}{:02}{:02}", y, m, d)
}

fn is_pro() -> bool {
    fs::read_to_string(pro_marker())
        .map(|s| s.trim() >= &today_yyyymm()[..6])
        .unwrap_or(false)
}

fn password(prompt: &str) -> Result<String, String> {
    if let Ok(p) = env::var("HVSW_PASSWORD") { return Ok(p); }
    eprint!("{} (input is visible - use a private terminal): ", prompt);
    io::stderr().flush().ok();
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line).map_err(|e| e.to_string())?;
    Ok(line.trim_end_matches(['\n', '\r']).to_string())
}

fn usage() {
    println!("HYMEN Virgin Sovereign Wallet 1.0.0 - offline encrypted vault. No cloud. No network. No trading.");
    println!();
    println!("Usage: hymen-wallet [--vault PATH] <command>");
    println!("  init                 Create a new vault");
    println!("  add TITLE KIND       Add an entry; secret is read from stdin");
    println!("                       KIND: seed-phrase | private-key | password | note | other");
    println!("  list                 List entry titles (never secrets)");
    println!("  show TITLE           Reveal one secret");
    println!("  search QUERY         Search titles/kinds");
    println!("  remove TITLE         Delete an entry");
    println!("  verify               Check password + integrity, print entry count");
    println!("  backup DEST          Copy the encrypted vault file to DEST");
    println!("  unlock CODE          Activate Pro (US$9/month) with an emailed code");
    println!("  status               Vault path, Pro state, limits");
    println!();
    println!("Password: HVSW_PASSWORD env var, or prompted. Vault: HVSW_VAULT or ~/.hymen-virgin-sovereign-wallet/vault.hvsw");
    println!("Free: {} entries. Pro US$9/month: unlimited entries. Subscribe: {}", FREE_ENTRY_LIMIT, SUPPORT);
    println!();
    println!("WARNING: self-custody means exactly that. Lose the password and the vault");
    println!("is gone forever - nobody can recover it, including us. Keep an encrypted");
    println!("backup and a paper copy of anything irreplaceable, stored separately.");
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let path = vault_path(&args);
    let cmd_args: Vec<String> = {
        let mut v = Vec::new();
        let mut skip = false;
        for a in &args {
            if skip { skip = false; continue; }
            if a == "--vault" { skip = true; continue; }
            v.push(a.clone());
        }
        v
    };
    let cmd = cmd_args.first().map(|s| s.as_str()).unwrap_or("help");
    match cmd {
        "help" | "--help" | "-h" => { usage(); Ok(()) }
        "status" => {
            println!("Vault: {} ({})", path.display(), if path.exists() { "exists" } else { "not created yet" });
            println!("Pro: {}", if is_pro() { "active" } else { "free tier" });
            println!("Free limit: {} entries. Pro US$9/month: unlimited. {}", FREE_ENTRY_LIMIT, SUPPORT);
            println!("Network: none. This program contains no network code.");
            Ok(())
        }
        "init" => {
            if path.exists() { return Err(format!("vault already exists at {}", path.display())); }
            let pw = password("Choose a vault password (12+ characters recommended)")?;
            let pw2 = password("Repeat password")?;
            if pw != pw2 { return Err("passwords do not match".into()); }
            if let Some(parent) = path.parent() { fs::create_dir_all(parent).map_err(|e| e.to_string())?; }
            save_vault(&path, &Vault::default(), &pw)?;
            println!("Vault created: {}", path.display());
            println!("WARNING: there is no recovery. Lose this password, lose the vault.");
            Ok(())
        }
        "add" => {
            let title = cmd_args.get(1).ok_or("usage: add TITLE KIND (secret on stdin)")?.clone();
            let kind = cmd_args.get(2).cloned().unwrap_or_else(|| "note".into());
            let mut secret = String::new();
            io::stdin().read_to_string(&mut secret).map_err(|e| e.to_string())?;
            let secret = secret.trim().to_string();
            let pw = password("Vault password")?;
            let mut v = load_vault(&path, &pw)?;
            v.add(Entry { title: title.clone(), kind, secret, note: String::new(), created: today_yyyymm() }, is_pro())?;
            save_vault(&path, &v, &pw)?;
            println!("Added '{}'. {} entries in vault.", title, v.entries.len());
            Ok(())
        }
        "list" => {
            let pw = password("Vault password")?;
            let v = load_vault(&path, &pw)?;
            if v.entries.is_empty() { println!("(empty vault)"); }
            for e in &v.entries { println!("{}\t{}\t{}", e.title, e.kind, e.created); }
            Ok(())
        }
        "show" => {
            let title = cmd_args.get(1).ok_or("usage: show TITLE")?;
            let pw = password("Vault password")?;
            let v = load_vault(&path, &pw)?;
            let e = v.find(title).ok_or_else(|| format!("no entry titled '{}'", title))?;
            println!("{}", e.secret);
            if !e.note.is_empty() { eprintln!("note: {}", e.note); }
            Ok(())
        }
        "search" => {
            let q = cmd_args.get(1).ok_or("usage: search QUERY")?;
            let pw = password("Vault password")?;
            let v = load_vault(&path, &pw)?;
            for e in v.search(q) { println!("{}\t{}", e.title, e.kind); }
            Ok(())
        }
        "remove" => {
            let title = cmd_args.get(1).ok_or("usage: remove TITLE")?;
            let pw = password("Vault password")?;
            let mut v = load_vault(&path, &pw)?;
            v.remove(title)?;
            save_vault(&path, &v, &pw)?;
            println!("Removed '{}'.", title);
            Ok(())
        }
        "verify" => {
            let pw = password("Vault password")?;
            let v = load_vault(&path, &pw)?;
            println!("Vault OK: password correct, integrity verified, {} entries.", v.entries.len());
            Ok(())
        }
        "backup" => {
            let dest = cmd_args.get(1).ok_or("usage: backup DEST")?;
            fs::copy(&path, dest).map_err(|e| format!("backup failed: {}", e))?;
            println!("Encrypted backup copied to {}. It still needs your password.", dest);
            Ok(())
        }
        "unlock" => {
            let code = cmd_args.get(1).ok_or("usage: unlock CODE")?;
            match verify_pro_code(code, &today_yyyymm()[..6]) {
                Some(until) => {
                    if let Some(parent) = pro_marker().parent() { fs::create_dir_all(parent).map_err(|e| e.to_string())?; }
                    fs::write(pro_marker(), &until).map_err(|e| e.to_string())?;
                    println!("Pro active through {}. Thank you.", until);
                    Ok(())
                }
                None => Err(format!("code not recognised or expired. Pro is US$9/month; subscribe via {}", SUPPORT)),
            }
        }
        other => Err(format!("unknown command '{}' - try: hymen-wallet help", other)),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => { eprintln!("Error: {}", e); ExitCode::FAILURE }
    }
}
