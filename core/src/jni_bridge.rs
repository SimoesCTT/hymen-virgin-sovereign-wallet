
use crate::{load_vault, save_vault, verify_pro_code, Entry, Vault};
use jni::objects::{JClass, JString};
use jni::sys::jstring;
use jni::JNIEnv;
use std::path::Path;

fn get(env: &mut JNIEnv, s: &JString) -> String {
    env.get_string(s).map(|v| v.into()).unwrap_or_default()
}
fn ret(env: &mut JNIEnv, s: String) -> jstring {
    env.new_string(s).map(|v| v.into_raw()).unwrap_or(std::ptr::null_mut())
}
fn esc(s: &str) -> String { s.replace('\\', "\\\\").replace('\t', "\\t").replace('\n', "\\n") }

#[no_mangle]
pub extern "system" fn Java_com_simoesctt_virginwallet_RustCore_nativeCreate(
    mut env: JNIEnv, _c: JClass, path: JString, password: JString) -> jstring {
    let (path, password) = (get(&mut env, &path), get(&mut env, &password));
    let r = if Path::new(&path).exists() {
        Err("vault already exists".to_string())
    } else {
        save_vault(Path::new(&path), &Vault::default(), &password)
    };
    ret(&mut env, match r { Ok(()) => "OK".into(), Err(e) => format!("ERR:{}", e) })
}

#[no_mangle]
pub extern "system" fn Java_com_simoesctt_virginwallet_RustCore_nativeList(
    mut env: JNIEnv, _c: JClass, path: JString, password: JString) -> jstring {
    let (path, password) = (get(&mut env, &path), get(&mut env, &password));
    let r = load_vault(Path::new(&path), &password).map(|v| {
        v.entries.iter().map(|e| format!("{}\t{}\t{}", esc(&e.title), esc(&e.kind), esc(&e.created)))
            .collect::<Vec<_>>().join("\n")
    });
    ret(&mut env, match r { Ok(s) => format!("OK\n{}", s), Err(e) => format!("ERR:{}", e) })
}

#[no_mangle]
pub extern "system" fn Java_com_simoesctt_virginwallet_RustCore_nativeAdd(
    mut env: JNIEnv, _c: JClass, path: JString, password: JString,
    title: JString, kind: JString, secret: JString, note: JString, created: JString,
    pro: jni::sys::jboolean) -> jstring {
    let path = get(&mut env, &path); let password = get(&mut env, &password);
    let entry = Entry { title: get(&mut env,&title), kind: get(&mut env,&kind),
        secret: get(&mut env,&secret), note: get(&mut env,&note), created: get(&mut env,&created) };
    let r = load_vault(Path::new(&path), &password)
        .and_then(|mut v| { v.add(entry, pro != 0)?; save_vault(Path::new(&path), &v, &password) });
    ret(&mut env, match r { Ok(()) => "OK".into(), Err(e) => format!("ERR:{}", e) })
}

#[no_mangle]
pub extern "system" fn Java_com_simoesctt_virginwallet_RustCore_nativeReveal(
    mut env: JNIEnv, _c: JClass, path: JString, password: JString, title: JString) -> jstring {
    let (path, password, title) = (get(&mut env,&path), get(&mut env,&password), get(&mut env,&title));
    let r = load_vault(Path::new(&path), &password).and_then(|v| {
        v.find(&title).map(|e| format!("{}\t{}", esc(&e.secret), esc(&e.note)))
            .ok_or_else(|| "entry not found".to_string())
    });
    ret(&mut env, match r { Ok(s) => format!("OK\n{}", s), Err(e) => format!("ERR:{}", e) })
}

#[no_mangle]
pub extern "system" fn Java_com_simoesctt_virginwallet_RustCore_nativeRemove(
    mut env: JNIEnv, _c: JClass, path: JString, password: JString, title: JString) -> jstring {
    let (path, password, title) = (get(&mut env,&path), get(&mut env,&password), get(&mut env,&title));
    let r = load_vault(Path::new(&path), &password)
        .and_then(|mut v| { v.remove(&title)?; save_vault(Path::new(&path), &v, &password) });
    ret(&mut env, match r { Ok(()) => "OK".into(), Err(e) => format!("ERR:{}", e) })
}

#[no_mangle]
pub extern "system" fn Java_com_simoesctt_virginwallet_RustCore_nativeVerifyPro(
    mut env: JNIEnv, _c: JClass, code: JString, today: JString) -> jstring {
    let (code, today) = (get(&mut env,&code), get(&mut env,&today));
    ret(&mut env, verify_pro_code(&code, &today).unwrap_or_default())
}
