//! Non-blocking, timeout-guarded FreeDesktop Secret Service (`org.freedesktop.secrets`)
//! client implemented directly over `zbus`.
//!
//! Discovers secrets across ALL collections (GNOME Keyring `login`, custom
//! collections, Qt Keychain / KWallet-bridged `org.qt.keychain` items,
//! Chromium/Electron `chrome_libsecret_os_crypt_password_v2` items, and
//! Aizu's own native `org.aizome.Aizu` entries) without ever hanging the UI.

use std::collections::HashMap;
use std::time::Duration;

use zbus::blocking::{Connection, Proxy, connection};
use zbus::zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value};
use zeroize::Zeroizing;

const SERVICE_BUS: &str = "org.freedesktop.secrets";
const SERVICE_PATH: &str = "/org/freedesktop/secrets";
const IFACE_SERVICE: &str = "org.freedesktop.Secret.Service";
const IFACE_COLLECTION: &str = "org.freedesktop.Secret.Collection";
const IFACE_ITEM: &str = "org.freedesktop.Secret.Item";
const IFACE_PROMPT: &str = "org.freedesktop.Secret.Prompt";

/// Metadata for a discovered Secret Service collection.
#[derive(Clone, Debug)]
pub struct CollectionInfo {
    pub path: String,
    pub label: String,
    pub locked: bool,
    pub item_count: usize,
}

/// A candidate master secret or cached SQLCipher key retrieved from Secret Service.
#[derive(Clone)]
pub struct SecretServiceEntry {
    pub collection_path: String,
    pub collection_label: String,
    pub item_path: String,
    pub label: String,
    pub schema: String,
    pub attributes: HashMap<String, String>,
    pub secret: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for SecretServiceEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretServiceEntry")
            .field("collection_label", &self.collection_label)
            .field("label", &self.label)
            .field("schema", &self.schema)
            .field("secret_len", &self.secret.len())
            .finish()
    }
}

/// Result of inspecting the desktop Secret Service daemon.
#[derive(Clone, Debug, Default)]
pub struct SecretServiceScan {
    pub available: bool,
    pub collections: Vec<CollectionInfo>,
    pub entries: Vec<SecretServiceEntry>,
    pub error: Option<String>,
}

/// Checks whether a candidate item's attributes/label look relevant to Signal / Electron / Chromium.
pub fn is_relevant_item(label: &str, attrs: &HashMap<String, String>) -> bool {
    let schema = attrs.get("xdg:schema").map(String::as_str).unwrap_or("");
    if schema == "org.freedesktop.Secret.Generic"
        && attrs.get("application").map(String::as_str) == Some("org.aizome.Aizu")
    {
        return true;
    }
    if schema == "chrome_libsecret_os_crypt_password_v2" {
        return true;
    }
    if schema == "org.qt.keychain" {
        let server = attrs.get("server").map(String::as_str).unwrap_or("").to_ascii_lowercase();
        let user = attrs.get("user").map(String::as_str).unwrap_or("").to_ascii_lowercase();
        if server.contains("chrom")
            || server.contains("signal")
            || server.contains("electron")
            || user.contains("safe storage")
        {
            return true;
        }
    }
    let lower = label.to_ascii_lowercase();
    lower.contains("safe storage") || lower.contains("signal")
}

/// Scans `org.freedesktop.secrets` with strict D-Bus call timeouts so it never wedges.
pub fn scan_secret_service(timeout: Duration) -> SecretServiceScan {
    match scan_inner(timeout) {
        Ok(scan) => scan,
        Err(err) => {
            SecretServiceScan { available: false, collections: Vec::new(), entries: Vec::new(), error: Some(err) }
        }
    }
}

fn connect_with_timeout(timeout: Duration) -> Result<Connection, String> {
    connection::Builder::session()
        .map_err(|e| format!("session D-Bus unavailable: {e}"))?
        .method_timeout(timeout)
        .build()
        .map_err(|e| format!("session D-Bus connect failed: {e}"))
}

fn check_name_has_owner(conn: &Connection, name: &str) -> Result<bool, String> {
    let proxy = Proxy::new(conn, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus")
        .map_err(|e| e.to_string())?;
    proxy.call("NameHasOwner", &(name,)).map_err(|e| e.to_string())
}

fn open_plain_session(conn: &Connection) -> Result<OwnedObjectPath, String> {
    let service = Proxy::new(conn, SERVICE_BUS, SERVICE_PATH, IFACE_SERVICE).map_err(|e| e.to_string())?;
    let (_output, session_path): (OwnedValue, OwnedObjectPath) =
        service.call("OpenSession", &("plain", Value::from(""))).map_err(|e| format!("OpenSession failed: {e}"))?;
    Ok(session_path)
}

fn scan_inner(timeout: Duration) -> Result<SecretServiceScan, String> {
    let conn = connect_with_timeout(timeout)?;
    if !check_name_has_owner(&conn, SERVICE_BUS)? {
        return Ok(SecretServiceScan {
            available: false,
            collections: Vec::new(),
            entries: Vec::new(),
            error: Some("No org.freedesktop.secrets provider is running".into()),
        });
    }

    let service = Proxy::new(&conn, SERVICE_BUS, SERVICE_PATH, IFACE_SERVICE).map_err(|e| e.to_string())?;
    let session_path = open_plain_session(&conn)?;
    let collection_paths: Vec<OwnedObjectPath> =
        service.get_property("Collections").map_err(|e| format!("read Collections failed: {e}"))?;

    let mut collections = Vec::new();
    let mut entries = Vec::new();

    for col_path in collection_paths {
        let col_str = col_path.as_str().to_owned();
        let Ok(col) = Proxy::new(&conn, SERVICE_BUS, col_path.as_ref(), IFACE_COLLECTION) else {
            continue;
        };

        let label: String = col.get_property("Label").unwrap_or_else(|_| col_str.clone());
        let locked: bool = col.get_property("Locked").unwrap_or(true);
        let items: Vec<OwnedObjectPath> = col.get_property("Items").unwrap_or_default();

        collections.push(CollectionInfo {
            path: col_str.clone(),
            label: label.clone(),
            locked,
            item_count: items.len(),
        });

        if locked {
            continue;
        }

        for item_path in items {
            let Ok(item) = Proxy::new(&conn, SERVICE_BUS, item_path.as_ref(), IFACE_ITEM) else {
                continue;
            };

            let item_label: String = item.get_property("Label").unwrap_or_default();
            let attrs: HashMap<String, String> = item.get_property("Attributes").unwrap_or_default();
            if !is_relevant_item(&item_label, &attrs) {
                continue;
            }

            let secret_res: zbus::Result<(OwnedObjectPath, Vec<u8>, Vec<u8>, String)> =
                item.call("GetSecret", &(session_path.as_ref(),));
            if let Ok((_s, _params, value, _ct)) = secret_res {
                let schema = attrs.get("xdg:schema").cloned().unwrap_or_default();
                entries.push(SecretServiceEntry {
                    collection_path: col_str.clone(),
                    collection_label: label.clone(),
                    item_path: item_path.as_str().to_owned(),
                    label: item_label,
                    schema,
                    attributes: attrs,
                    secret: Zeroizing::new(value),
                });
            }
        }
    }

    if let Ok(sess) = Proxy::new(&conn, SERVICE_BUS, session_path.as_ref(), "org.freedesktop.Secret.Session") {
        let _: zbus::Result<()> = sess.call("Close", &());
    }

    Ok(SecretServiceScan { available: true, collections, entries, error: None })
}

/// Requests the desktop keyring to unlock a locked collection via its native prompt.
/// Returns `Ok(true)` if unlocked, `Ok(false)` if dismissed by the user.
pub fn unlock_collection(collection_path: &str, timeout: Duration) -> Result<bool, String> {
    let conn = connect_with_timeout(timeout)?;
    let service = Proxy::new(&conn, SERVICE_BUS, SERVICE_PATH, IFACE_SERVICE).map_err(|e| e.to_string())?;

    let obj = ObjectPath::try_from(collection_path).map_err(|e| e.to_string())?;
    let (unlocked, prompt_path): (Vec<OwnedObjectPath>, OwnedObjectPath) =
        service.call("Unlock", &(vec![obj],)).map_err(|e| format!("Unlock failed: {e}"))?;

    if !unlocked.is_empty() {
        return Ok(true);
    }
    if prompt_path.as_str() == "/" {
        return Ok(false);
    }

    let prompt_conn = connect_with_timeout(Duration::from_secs(60))?;
    let prompt =
        Proxy::new(&prompt_conn, SERVICE_BUS, prompt_path.as_ref(), IFACE_PROMPT).map_err(|e| e.to_string())?;
    let mut completed = prompt.receive_signal("Completed").map_err(|e| e.to_string())?;
    let _: () = prompt.call("Prompt", &("",)).map_err(|e| format!("Prompt failed: {e}"))?;

    if let Some(sig) = completed.next() {
        let (dismissed, _result): (bool, OwnedValue) = sig.body().deserialize().map_err(|e| e.to_string())?;
        return Ok(!dismissed);
    }
    Ok(false)
}

/// Stores Aizu's own native Secret Service entry for a verified Signal profile so
/// future launches unlock cleanly from the desktop's standard unlocked keyring
/// without touching Signal Desktop's own `config.json`.
pub fn store_native_key(profile_id: &str, profile_label: &str, hex_key: &str, timeout: Duration) -> Result<(), String> {
    let conn = connect_with_timeout(timeout)?;
    if !check_name_has_owner(&conn, SERVICE_BUS)? {
        return Err("Secret Service is not running".into());
    }
    let session_path = open_plain_session(&conn)?;

    let res = (|| -> Result<(), String> {
        let col_path = "/org/freedesktop/secrets/aliases/default";
        let col = Proxy::new(&conn, SERVICE_BUS, col_path, IFACE_COLLECTION)
            .or_else(|_| Proxy::new(&conn, SERVICE_BUS, "/org/freedesktop/secrets/collection/login", IFACE_COLLECTION))
            .map_err(|e| e.to_string())?;

        let mut attrs: HashMap<&str, &str> = HashMap::new();
        attrs.insert("xdg:schema", "org.freedesktop.Secret.Generic");
        attrs.insert("application", "org.aizome.Aizu");
        attrs.insert("service", "signal-db-key");
        attrs.insert("profile", profile_id);

        let label = format!("Aizu — Signal ({profile_label})");
        let mut props: HashMap<&str, Value<'_>> = HashMap::new();
        props.insert("org.freedesktop.Secret.Item.Label", Value::from(label.as_str()));
        props.insert("org.freedesktop.Secret.Item.Attributes", Value::from(attrs));

        let secret_struct: (ObjectPath<'_>, Vec<u8>, Vec<u8>, &str) =
            (session_path.as_ref(), Vec::new(), hex_key.as_bytes().to_vec(), "text/plain");

        let (item, prompt): (OwnedObjectPath, OwnedObjectPath) =
            col.call("CreateItem", &(props, secret_struct, true)).map_err(|e| format!("CreateItem failed: {e}"))?;

        if prompt.as_str() != "/" {
            // Subscribe to `Completed` BEFORE invoking `Prompt` on the same D-Bus connection that
            // owns the Secret Service session/prompt so a dismissed prompt or empty item path NEVER
            // reports success (Round 23 C1)!
            let p = Proxy::new(&conn, SERVICE_BUS, prompt.as_ref(), IFACE_PROMPT).map_err(|e| e.to_string())?;
            let mut completed = p.receive_signal("Completed").map_err(|e| e.to_string())?;
            let _: () = p.call("Prompt", &("",)).map_err(|e| format!("Keyring prompt failed: {e}"))?;
            let Some(sig) = completed.next() else {
                return Err("Keyring prompt closed without completing".into());
            };
            let (dismissed, result): (bool, OwnedValue) =
                sig.body().deserialize().map_err(|e| format!("Keyring prompt reply invalid: {e}"))?;
            if dismissed {
                return Err("Keyring prompt was dismissed".into());
            }
            let created_ok = OwnedObjectPath::try_from(result)
                .ok()
                .is_some_and(|path| path.as_str() != "/");
            if !created_ok {
                return Err("Keyring prompt completed without creating an item".into());
            }
        } else if item.as_str() == "/" {
            return Err("Secret Service CreateItem returned no item path".into());
        }
        Ok(())
    })();

    if let Ok(sess) = Proxy::new(&conn, SERVICE_BUS, session_path.as_ref(), "org.freedesktop.Secret.Session") {
        let _: zbus::Result<()> = sess.call("Close", &());
    }
    res
}
