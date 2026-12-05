//! Non-blocking KDE KWallet5 / KWallet6 D-Bus probe.
//!
//! Explicitly checks `NameHasOwner` on `org.freedesktop.DBus` BEFORE touching
//! `org.kde.kwalletd6` or `org.kde.kwalletd5`, so on desktops without KWallet
//! (such as Aizome) it returns immediately in <1ms without D-Bus-activating
//! or hanging on a missing daemon.

use std::time::Duration;

use zbus::blocking::{Proxy, connection};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct KWalletEntry {
    pub backend: String,
    pub wallet: String,
    pub folder: String,
    pub key: String,
    pub secret: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for KWalletEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KWalletEntry")
            .field("backend", &self.backend)
            .field("wallet", &self.wallet)
            .field("folder", &self.folder)
            .field("key", &self.key)
            .field("secret_len", &self.secret.len())
            .finish()
    }
}

const TARGETS: &[(&str, &str, &str)] =
    &[("kwallet6", "org.kde.kwalletd6", "/modules/kwalletd6"), ("kwallet5", "org.kde.kwalletd5", "/modules/kwalletd5")];

const FOLDERS: &[(&str, &str)] = &[
    ("Chromium Keys", "Chromium Safe Storage"),
    ("Chrome Keys", "Chrome Safe Storage"),
    ("Signal Keys", "Signal Safe Storage"),
];

/// Probes active KWallet6 / KWallet5 daemons without ever spawning them or blocking.
pub fn scan_kwallet(timeout: Duration) -> Vec<KWalletEntry> {
    let Ok(builder) = connection::Builder::session() else {
        return Vec::new();
    };
    let Ok(conn) = builder.method_timeout(timeout).build() else {
        return Vec::new();
    };
    let Ok(dbus) = Proxy::new(&conn, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus") else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for &(backend, bus_name, obj_path) in TARGETS {
        let owned: bool = dbus.call("NameHasOwner", &(bus_name,)).unwrap_or(false);
        if !owned {
            continue;
        }
        let Ok(proxy) = Proxy::new(&conn, bus_name, obj_path, "org.kde.KWallet") else {
            continue;
        };

        let wallet: String = proxy.call("networkWallet", &()).unwrap_or_else(|_| "kdewallet".to_owned());
        let handle: i32 = proxy.call("open", &(wallet.as_str(), 0i64, "Aizu")).unwrap_or(-1);
        if handle < 0 {
            continue;
        }

        for &(folder, key) in FOLDERS {
            let has_folder: bool = proxy.call("hasFolder", &(handle, folder, "Aizu")).unwrap_or(false);
            if !has_folder {
                continue;
            }
            if let Ok(pw) = proxy.call::<_, _, String>("readPassword", &(handle, folder, key, "Aizu"))
                && !pw.is_empty()
            {
                out.push(KWalletEntry {
                    backend: backend.to_owned(),
                    wallet: wallet.clone(),
                    folder: folder.to_owned(),
                    key: key.to_owned(),
                    secret: Zeroizing::new(pw.into_bytes()),
                });
            }
        }
        let _: zbus::Result<i32> = proxy.call("close", &(handle, false, "Aizu"));
    }
    out
}
