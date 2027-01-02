//! Keeps stored secrets out of WinBox replies for accounts without the `sensitive` policy.
//!
//! The columns are listed by window and field id, so what is removed never depends on the value.

use std::borrow::Cow;
use std::sync::{Arc, Mutex};

use openros_engine::Engine;
use openros_sys::SystemBackend;

use crate::m2::{M2Message, M2Value, STD_ADD, STD_OBJECTS};
use crate::{SYS_CMD, SYS_FROM, SYS_TO};

/// Which value type a column carries. A number is only narrowed to one type where the same
/// window reuses it for something that is not a secret.
#[derive(Clone, Copy)]
enum Kind {
    Any,
    Text,
    Raw,
}

const SECRET_COLUMNS: &[(&[u32], u32, Kind)] = &[
    // Interfaces: MACsec key, WireGuard private key, tunnel IPsec secret, CAPsMAN passphrase.
    (&[20, 0], 0x03, Kind::Raw),
    (&[20, 0], 0x03E9, Kind::Text),
    (&[20, 0], 0x07DB, Kind::Any),
    (&[20, 0], 0x2004, Kind::Any),
    // WireGuard peers: private key, preshared key, generated client configuration.
    (&[20, 110], 0x400, Kind::Any),
    (&[20, 110], 0x3F1, Kind::Any),
    (&[20, 110], 0x403, Kind::Any),
    // L2TP server and secrets, PPP secrets.
    (&[27, 31], 0xD1, Kind::Any),
    (&[27, 33], 0x03, Kind::Any),
    (&[27, 101], 0x02, Kind::Any),
    // E-mail, hotspot users, IPsec identities.
    (&[40], 0x09, Kind::Any),
    (&[63, 1], 0x02, Kind::Any),
    (&[85, 14], 0x07, Kind::Any),
    (&[85, 14], 0x0D, Kind::Any),
    // CAPsMAN security and configurations.
    (&[88, 150], 0x2004, Kind::Any),
    (&[88, 152], 0x2004, Kind::Any),
    // CAPsMAN access list: per-client Wi-Fi passphrase.
    (&[88, 161], 0x900D, Kind::Any),
    // User manager: advanced, routers, users.
    (&[100, 2], 0x02, Kind::Any),
    (&[100, 3], 0x01, Kind::Any),
    (&[100, 4], 0x01, Kind::Any),
    (&[100, 4], 0x08, Kind::Any),
    // RoMON ports and settings, MQTT brokers.
    (&[127, 1], 0x04, Kind::Any),
    (&[127, 2], 0x03, Kind::Any),
    (&[143, 2], 0x06, Kind::Any),
    // Container configuration (its process environment), environment values, registry password.
    (&[146, 1], 0x1E, Kind::Any),
    (&[146, 3], 0x67, Kind::Any),
    (&[146, 5], 0x131, Kind::Any),
];

/// WinBox lists the fields a save clears in this array.
const CLEARED_FIELDS: u32 = 0x00FF_0014;

fn has_secret_columns(path: &[u32]) -> bool {
    SECRET_COLUMNS.iter().any(|(p, _, _)| *p == path)
}

fn is_secret(path: &[u32], id: u32, value: &M2Value) -> bool {
    SECRET_COLUMNS.iter().any(|(p, field, kind)| {
        *p == path
            && *field == id
            && match kind {
                Kind::Any => true,
                Kind::Text => matches!(value, M2Value::Str(_)),
                Kind::Raw => matches!(value, M2Value::Raw(_)),
            }
    })
}

fn is_empty(value: &M2Value) -> bool {
    match value {
        M2Value::Str(s) => s.is_empty(),
        M2Value::Raw(b) => b.is_empty(),
        M2Value::StrArray(a) => a.is_empty(),
        _ => false,
    }
}

fn may_read<B: SystemBackend>(user: &str, engine: &Arc<Mutex<Engine<B>>>) -> bool {
    let guard = engine.lock().expect("engine mutex poisoned");
    guard.actor_has_policy(user, openros_auth::Policy::Sensitive)
}

/// Remove the secret columns from replies and events. `path` is the requested window; events
/// name theirs in `SYS_FROM`.
pub(crate) fn withhold<B: SystemBackend>(
    replies: &mut [M2Message],
    path: Option<&[u32]>,
    user: &str,
    engine: &Arc<Mutex<Engine<B>>>,
) {
    // The policy lookup is skipped for windows that have nothing to hide.
    let mut allowed = None;
    for reply in replies {
        let path = match path {
            Some(p) => p.to_vec(),
            None => reply.get_u32_array(SYS_FROM).unwrap_or(&[]).to_vec(),
        };
        if !has_secret_columns(&path) || *allowed.get_or_insert_with(|| may_read(user, engine)) {
            continue;
        }
        strip(reply, &path);
    }
}

/// Columns sit in the message itself or in each object of a list reply.
fn strip(msg: &mut M2Message, path: &[u32]) {
    msg.fields
        .retain(|(id, value)| !is_secret(path, *id, value));
    for (id, value) in &mut msg.fields {
        if *id == STD_OBJECTS & 0x00FF_FFFF
            && let M2Value::MsgArray(objects) = value
        {
            for object in objects {
                strip(object, path);
            }
        }
    }
}

/// An account that never received a secret sends its column back empty when it saves the
/// window. Drop it so the stored value stays. New objects are left as sent.
pub(crate) fn keep_stored<'a, B: SystemBackend>(
    msg: &'a M2Message,
    user: &str,
    engine: &Arc<Mutex<Engine<B>>>,
) -> Cow<'a, M2Message> {
    let path = msg.get_u32_array(SYS_TO).unwrap_or(&[]);
    if !has_secret_columns(path) || msg.get_u32(SYS_CMD) == Some(STD_ADD) || may_read(user, engine)
    {
        return Cow::Borrowed(msg);
    }
    let path = path.to_vec();
    // WireGuard peers also send "no key" as a mode: 0x401 for the private key (0x400), 0x402
    // for the preshared key (0x3F1).
    let peers = path == [20, 110];
    let mut kept = msg.clone();
    kept.fields.retain_mut(|(id, value)| {
        if is_secret(&path, *id, value) && is_empty(value) {
            return false;
        }
        match value {
            M2Value::U32(0) => !(peers && matches!(*id, 0x401 | 0x402)),
            M2Value::U32Array(cleared) if *id == CLEARED_FIELDS => {
                cleared.retain(|v| {
                    let v = v & 0x00FF_FFFF;
                    let secret = SECRET_COLUMNS.iter().any(|(p, field, kind)| {
                        *p == path && *field == v && !matches!(kind, Kind::Raw | Kind::Text)
                    });
                    !(secret || peers && matches!(v, 0x401 | 0x402))
                });
                true
            }
            _ => true,
        }
    });
    Cow::Owned(kept)
}
