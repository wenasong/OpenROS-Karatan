//! Rights matrix: what `read`, `write` and `full` accounts can do through the CLI, REST
//! (resources and `/rest/exec`), ROSAPI and WinBox. To cover another action, add one entry
//! to `cases()`. The IPC socket's identity check is tested in `daemon.rs`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use num_bigint::BigUint;
use openros_auth::AuthStore;
use openros_engine::Engine;
use openros_proto_rest::{HttpRequest, handle_http_request};
use openros_proto_winbox::WinboxCredentials;
use openros_proto_winbox::ecsrp5::{
    ec_add, ec_mul, ec_neg, gen_stream_keys, generator_g, lift_x, password_validator_priv, redp1,
    to_montgomery,
};
use openros_proto_winbox::m2::{M2Message, SYS_CMD, SYS_ERRNO, SYS_FROM, SYS_REQID, SYS_TO};
use openros_proto_winbox::transport::{decrypt_frame, encrypt_wire};
use openros_script::{ScriptVm, execute_cli_line};
use openros_sys::{MockBackend, SystemBackend};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const USERS: [(&str, &str); 3] = [("read", "rita"), ("write", "wawan"), ("full", "fani")];
const PASSWORD: &str = "Matrix-pass-1";
const SECRET: &str = "Ppp-secret-77";
const SEED: &str = "seed.lan";

const ALL: &[&str] = &["read", "write", "full"];
const WRITERS: &[&str] = &["write", "full"];
const ADMINS: &[&str] = &["full"];

/// How to tell that an attempt got through.
#[derive(Clone, Copy)]
enum Effect {
    /// The action creates an item; this command lists it. `{tag}` in a request is its name.
    Creates(&'static str),
    /// The action reads; the answer must contain this text.
    Shows(&'static str),
    /// The router says it does it; WinBox only answers without an error.
    Says(&'static str),
    /// The action takes this item out of this list.
    Removes(&'static str, &'static str),
    /// The action puts this item back into this list.
    Restores(&'static str, &'static str),
}

struct Case {
    name: &'static str,
    allowed: &'static [&'static str],
    /// Interfaces that do not offer the result to anyone.
    not_on: &'static [&'static str],
    effect: Effect,
    /// Commands `admin` runs first. Such a case gets a new router for every attempt.
    prep: &'static [&'static str],
    /// Also what `/rest/exec` is asked to run.
    cli: &'static str,
    /// Method, path, JSON body. `None` when there is no such action.
    rest: Option<(&'static str, &'static str, &'static str)>,
    api: Option<&'static [&'static str]>,
    winbox: Option<fn(&str) -> M2Message>,
}

fn cases() -> Vec<Case> {
    vec![
        Case {
            name: "read the DNS list",
            allowed: ALL,
            not_on: &[],
            effect: Effect::Shows(SEED),
            prep: &[],
            cli: "/ip dns static print",
            rest: Some(("GET", "/rest/ip/dns/static", "")),
            api: Some(&["/ip/dns/static/print"]),
            winbox: Some(|_| m2(&[14, 3], STD_LIST)),
        },
        Case {
            name: "add a DNS entry",
            allowed: WRITERS,
            not_on: &[],
            effect: Effect::Creates("/ip dns static print"),
            prep: &[],
            cli: "/ip dns static add name={tag} address=10.0.0.9",
            rest: Some((
                "PUT",
                "/rest/ip/dns/static",
                r#"{"name":"{tag}","address":"10.0.0.9"}"#,
            )),
            api: Some(&["/ip/dns/static/add", "=name={tag}", "=address=10.0.0.9"]),
            winbox: Some(|tag| {
                let mut msg = m2(&[14, 3], STD_ADD);
                msg.add_string(0x01, tag);
                msg.add_u32(0x05, u32::from_le_bytes([10, 0, 0, 9]));
                msg
            }),
        },
        Case {
            name: "add a user",
            allowed: ADMINS,
            not_on: &[],
            effect: Effect::Creates("/user print"),
            prep: &[],
            cli: "/user add name={tag} group=full password=Xx-pass-123",
            rest: Some((
                "PUT",
                "/rest/user",
                r#"{"name":"{tag}","group":"full","password":"Xx-pass-123"}"#,
            )),
            api: Some(&[
                "/user/add",
                "=name={tag}",
                "=group=full",
                "=password=Xx-pass-123",
            ]),
            winbox: Some(|tag| {
                let mut msg = m2(&[13, 1], STD_ADD);
                msg.add_string(0x01, tag);
                msg.add_string(0x03, "Xx-pass-123");
                msg
            }),
        },
        Case {
            name: "add a user group",
            allowed: ADMINS,
            not_on: &[],
            effect: Effect::Creates("/user group print"),
            prep: &[],
            cli: "/user group add name={tag} policy=read",
            rest: Some((
                "PUT",
                "/rest/user/group",
                r#"{"name":"{tag}","policy":"read"}"#,
            )),
            api: Some(&["/user/group/add", "=name={tag}", "=policy=read"]),
            winbox: None,
        },
        Case {
            name: "see a PPP secret's password",
            allowed: ADMINS,
            // REST and ROSAPI leave passwords out of the list for every group.
            not_on: &["rest", "api"],
            effect: Effect::Shows(SECRET),
            prep: &[],
            cli: "/ppp secret print detail",
            rest: Some(("GET", "/rest/ppp/secret", "")),
            api: Some(&["/ppp/secret/print"]),
            winbox: Some(|_| m2(&[27, 101], STD_LIST)),
        },
        Case {
            name: "reboot",
            allowed: WRITERS,
            // REST has no command for this; the request must still get nowhere.
            not_on: &["rest"],
            effect: Effect::Says("Rebooting"),
            prep: &[],
            cli: "/system reboot",
            rest: Some(("POST", "/rest/system/reboot", "")),
            api: Some(&["/system/reboot"]),
            winbox: Some(|_| m2(&[24], 5)),
        },
        Case {
            name: "reset the configuration",
            allowed: ADMINS,
            not_on: &["rest"],
            effect: Effect::Removes("/ip dns static print", SEED),
            prep: &[],
            cli: "/system reset-configuration",
            rest: Some(("POST", "/rest/system/reset-configuration", "")),
            api: Some(&["/system/reset-configuration"]),
            winbox: None,
        },
        Case {
            name: "undo an ordinary change",
            allowed: WRITERS,
            not_on: &[],
            effect: Effect::Removes("/ip dns static print", "undo.lan"),
            prep: &["/ip dns static add name=undo.lan address=10.0.0.7"],
            cli: "/undo",
            rest: None,
            api: None,
            winbox: Some(|_| m2(&[17], 0x80001)),
        },
        Case {
            name: "undo the removal of an account",
            allowed: ADMINS,
            not_on: &[],
            effect: Effect::Restores("/user print", "victim"),
            prep: &[
                "/user add name=victim group=full password=Vi-pass-123",
                "/user remove victim",
            ],
            cli: "/undo",
            rest: None,
            api: None,
            winbox: Some(|_| m2(&[17], 0x80001)),
        },
    ]
}

use openros_proto_winbox::m2::{STD_ADD, STD_LIST};

fn m2(to: &[u32], cmd: u32) -> M2Message {
    let mut msg = M2Message::new();
    msg.add_u32_array(SYS_TO, to.to_vec());
    msg.add_u32_array(SYS_FROM, vec![0, 1]);
    msg.add_u32(SYS_CMD, cmd);
    msg.add_u32(SYS_REQID, 1);
    msg
}

struct Router {
    engine: Arc<Mutex<Engine<MockBackend>>>,
    auth: Arc<Mutex<AuthStore>>,
    winbox_port: u16,
}

impl Router {
    async fn new() -> Self {
        let mut engine = Engine::new(MockBackend::new());
        for (group, user) in USERS {
            let line = format!("/user add name={user} group={group} password={PASSWORD}");
            engine.execute(&line, "admin").unwrap();
        }
        engine
            .execute(
                &format!("/ip dns static add name={SEED} address=10.0.0.1"),
                "admin",
            )
            .unwrap();
        engine
            .execute(
                &format!("/ppp secret add name=dialup password={SECRET}"),
                "admin",
            )
            .unwrap();
        let mut auth = AuthStore::default();
        auth.sync_from_tables(
            &engine.backend().list_generic("user/group"),
            &engine.backend().list_generic("user"),
        );
        let mut creds = WinboxCredentials::with_admin_password("");
        for (_, user) in USERS {
            creds.set_user(user, PASSWORD);
        }
        let engine = Arc::new(Mutex::new(engine));
        let auth = Arc::new(Mutex::new(auth));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let winbox_port = listener.local_addr().unwrap().port();
        tokio::spawn(openros_proto_winbox::serve_listener(
            listener,
            engine.clone(),
            auth.clone(),
            Arc::new(Mutex::new(creds)),
        ));
        Router {
            engine,
            auth,
            winbox_port,
        }
    }

    fn admin_sees(&self, command: &str, needle: &str) -> bool {
        let mut engine = self.engine.lock().unwrap();
        engine
            .execute(command, "admin")
            .unwrap()
            .text
            .contains(needle)
    }

    fn cli(&self, user: &str, line: &str) -> String {
        let mut engine = self.engine.lock().unwrap();
        let mut context = Vec::new();
        match execute_cli_line(&mut ScriptVm::new(), &mut engine, &mut context, line, user) {
            Ok(out) => out.text,
            Err(err) => err,
        }
    }

    fn rest(&self, user: &str, method: &str, path: &str, body: &str) -> String {
        let basic = base64(format!("{user}:{PASSWORD}").as_bytes());
        let request = HttpRequest {
            method: method.into(),
            path: path.into(),
            headers: BTreeMap::from([("authorization".into(), format!("Basic {basic}"))]),
            body: body.as_bytes().to_vec(),
        };
        let reply = handle_http_request(&request, &self.engine, &self.auth);
        String::from_utf8_lossy(&reply.body).into_owned()
    }

    async fn api(&self, user: &str, words: &[String]) -> String {
        let login = [
            "/login".to_string(),
            format!("=name={user}"),
            format!("=password={PASSWORD}"),
        ];
        let mut input = Vec::new();
        for sentence in [&login[..], words] {
            let words: Vec<&str> = sentence.iter().map(String::as_str).collect();
            input.extend(openros_proto_rosapi::encode_sentence(&words));
        }
        let mut output = Vec::new();
        openros_proto_rosapi::handle_session_async(
            &mut input.as_slice(),
            &mut output,
            self.engine.clone(),
            self.auth.clone(),
        )
        .await
        .unwrap();
        String::from_utf8_lossy(&output).into_owned()
    }
}

fn base64(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(TABLE[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

async fn handshake_send(stream: &mut TcpStream, body: &[u8]) {
    let mut frame = vec![body.len() as u8, 0x06];
    frame.extend_from_slice(body);
    stream.write_all(&frame).await.unwrap();
}

async fn frame_read(stream: &mut TcpStream) -> Vec<u8> {
    let mut payload = Vec::new();
    loop {
        let mut head = [0u8; 2];
        stream.read_exact(&mut head).await.unwrap();
        if payload.is_empty() && head == [0, 0xFF] {
            continue;
        }
        let start = payload.len();
        payload.resize(start + head[0] as usize, 0);
        stream.read_exact(&mut payload[start..]).await.unwrap();
        if head[0] < 0xFF {
            return payload;
        }
    }
}

/// Log in with EC-SRP5 as the WinBox client does, send one request and return the reply.
async fn winbox(port: u16, user: &str, request: M2Message) -> M2Message {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let a = BigUint::from_bytes_be(&[0x33u8; 32]);
    let (xa, parity) = to_montgomery(&ec_mul(&a, &generator_g()).unwrap());
    let mut hello = format!("{user}\0").into_bytes();
    hello.extend_from_slice(&xa);
    hello.push(parity);
    handshake_send(&mut stream, &hello).await;
    let reply = frame_read(&mut stream).await;
    let i = BigUint::from_bytes_be(&password_validator_priv(user, PASSWORD, &reply[33..49]));
    let (xg, _) = to_montgomery(&ec_mul(&i, &generator_g()).unwrap());
    let server_key = lift_x(&BigUint::from_bytes_be(&reply[..32]), reply[32]).unwrap();
    let public = ec_add(Some(&server_key), Some(&ec_neg(&redp1(&xg, 0)))).unwrap();
    let mut hash = Sha256::new();
    hash.update(xa);
    hash.update(&reply[..32]);
    let j: [u8; 32] = hash.finalize().into();
    let scalar = &a + BigUint::from_bytes_be(&j) * &i;
    let (z, _) = to_montgomery(&ec_mul(&scalar, &public).unwrap());
    let mut hash = Sha256::new();
    hash.update(j);
    hash.update(z);
    let confirm: [u8; 32] = hash.finalize().into();
    handshake_send(&mut stream, &confirm).await;
    assert_eq!(frame_read(&mut stream).await.len(), 32, "WinBox login");

    let secret: [u8; 32] = Sha256::digest(z).into();
    let keys = gen_stream_keys(false, &secret);
    let wire = encrypt_wire(
        &keys.tx_aes,
        &keys.tx_hmac,
        &[0x55u8; 16],
        &request.encode(),
    );
    stream.write_all(&wire).await.unwrap();
    let payload = frame_read(&mut stream).await;
    let plain = decrypt_frame(&keys.rx_aes, &keys.rx_hmac, &payload).unwrap();
    M2Message::parse(&plain).unwrap()
}

/// Run every case through one interface and describe what came out wrong.
async fn run_interface(interface: &str) -> Vec<String> {
    let shared = Router::new().await;
    let mut wrong = Vec::new();
    for (c, case) in cases().iter().enumerate() {
        for (group, user) in USERS {
            // `/rest/exec` is a POST, so it takes the `write` policy whatever the command.
            let expected = case.allowed.contains(&group)
                && !case.not_on.contains(&interface)
                && !(interface == "exec" && group == "read");
            let tag = format!("m{c}-{interface}-{group}");
            let fill = |text: &str| text.replace("{tag}", &tag);
            let fresh;
            let router = if case.prep.is_empty() && !matches!(case.effect, Effect::Removes(..)) {
                &shared
            } else {
                fresh = Router::new().await;
                for command in case.prep {
                    fresh
                        .engine
                        .lock()
                        .unwrap()
                        .execute(command, "admin")
                        .unwrap();
                }
                &fresh
            };
            let answer = match interface {
                "cli" => router.cli(user, &fill(case.cli)),
                "exec" => {
                    let command = fill(case.cli).replace('"', "\\\"");
                    let body = format!("{{\"command\":\"{command}\"}}");
                    router.rest(user, "POST", "/rest/exec", &body)
                }
                "rest" => {
                    let Some((method, path, body)) = case.rest else {
                        continue;
                    };
                    router.rest(user, method, path, &fill(body))
                }
                "api" => {
                    let Some(api) = case.api else { continue };
                    let words: Vec<String> = api.iter().map(|w| fill(w)).collect();
                    router.api(user, &words).await
                }
                _ => {
                    let Some(build) = case.winbox else { continue };
                    let reply = winbox(router.winbox_port, user, build(&tag)).await;
                    match reply.get_u32(SYS_ERRNO) {
                        Some(_) => String::new(),
                        None => String::from_utf8_lossy(&reply.encode()).into_owned(),
                    }
                }
            };
            let passed = match case.effect {
                Effect::Creates(list) => router.admin_sees(list, &tag),
                Effect::Shows(text) => answer.contains(text),
                Effect::Says(_) if interface == "winbox" => !answer.is_empty(),
                Effect::Says(_) if interface == "api" => !answer.contains("!trap"),
                Effect::Says(text) => answer.contains(text),
                Effect::Removes(list, item) => !router.admin_sees(list, item),
                Effect::Restores(list, item) => router.admin_sees(list, item),
            };
            if passed != expected {
                let said: String = answer.chars().take(160).collect();
                wrong.push(format!(
                    "{} / {interface} / {group}: {}; reply {said:?}",
                    case.name,
                    if expected {
                        "should work but did not"
                    } else {
                        "got through"
                    }
                ));
            }
        }
    }
    wrong
}

#[test]
fn each_group_can_do_only_what_its_policies_allow() {
    // One thread per interface, each with its own router, to keep the run short.
    let wrong: Vec<String> = std::thread::scope(|scope| {
        ["cli", "exec", "rest", "api", "winbox"]
            .map(|interface| {
                scope.spawn(move || {
                    tokio::runtime::Runtime::new()
                        .unwrap()
                        .block_on(run_interface(interface))
                })
            })
            .into_iter()
            .flat_map(|worker| worker.join().unwrap())
            .collect()
    });
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}
