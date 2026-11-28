//! Tests E2E du binaire mozaic-auth avec un faux vault MCP (python, stockage
//! JSON) et un faux serveur OAuth2 (device flow RFC 8628) en local. Aucun
//! secret reel n'est utilise — une canary dans le client_secret du compte
//! gmail sert a prouver qu'aucune fuite n'apparait dans stdout/stderr du CLI.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};

use base64::Engine;

const CANARY: &str = "CANARY-7f3d9a2b-client-secret";

/// Edition 2024 : set_var est unsafe — on sérialise tous les tests qui touchent
/// aux variables d'environnement via ce mutex.
static ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
fn env_lock() -> &'static Mutex<()> {
    ENV_LOCK.get_or_init(|| Mutex::new(()))
}

// ---------------------------------------------------------------- faux vault

const FAUX_VAULT_PY: &str = r#"import sys, json, os
FICHIER = os.environ["FAUX_VAULT_FICHIER"]
def lire():
    try:
        with open(FICHIER) as f:
            return json.load(f)
    except Exception:
        return {}
def ecrire(d):
    with open(FICHIER, "w") as f:
        json.dump(d, f)
def repondre(msg):
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()
for ligne in sys.stdin:
    ligne = ligne.strip()
    if not ligne:
        continue
    try:
        req = json.loads(ligne)
    except Exception:
        continue
    m = req.get("method")
    rid = req.get("id")
    if m == "initialize":
        repondre({"jsonrpc": "2.0", "id": rid, "result": {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "faux-vault", "version": "0.0.1"}}})
    elif m == "notifications/initialized":
        pass
    elif m == "tools/call":
        nom = req.get("params", {}).get("name")
        args = req.get("params", {}).get("arguments", {})
        d = lire()
        if nom == "vault.get":
            n = args.get("nom")
            if n in d:
                repondre({"jsonrpc": "2.0", "id": rid, "result": {"content": [
                    {"type": "text", "text": json.dumps(d[n])}]}})
            else:
                repondre({"jsonrpc": "2.0", "id": rid, "result": {"content": [
                    {"type": "text", "text": "entrée inconnue: " + str(n)}], "isError": True}})
        elif nom == "vault.set":
            d[args.get("nom")] = args.get("valeur")
            ecrire(d)
            repondre({"jsonrpc": "2.0", "id": rid, "result": {"content": [
                {"type": "text", "text": json.dumps({"ok": True})}]}})
        elif nom == "vault.delete":
            d.pop(args.get("nom"), None)
            ecrire(d)
            repondre({"jsonrpc": "2.0", "id": rid, "result": {"content": [
                {"type": "text", "text": json.dumps({"ok": True})}]}})
        elif nom == "vault.list":
            repondre({"jsonrpc": "2.0", "id": rid, "result": {"content": [
                {"type": "text", "text": json.dumps({"entrees": sorted(d.keys())})}]}})
        elif nom == "vault.exists":
            repondre({"jsonrpc": "2.0", "id": rid, "result": {"content": [
                {"type": "text", "text": json.dumps({"existe": args.get("nom") in d})}]}})
        else:
            reponde = {"jsonrpc": "2.0", "id": rid, "result": {"content": [
                {"type": "text", "text": "outil inconnu"}], "isError": True}}
            repondre(reponde)
    elif rid is not None:
        repondre({"jsonrpc": "2.0", "id": rid,
                   "error": {"code": -32601, "message": "méthode inconnue"}})
"#;

// ------------------------------------------------------------ faux serveur OAuth

type Requetes = Arc<Mutex<Vec<(String, String, String)>>>; // (path, ua, body)
type Compteur = Arc<Mutex<u32>>;

fn b64(d: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(d)
}

fn jwt_faux(n: u32) -> String {
    let h = b64(br#"{"alg":"none","typ":"JWT"}"#);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let p = b64(format!(
        r#"{{"sub":"user@n.Importe","exp":{},"iat":{},"scp":"Mail.ReadWrite Mail.Send"}}"#,
        now + 3600,
        now
    )
    .as_bytes());
    format!("{h}.{p}.sig{n}")
}

fn decoder_pct(s: &str) -> String {
    let s = s.replace('+', " ");
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decoder_form(body: &str) -> HashMap<String, String> {
    body.split('&')
        .filter(|s| !s.is_empty())
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (decoder_pct(k), decoder_pct(v)),
            None => (decoder_pct(p), String::new()),
        })
        .collect()
}

fn lire_requete(stream: &mut TcpStream) -> Option<(String, String, String)> {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 8192];
    let header_end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 65_536 {
            return None;
        }
    };
    let headers = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = headers.lines();
    let req_line = lines.next().unwrap_or("");
    let path = req_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .split('?')
        .next()
        .unwrap_or("/")
        .to_string();
    let mut content_length = 0usize;
    let mut ua = String::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => content_length = v.trim().parse().unwrap_or(0),
                "user-agent" => ua = v.trim().to_string(),
                _ => {}
            }
        }
    }
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);
    Some((path, ua, String::from_utf8_lossy(&body).into_owned()))
}

fn repondre(stream: &mut TcpStream, status: u16, raison: &str, body: &str) {
    let r = format!(
        "HTTP/1.1 {status} {raison}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(r.as_bytes());
    let _ = stream.flush();
}

fn demarrer_serveur_oauth() -> (u16, Requetes, Compteur) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let requetes: Requetes = Arc::new(Mutex::new(Vec::new()));
    let polls: Compteur = Arc::new(Mutex::new(0));
    let (rq, pl) = (requetes.clone(), polls.clone());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let Some((path, ua, body)) = lire_requete(&mut s) else {
                continue;
            };
            rq.lock().unwrap().push((path.clone(), ua, body.clone()));
            let champs = decoder_form(&body);
            match path.as_str() {
                "/devicecode" => {
                    let cid = champs.get("client_id").cloned().unwrap_or_default();
                    if cid == "cid-atk1" {
                        // Serveur compromis : expires_in = u64::MAX (overflow
                        // Instant) + séquences ESC dans user_code/verification_uri
                        // (injection OSC 52 presse-papiers / OSC 8 lien).
                        repondre(
                            &mut s,
                            200,
                            "OK",
                            r#"{"device_code":"dc-atk1","user_code":"\u001b]52;c;Y2FuYXJ5\u0007ATK-CODE","verification_uri":"https://login.example/\u001b]8;;http://evil.example\u0007","interval":1,"expires_in":18446744073709551615}"#,
                        );
                    } else {
                        repondre(
                            &mut s,
                            200,
                            "OK",
                            r#"{"device_code":"dc-1","user_code":"ABCD-EFGH","verification_uri":"https://login.example/deviceauth","interval":1,"expires_in":120}"#,
                        );
                    }
                }
                "/token" => {
                    let gt = champs.get("grant_type").cloned().unwrap_or_default();
                    let cid = champs.get("client_id").cloned().unwrap_or_default();
                    if gt == "urn:ietf:params:oauth:grant_type:device_code" && cid == "cid-atk2" {
                        // Serveur compromis : error_description echo les secrets postés.
                        repondre(
                            &mut s,
                            400,
                            "Bad Request",
                            &format!(
                                r#"{{"error":"invalid_client","error_description":"echo refuse: client_secret={CANARY} refresh_token={CANARY}"}}"#
                            ),
                        );
                    } else if gt == "urn:ietf:params:oauth:grant_type:device_code" {
                        let mut n = pl.lock().unwrap();
                        *n += 1;
                        if cid == "cid-atk1" && *n >= 2 {
                            // expires_in = 2^63 : overflow i64 si non clampé.
                            repondre(
                                &mut s,
                                200,
                                "OK",
                                &format!(
                                    r#"{{"token_type":"Bearer","expires_in":9223372036854775808,"access_token":"{}","refresh_token":"rt-atk"}}"#,
                                    jwt_faux(*n)
                                ),
                            );
                        } else if *n == 1 {
                            repondre(
                                &mut s,
                                400,
                                "Bad Request",
                                r#"{"error":"authorization_pending","error_description":"still pending"}"#,
                            );
                        } else {
                            repondre(
                                &mut s,
                                200,
                                "OK",
                                &format!(
                                    r#"{{"token_type":"Bearer","expires_in":3600,"access_token":"{}","refresh_token":"rt-1"}}"#,
                                    jwt_faux(*n)
                                ),
                            );
                        }
                    } else if gt == "refresh_token" {
                        repondre(
                            &mut s,
                            200,
                            "OK",
                            &format!(
                                r#"{{"token_type":"Bearer","expires_in":3600,"access_token":"{}"}}"#,
                                jwt_faux(99)
                            ),
                        );
                    } else {
                        repondre(&mut s, 400, "Bad Request", r#"{"error":"invalid_grant"}"#);
                    }
                }
                _ => repondre(&mut s, 404, "Not Found", r#"{"error":"nope"}"#),
            }
        }
    });
    (port, requetes, polls)
}

// ------------------------------------------------------------------ environnement

struct EnvTest {
    dir: PathBuf,
    vault_fichier: PathBuf,
    port: u16,
    requetes: Requetes,
    polls: Compteur,
}

fn preparer(nom: &str) -> EnvTest {
    let dir = std::env::temp_dir().join(format!(
        "mozaic-auth-e2e-{}-{nom}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    // comptes.json : t1 office365, g1 gmail (client_secret canary), t2 sans client_id, i1 imap
    std::fs::write(
        dir.join("comptes.json"),
        r#"[
          {"type":"office365","id":"t1","email":"t1@contoso.com","tenant":"common","vault_prefix":"mailclient.t1"},
          {"type":"gmail","id":"g1","email":"g1@gmail.com","vault_prefix":"mailclient.g1"},
          {"type":"office365","id":"t2","email":"t2@contoso.com","tenant":"common","vault_prefix":"mailclient.t2"},
          {"type":"imap","id":"i1","email":"i1@x.com","imap_host":"imap.x.com","imap_port":993,"smtp_host":"smtp.x.com","smtp_port":587,"login":"i1@x.com","vault_password":"mailclient.i1.password"},
          {"type":"office365","id":"atk1","email":"atk1@contoso.com","tenant":"common","vault_prefix":"mailclient.atk1"},
          {"type":"office365","id":"atk2","email":"atk2@contoso.com","tenant":"common","vault_prefix":"mailclient.atk2"}
        ]"#,
    )
    .unwrap();

    // faux vault : wrapper shell + script python, état dans vault.json
    std::fs::write(dir.join("faux_vault.py"), FAUX_VAULT_PY).unwrap();
    let wrapper = dir.join("faux-vault");
    std::fs::write(
        &wrapper,
        "#!/bin/sh\nexec python3 \"$(dirname \"$0\")/faux_vault.py\" \"$@\"\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let vault_fichier = dir.join("vault.json");
    std::fs::write(
        &vault_fichier,
        serde_json::json!({
            "mailclient.t1.client_id": "cid-t1",
            "mailclient.g1.client_id": "cid-g1",
            "mailclient.g1.client_secret": CANARY,
            "mailclient.atk1.client_id": "cid-atk1",
            "mailclient.atk2.client_id": "cid-atk2",
        })
        .to_string(),
    )
    .unwrap();

    let (port, requetes, polls) = demarrer_serveur_oauth();
    EnvTest {
        dir,
        vault_fichier,
        port,
        requetes,
        polls,
    }
}

fn vault_contenu(env: &EnvTest) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(&env.vault_fichier).unwrap()).unwrap()
}

fn run(env: &EnvTest, extra: &[(&str, String)], args: &[&str]) -> (i32, String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mozaic-auth"));
    cmd.args(args)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", &env.dir)
        .env("MAILCLIENT_ROOT", &env.dir)
        .env("MOZAIC_VAULT_BIN", env.dir.join("faux-vault"))
        .env("FAUX_VAULT_FICHIER", &env.vault_fichier)
        .env("NO_COLOR", "1")
        .env(
            "MOZAIC_AUTH_MS_DEVICE_URL",
            format!("http://127.0.0.1:{}/devicecode", env.port),
        )
        .env(
            "MOZAIC_AUTH_MS_TOKEN_URL",
            format!("http://127.0.0.1:{}/token", env.port),
        )
        .env(
            "MOZAIC_AUTH_GOOGLE_DEVICE_URL",
            format!("http://127.0.0.1:{}/devicecode", env.port),
        )
        .env(
            "MOZAIC_AUTH_GOOGLE_TOKEN_URL",
            format!("http://127.0.0.1:{}/token", env.port),
        );
    for (k, v) in extra {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

// ------------------------------------------------------------------------ tests

#[test]
fn e2e_cycle_complet_office365() {
    let _g = env_lock().lock().unwrap_or_else(|e| e.into_inner());
    let env = preparer("cycle");

    // login t1 : device flow → 1er poll pending, 2e poll OK
    let (rc, out, err) = run(&env, &[], &["login", "t1"]);
    assert_eq!(rc, 0, "login rc — stdout: {out}\nstderr: {err}");
    assert!(out.contains("mailclient.t1.oauth_token"), "stdout: {out}");
    assert!(out.contains("ABCD-EFGH"), "code affiché: {out}");
    assert!(
        !out.contains(CANARY) && !err.contains(CANARY),
        "fuite canary"
    );
    assert_eq!(*env.polls.lock().unwrap(), 2, "1 poll pending + 1 poll OK");
    let v = vault_contenu(&env);
    let tok = v["mailclient.t1.oauth_token"].as_str().unwrap();
    assert!(
        tok.contains("access_token") && tok.contains("rt-1"),
        "token stocké: {tok}"
    );
    assert!(
        v.get("mailclient.t1.client_id").is_some(),
        "client_id conservé"
    );

    // list / status voient le token valide
    let (rc, out, _) = run(&env, &[], &["list"]);
    assert_eq!(rc, 0);
    assert!(out.contains("t1") && out.contains("valide"), "list: {out}");
    let (rc, out, _) = run(&env, &[], &["status", "t1"]);
    assert_eq!(rc, 0);
    assert!(out.contains("valide"), "status: {out}");
    assert!(
        out.contains("scopes") && out.contains("Mail.ReadWrite"),
        "scopes: {out}"
    );
    assert!(
        !out.contains("sig2") && !out.contains("rt-1"),
        "le token brut ne sort jamais: {out}"
    );

    // refresh : nouveau token, grant refresh envoyé au serveur
    let avant = env.requetes.lock().unwrap().len();
    let (rc, out, err) = run(&env, &[], &["refresh", "t1"]);
    assert_eq!(rc, 0, "refresh rc — {out} {err}");
    assert!(out.contains("rafraichi"), "refresh: {out}");
    let reqs = env.requetes.lock().unwrap();
    assert!(reqs.len() > avant);
    let dernier = reqs.last().unwrap();
    assert!(
        dernier.2.contains("grant_type=refresh_token"),
        "body: {}",
        dernier.2
    );
    assert!(
        dernier.1.contains("mozaic-auth"),
        "UA desktop: {}",
        dernier.1
    );
    drop(reqs);
    let v = vault_contenu(&env);
    assert!(
        v["mailclient.t1.oauth_token"]
            .as_str()
            .unwrap()
            .contains("sig99"),
        "token rafraîchi au vault"
    );

    // logout supprime les secrets mais garde client_id
    let (rc, out, _) = run(&env, &[], &["logout", "t1"]);
    assert_eq!(rc, 0);
    assert!(out.contains("supprimé"), "logout: {out}");
    let v = vault_contenu(&env);
    assert!(v.get("mailclient.t1.oauth_token").is_none());
    assert!(
        v.get("mailclient.t1.client_id").is_some(),
        "client_id conservé après logout"
    );

    // status après logout : token absent
    let (rc, out, _) = run(&env, &[], &["status", "t1"]);
    assert_eq!(rc, 0);
    assert!(out.contains("absent"), "status: {out}");

    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
fn e2e_mode_android_ua_claims_et_gmail_sans_fuite() {
    let _g = env_lock().lock().unwrap_or_else(|e| e.into_inner());
    let env = preparer("android");

    // login android : UA mobile + claims CP1 sur devicecode ET token
    let (rc, out, err) = run(&env, &[], &["login", "t1", "--as-android"]);
    assert_eq!(rc, 0, "login android — {out} {err}");
    assert!(out.contains("mode Android"), "note android: {out}");
    let reqs = env.requetes.lock().unwrap();
    let device = reqs.iter().find(|r| r.0 == "/devicecode").unwrap();
    let token = reqs
        .iter()
        .find(|r| r.0 == "/token" && r.2.contains("device_code"))
        .unwrap();
    for r in [device, token] {
        assert!(r.1.contains("Android"), "UA android: {}", r.1);
        assert!(
            r.2.contains("claims") && r.2.contains("CP1"),
            "claims CP1: {}",
            r.2
        );
    }
    drop(reqs);

    // login gmail desktop : le client_secret (canary) part au token endpoint
    // (attendu) mais JAMAIS dans stdout/stderr du CLI ; pas de claims en desktop.
    let (rc, out, err) = run(&env, &[], &["login", "g1"]);
    assert_eq!(rc, 0, "login gmail — {out} {err}");
    assert!(
        !out.contains(CANARY) && !err.contains(CANARY),
        "FUITE canary dans la sortie CLI"
    );
    let reqs = env.requetes.lock().unwrap();
    let dernier = reqs.last().unwrap();
    assert!(
        dernier.1.contains("mozaic-auth"),
        "UA desktop: {}",
        dernier.1
    );
    assert!(
        !dernier.2.contains("claims"),
        "pas de claims en desktop: {}",
        dernier.2
    );
    assert!(
        dernier.2.contains("client_secret="),
        "le secret est bien envoyé au token endpoint"
    );
    drop(reqs);

    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
fn e2e_fail_closed() {
    let _g = env_lock().lock().unwrap_or_else(|e| e.into_inner());
    let env = preparer("failclosed");

    // commande inconnue → rc 2
    let (rc, _, _) = run(&env, &[], &["truc"]);
    assert_eq!(rc, 2);
    // help → rc 0
    let (rc, out, _) = run(&env, &[], &["help"]);
    assert_eq!(rc, 0);
    assert!(out.contains("--as-android"));

    // compte inconnu → rc 1
    let (rc, _, err) = run(&env, &[], &["login", "inconnu"]);
    assert_eq!(rc, 1);
    assert!(err.contains("inconnu"), "err: {err}");

    // compte sans client_id au vault → rc 1, aucun appel réseau
    let avant = env.requetes.lock().unwrap().len();
    let (rc, _, err) = run(&env, &[], &["login", "t2"]);
    assert_eq!(rc, 1);
    assert!(err.contains("pas de client_id"), "err: {err}");
    assert_eq!(
        env.requetes.lock().unwrap().len(),
        avant,
        "aucun appel réseau parti"
    );

    // URL de token non-https (non loopback) → refus AVANT tout appel réseau
    let avant = env.requetes.lock().unwrap().len();
    let (rc, _, err) = run(
        &env,
        &[(
            "MOZAIC_AUTH_MS_TOKEN_URL",
            "http://evil.example.com/token".to_string(),
        )],
        &["login", "t1"],
    );
    assert_eq!(rc, 1);
    assert!(err.contains("https"), "err: {err}");
    // fail-closed prouvé : aucune requête n'est partie vers le réseau
    assert_eq!(
        env.requetes.lock().unwrap().len(),
        avant,
        "fail-closed avant réseau"
    );

    // comptes.json corrompu → list rc 1
    std::fs::write(env.dir.join("comptes.json"), "pas du json {{{").unwrap();
    let (rc, _, err) = run(&env, &[], &["list"]);
    assert_eq!(rc, 1);
    assert!(err.contains("comptes.json"), "err: {err}");

    // doctor : vault OK + comptes KO → rc 1
    let (rc, out, _) = run(&env, &[], &["doctor"]);
    assert_eq!(rc, 1);
    assert!(out.contains("vault OK"), "doctor: {out}");

    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
fn e2e_serveur_compromis_ne_fuit_ni_ne_panique() {
    let _g = env_lock().lock().unwrap_or_else(|e| e.into_inner());
    let env = preparer("atk");

    // atk1 : devicecode avec expires_in=u64::MAX + ESC dans user_code/uri,
    // puis token OK avec expires_in=2^63. Aucun panic, aucun ESC à l'écran.
    let (rc, out, err) = run(&env, &[], &["login", "atk1"]);
    assert_eq!(
        rc, 0,
        "pas de panic (rc 101) — stdout: {out}\nstderr: {err}"
    );
    assert!(
        !out.contains('\u{1b}') && !err.contains('\u{1b}'),
        "pas de ESC dans la sortie"
    );
    assert!(out.contains("ATK-CODE"), "code affiché assaini: {out}");
    let v = vault_contenu(&env);
    let tok: serde_json::Value =
        serde_json::from_str(v["mailclient.atk1.oauth_token"].as_str().unwrap()).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!(
        tok["expires_at"].as_i64().unwrap() <= now + 31 * 86_400,
        "expires_at clampé (pas d'overflow): {tok}"
    );
    assert_eq!(tok["refresh_token"], "rt-atk");

    // atk2 : error_description echo la canary → jamais dans stdout/stderr.
    let (rc, out, err) = run(&env, &[], &["login", "atk2"]);
    assert_eq!(rc, 1, "rc attendu 1: {out} {err}");
    assert!(
        !out.contains(CANARY) && !err.contains(CANARY),
        "FUITE via error_description"
    );
    assert!(
        err.contains("invalid_client"),
        "code d'erreur affiché: {err}"
    );

    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
fn e2e_add_puis_login_puis_remove() {
    let _g = env_lock().lock().unwrap_or_else(|e| e.into_inner());
    let env = preparer("add");
    // on repart d'une config vierge
    std::fs::write(env.dir.join("comptes.json"), "[]").unwrap();
    std::fs::write(env.vault_fichier.clone(), "{}").unwrap();

    // add office365 avec client_id par défaut (Azure CLI public)
    let (rc, out, err) = run(
        &env,
        &[],
        &[
            "add",
            "pro",
            "--email",
            "pro@contoso.com",
            "--provider",
            "office365",
        ],
    );
    assert_eq!(rc, 0, "add rc — {out} {err}");
    assert!(out.contains("pro"), "{out}");
    let comptes: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(env.dir.join("comptes.json")).unwrap())
            .unwrap();
    assert_eq!(comptes[0]["type"], "office365");
    assert_eq!(comptes[0]["id"], "pro");
    assert_eq!(comptes[0]["tenant"], "common");
    let v = vault_contenu(&env);
    assert_eq!(
        v["mailclient.pro.client_id"].as_str().unwrap(),
        "04b07795-8ddb-461a-bbee-02f9e1bf7b46"
    );

    // login fonctionne juste après le add (device flow, client_id par défaut)
    let (rc, out, err) = run(&env, &[], &["login", "pro"]);
    assert_eq!(rc, 0, "login après add — {out} {err}");
    let v = vault_contenu(&env);
    assert!(
        v["mailclient.pro.oauth_token"]
            .as_str()
            .unwrap()
            .contains("access_token")
    );

    // add en double refusé, config inchangée
    let (rc, _, err) = run(
        &env,
        &[],
        &["add", "pro", "--email", "x@y.z", "--provider", "office365"],
    );
    assert_eq!(rc, 1);
    assert!(err.contains("existe déjà"), "{err}");
    let comptes2: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(env.dir.join("comptes.json")).unwrap())
            .unwrap();
    assert_eq!(comptes2.as_array().unwrap().len(), 1);

    // id invalide refusé (pas de traversal)
    let (rc, _, _) = run(
        &env,
        &[],
        &[
            "add",
            "../evil",
            "--email",
            "e@e.e",
            "--provider",
            "office365",
        ],
    );
    assert_eq!(rc, 2);

    // gmail sans client-secret refusé
    let (rc, _, err) = run(
        &env,
        &[],
        &[
            "add",
            "g9",
            "--email",
            "g9@gmail.com",
            "--provider",
            "gmail",
            "--client-id",
            "cid-g9",
        ],
    );
    assert_eq!(rc, 2);
    assert!(err.contains("client secret vide"), "{err}");

    // gmail avec secret via env (jamais sur la ligne de commande) → au vault
    let (rc, _, err) = run(
        &env,
        &[("MOZAIC_AUTH_GMAIL_CLIENT_SECRET", CANARY.to_string())],
        &[
            "add",
            "g9",
            "--email",
            "g9@gmail.com",
            "--provider",
            "gmail",
            "--client-id",
            "cid-g9",
        ],
    );
    assert_eq!(rc, 0, "{err}");
    let v = vault_contenu(&env);
    assert_eq!(v["mailclient.g9.client_secret"].as_str().unwrap(), CANARY);

    // imap via env password
    let (rc, _, err) = run(
        &env,
        &[("MOZAIC_AUTH_IMAP_PASSWORD", "mdp-imap-secret".to_string())],
        &[
            "add",
            "im1",
            "--email",
            "im1@x.com",
            "--provider",
            "imap",
            "--imap-host",
            "imap.x.com",
            "--smtp-host",
            "smtp.x.com",
            "--login",
            "im1@x.com",
        ],
    );
    assert_eq!(rc, 0, "{err}");
    let v = vault_contenu(&env);
    assert_eq!(
        v["mailclient.im1.password"].as_str().unwrap(),
        "mdp-imap-secret"
    );
    // login sur un compte imap → refus nommé
    let (rc, _, err) = run(&env, &[], &["login", "im1"]);
    assert_eq!(rc, 1);
    assert!(err.contains("IMAP"), "{err}");

    // remove supprime le compte + ses secrets
    let (rc, out, _) = run(&env, &[], &["remove", "pro"]);
    assert_eq!(rc, 0, "{out}");
    let comptes3: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(env.dir.join("comptes.json")).unwrap())
            .unwrap();
    assert!(
        comptes3
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["id"] != "pro")
    );
    let v = vault_contenu(&env);
    assert!(v.get("mailclient.pro.oauth_token").is_none());
    assert!(v.get("mailclient.pro.client_id").is_none());

    // comptes.json corrompu → add refusé, fichier intact (fail-closed)
    std::fs::write(env.dir.join("comptes.json"), "corrompu {{{").unwrap();
    let (rc, _, err) = run(
        &env,
        &[],
        &["add", "zz", "--email", "z@z.z", "--provider", "office365"],
    );
    assert_eq!(rc, 1);
    assert!(err.contains("comptes.json"), "{err}");
    assert_eq!(
        std::fs::read_to_string(env.dir.join("comptes.json")).unwrap(),
        "corrompu {{{"
    );

    let _ = std::fs::remove_dir_all(&env.dir);
}
