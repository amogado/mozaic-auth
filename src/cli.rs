//! UX du CLI mozaic-auth : couleurs ANSI (désactivées si non-TTY ou NO_COLOR),
//! tables alignées, étapes [n/m], aucun emoji.

use std::io::IsTerminal;

use crate::Erreur;
use crate::comptes::{self, Compte, Gmail, Imap, Office365};
use crate::oauth;
use crate::token::{self, Statut, TokenSet};
use crate::vault::Vault;

pub struct Ui {
    couleur: bool,
}

impl Ui {
    pub fn nouveau() -> Self {
        let couleur = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
        Ui { couleur }
    }

    fn c(&self, code: &str, s: &str) -> String {
        if self.couleur {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
    pub fn ok(&self, s: &str) -> String {
        self.c("32", s)
    }
    pub fn err(&self, s: &str) -> String {
        self.c("31", s)
    }
    pub fn info(&self, s: &str) -> String {
        self.c("36", s)
    }
    pub fn fort(&self, s: &str) -> String {
        self.c("1;33", s)
    }
    pub fn etape(&self, n: u32, total: u32, msg: &str) -> String {
        self.c("35", &format!("[{n}/{total}]")) + " " + msg
    }
}

/// Affiche une erreur en stderr, assainie (jamais de caractères de contrôle
/// venus de l'extérieur — serveur OAuth, vault, URL) et tronquée.
fn afficher_erreur(ui: &Ui, e: &str) {
    let t: String = crate::http::assainir_texte(e).chars().take(400).collect();
    eprintln!("{} {t}", ui.err("erreur:"));
}

pub fn usage() -> String {
    "mozaic-auth — gere les authentifications des comptes mailclient

USAGE:
  mozaic-auth add <id> --email <e> --provider office365|gmail|imap [options]
                                                cree le compte (comptes.json + vault)
                                                office365: --tenant common (defaut),
                                                  --client-id (defaut: client public Azure CLI)
                                                gmail: --client-id requis ; secret via env
                                                  MOZAIC_AUTH_GMAIL_CLIENT_SECRET ou saisie
                                                  stdin (éviter --client-secret en clair)
                                                imap: --imap-host --imap-port --smtp-host
                                                  --smtp-port --login requis ; mot de passe via
                                                  env MOZAIC_AUTH_IMAP_PASSWORD ou stdin
  mozaic-auth remove <id>                       supprime le compte (json + secrets vault)
  mozaic-auth list                              liste les comptes + etat du token
  mozaic-auth login <id> [--as-android] [--client-id <id>]
                                                device flow OAuth2 (code a valider)
  mozaic-auth status [id]                       detail du token (exp, scopes)
  mozaic-auth refresh <id> [--as-android]       refresh token
  mozaic-auth logout <id>                       supprime les secrets du compte (vault)
  mozaic-auth doctor                            diagnostic installation
  mozaic-auth help

Le compte <id> doit exister dans ~/.config/mozaic/mailclient/comptes.json
(cree via mozaic-mailclient, outil MCP add_account). Les secrets restent dans
le trousseau (mozaic-vault). --as-android : User-Agent Android + claims CP1
pour les comptes O365 sous Conditional Access / MAM.

Env: MAILCLIENT_ROOT, MOZAIC_VAULT_BIN, MOZAIC_AUTH_ANDROID_CLIENT_ID,
     MOZAIC_AUTH_MS_DEVICE_URL, MOZAIC_AUTH_MS_TOKEN_URL,
     MOZAIC_AUTH_GOOGLE_DEVICE_URL, MOZAIC_AUTH_GOOGLE_TOKEN_URL, NO_COLOR"
        .to_string()
}

pub struct Args {
    pub commande: String,
    pub id: Option<String>,
    pub as_android: bool,
    pub client_id: Option<String>,
    /// Options --clef valeur génériques (email, provider, tenant, ...).
    pub opts: Vec<(String, String)>,
}

impl Args {
    pub fn opt(&self, nom: &str) -> Option<&str> {
        self.opts
            .iter()
            .find(|(k, _)| k == nom)
            .map(|(_, v)| v.as_str())
    }
}

pub fn parser(args: &[String]) -> Result<Args, String> {
    let mut commande = String::new();
    let mut id = None;
    let mut as_android = false;
    let mut client_id = None;
    let mut opts = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--as-android" | "--android" => as_android = true,
            "--help" | "-h" => return Err("help".into()),
            autre if autre.starts_with("--") => {
                let nom = autre.trim_start_matches("--").to_string();
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| format!("--{nom} attend une valeur"))?
                    .clone();
                if nom == "client-id" {
                    client_id = Some(val.clone());
                }
                opts.push((nom, val));
            }
            autre if commande.is_empty() => commande = autre.to_string(),
            autre if id.is_none() && !autre.starts_with('-') => id = Some(autre.to_string()),
            autre => return Err(format!("argument inattendu: {autre}")),
        }
        i += 1;
    }
    if commande.is_empty() {
        return Err("help".into());
    }
    Ok(Args {
        commande,
        id,
        as_android,
        client_id,
        opts,
    })
}

pub fn executer(args: &[String], ui: &Ui) -> i32 {
    match parser(args) {
        Err(e) if e == "help" => {
            println!("{}", usage());
            0
        }
        Err(e) => {
            afficher_erreur(ui, &e);
            eprintln!("\n{}", usage());
            2
        }
        Ok(a) => match a.commande.as_str() {
            "help" | "--help" => {
                println!("{}", usage());
                0
            }
            "add" => cmd_add(&a, ui),
            "remove" => cmd_remove(&a, ui),
            "list" => cmd_list(ui),
            "login" => cmd_login(&a, ui),
            "status" => cmd_status(&a, ui),
            "refresh" => cmd_refresh(&a, ui),
            "logout" => cmd_logout(&a, ui),
            "doctor" => cmd_doctor(ui),
            autre => {
                eprintln!(
                    "{} commande inconnue: {autre}\n\n{}",
                    ui.err("erreur:"),
                    usage()
                );
                2
            }
        },
    }
}

fn maintenant() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Charge comptes + vault ; renvoie l'erreur formatée en code 1.
fn ouvrir() -> Result<(Vec<Compte>, Vault), Erreur> {
    let comptes = comptes::charger(&comptes::racine()).map_err(Erreur)?;
    let vault = Vault::lancer().map_err(Erreur)?;
    Ok((comptes, vault))
}

fn trouver_compte<'a>(comptes: &'a [Compte], a: &Args) -> Result<&'a Compte, Erreur> {
    let id =
        a.id.clone()
            .ok_or_else(|| Erreur("il manque <id> du compte".into()))?;
    comptes::trouver(comptes, &id)
        .ok_or_else(|| Erreur(format!("compte '{id}' inconnu (voir mozaic-auth list)")))
}

/// Client public Azure CLI : device flow autorisé par Microsoft sans app
/// enregistrée au préalable (peut être bloqué par certaines policies CA).
pub const CLIENT_ID_AZURE_CLI: &str = "04b07795-8ddb-461a-bbee-02f9e1bf7b46";

fn cmd_add(a: &Args, ui: &Ui) -> i32 {
    let id = match &a.id {
        Some(i) if comptes::id_valide(i) => i.clone(),
        Some(i) => {
            afficher_erreur(
                ui,
                &format!("id '{i}' invalide (a-z 0-9 - _ ., 64 max, pas de point initial)"),
            );
            return 2;
        }
        None => {
            afficher_erreur(ui, "il manque <id>");
            return 2;
        }
    };
    let Some(email) = a.opt("email") else {
        afficher_erreur(ui, "--email requis");
        return 2;
    };
    let provider = a.opt("provider").unwrap_or("office365");
    let root = comptes::racine();
    let mut liste = match comptes::charger(&root) {
        Ok(l) => l,
        Err(e) => {
            // fail-closed : config illisible = on n'écrit rien
            afficher_erreur(ui, &e);
            return 1;
        }
    };
    if comptes::trouver(&liste, &id).is_some() {
        afficher_erreur(
            ui,
            &format!("le compte '{id}' existe déjà (remove d'abord ?)"),
        );
        return 1;
    }
    let mut vault = match Vault::lancer() {
        Ok(v) => v,
        Err(e) => {
            afficher_erreur(ui, &e);
            return 1;
        }
    };
    let prefix = format!("mailclient.{id}");
    let mut cles_posees: Vec<String> = Vec::new();
    let poser = |vault: &mut Vault,
                 cle: &str,
                 val: &str,
                 desc: &str,
                 cles: &mut Vec<String>|
     -> Result<(), String> {
        vault.set(cle, val, desc)?;
        cles.push(cle.to_string());
        Ok(())
    };
    let compte = match provider {
        "office365" => {
            let tenant = a.opt("tenant").unwrap_or("common").to_string();
            let client_id = a
                .client_id
                .clone()
                .unwrap_or_else(|| CLIENT_ID_AZURE_CLI.to_string());
            if a.client_id.is_none() {
                println!(
                    "{} office365 sans --client-id : client public Azure CLI par défaut — Microsoft peut le refuser (AADSTS70003) selon le tenant. App publique Entra recommandée, puis --client-id <APP_ID>.",
                    ui.info("note:")
                );
            }
            if let Err(e) = poser(
                &mut vault,
                &format!("{prefix}.client_id"),
                &client_id,
                "client_id OAuth",
                &mut cles_posees,
            ) {
                afficher_erreur(ui, &format!("vault: {e}"));
                return 1;
            }
            Compte::Office365(Office365 {
                id: id.clone(),
                email: email.to_string(),
                tenant,
                vault_prefix: prefix.clone(),
            })
        }
        "gmail" => {
            let Some(cid) = a.client_id.clone() else {
                afficher_erreur(ui, "gmail: --client-id requis (app OAuth Google Cloud)");
                return 2;
            };
            // Le client_secret ne doit JAMAIS traîner dans l'historique shell :
            // --client-secret est déconseillé ; préférer env MOZAIC_AUTH_GMAIL_CLIENT_SECRET
            // ou la saisie stdin (prompt).
            let secret = match a.opt("client-secret") {
                Some(s) => s.to_string(),
                None => match std::env::var("MOZAIC_AUTH_GMAIL_CLIENT_SECRET") {
                    Ok(s) if !s.is_empty() => s,
                    _ => {
                        eprint!("client secret Google pour {email} : ");
                        let mut s = String::new();
                        use std::io::BufRead;
                        if let Err(e) = std::io::stdin().lock().read_line(&mut s) {
                            afficher_erreur(ui, &format!("lecture stdin: {e}"));
                            return 2;
                        }
                        s.trim_end().to_string()
                    }
                },
            };
            if secret.is_empty() {
                afficher_erreur(ui, "gmail: client secret vide, abandon");
                return 2;
            }
            if let Err(e) = poser(
                &mut vault,
                &format!("{prefix}.client_id"),
                &cid,
                "client_id OAuth",
                &mut cles_posees,
            ) {
                afficher_erreur(ui, &format!("vault: {e}"));
                return 1;
            }
            if let Err(e) = poser(
                &mut vault,
                &format!("{prefix}.client_secret"),
                &secret,
                "client_secret OAuth",
                &mut cles_posees,
            ) {
                afficher_erreur(ui, &format!("vault: {e}"));
                return 1;
            }
            Compte::Gmail(Gmail {
                id: id.clone(),
                email: email.to_string(),
                vault_prefix: prefix.clone(),
            })
        }
        "imap" => {
            let (Some(imap_host), Some(smtp_host), Some(login)) =
                (a.opt("imap-host"), a.opt("smtp-host"), a.opt("login"))
            else {
                afficher_erreur(
                    ui,
                    "imap: --imap-host --smtp-host --login requis (+ --imap-port --smtp-port, defaut 993/587)",
                );
                return 2;
            };
            let imap_port = a
                .opt("imap-port")
                .and_then(|p| p.parse().ok())
                .unwrap_or(993);
            let smtp_port = a
                .opt("smtp-port")
                .and_then(|p| p.parse().ok())
                .unwrap_or(587);
            let mdp = match std::env::var("MOZAIC_AUTH_IMAP_PASSWORD") {
                Ok(p) if !p.is_empty() => p,
                _ => {
                    eprint!("mot de passe IMAP pour {email} : ");
                    let mut s = String::new();
                    use std::io::BufRead;
                    if let Err(e) = std::io::stdin().lock().read_line(&mut s) {
                        afficher_erreur(ui, &format!("lecture stdin: {e}"));
                        return 2;
                    }
                    s.trim_end().to_string()
                }
            };
            if mdp.is_empty() {
                afficher_erreur(ui, "mot de passe vide, abandon");
                return 2;
            }
            let cle_mdp = format!("{prefix}.password");
            if let Err(e) = poser(
                &mut vault,
                &cle_mdp,
                &mdp,
                "mot de passe IMAP",
                &mut cles_posees,
            ) {
                afficher_erreur(ui, &format!("vault: {e}"));
                return 1;
            }
            Compte::Imap(Imap {
                id: id.clone(),
                email: email.to_string(),
                imap_host: imap_host.to_string(),
                imap_port,
                smtp_host: smtp_host.to_string(),
                smtp_port,
                login: login.to_string(),
                vault_password: cle_mdp,
            })
        }
        autre => {
            afficher_erreur(
                ui,
                &format!("provider '{autre}' inconnu (office365|gmail|imap)"),
            );
            return 2;
        }
    };
    liste.push(compte);
    if let Err(e) = comptes::ecrire(&root, &liste) {
        // rollback des secrets posés : pas de compte sans config, pas de config orpheline
        for cle in &cles_posees {
            let _ = vault.delete(cle);
        }
        afficher_erreur(ui, &e);
        return 1;
    }
    println!("{} compte '{id}' ajouté ({provider}, {email})", ui.ok("OK"),);
    println!("  comptes.json : {}", root.join("comptes.json").display());
    println!("  vault        : {} (+ secrets)", prefix);
    println!(
        "  ensuite      : mozaic-auth login {id}{}",
        if provider == "office365" {
            " [--as-android]"
        } else {
            ""
        }
    );
    0
}

fn cmd_remove(a: &Args, ui: &Ui) -> i32 {
    match ouvrir() {
        Ok((comptes, mut vault)) => {
            let c = match trouver_compte(&comptes, a) {
                Ok(c) => c,
                Err(e) => {
                    afficher_erreur(ui, &e.to_string());
                    return 1;
                }
            };
            let id = c.id().to_string();
            let cle_mdp = if let Compte::Imap(i) = c {
                Some(i.vault_password.clone())
            } else {
                None
            };
            let prefix = c.vault_prefix().map(str::to_string);
            let liste: Vec<Compte> = comptes.into_iter().filter(|x| x.id() != id).collect();
            let root = comptes::racine();
            if let Err(e) = comptes::ecrire(&root, &liste) {
                afficher_erreur(ui, &e);
                return 1;
            }
            let mut cles: Vec<String> = Vec::new();
            if let Some(prefix) = &prefix {
                for suffixe in ["oauth_token", "client_secret", "client_id"] {
                    cles.push(format!("{prefix}.{suffixe}"));
                }
            }
            if let Some(p) = &cle_mdp {
                cles.push(p.clone());
            }
            let mut supprimes = 0;
            for cle in &cles {
                if vault.existe(cle) {
                    if let Err(e) = vault.delete(cle) {
                        afficher_erreur(ui, &format!("suppression {cle}: {e}"));
                        return 1;
                    }
                    supprimes += 1;
                }
            }
            println!(
                "{} compte '{id}' supprimé (comptes.json + {supprimes} secret(s) vault)",
                ui.ok("OK")
            );
            0
        }
        Err(e) => {
            afficher_erreur(ui, &e.0);
            1
        }
    }
}

fn cmd_list(ui: &Ui) -> i32 {
    match ouvrir() {
        Ok((comptes, mut vault)) => {
            if comptes.is_empty() {
                println!(
                    "{} aucun compte. Cree-en un via `mozaic-auth add` (voir mozaic-auth help).",
                    ui.info("info:")
                );
                return 0;
            }
            println!(
                "{:<16} {:<10} {:<34} {}",
                ui.fort("COMPTE"),
                ui.fort("PROVIDER"),
                ui.fort("EMAIL"),
                ui.fort("TOKEN")
            );
            for c in &comptes {
                let etat = match c.vault_prefix() {
                    Some(prefix) => {
                        let cle = format!("{prefix}.oauth_token");
                        match vault.get(&cle) {
                            Ok(j) => match TokenSet::from_json(&j) {
                                Some(t) => {
                                    token::statut_texte(&t.statut(maintenant()), maintenant())
                                }
                                None => "token illisible".to_string(),
                            },
                            Err(_) => "pas de token".to_string(),
                        }
                    }
                    None => "mdp au vault".to_string(),
                };
                println!(
                    "{:<16} {:<10} {:<34} {}",
                    c.id(),
                    c.provider(),
                    c.email(),
                    etat
                );
            }
            0
        }
        Err(e) => {
            afficher_erreur(ui, &e.to_string());
            1
        }
    }
}

fn cmd_status(a: &Args, ui: &Ui) -> i32 {
    match ouvrir() {
        Ok((comptes, mut vault)) => {
            let liste: Vec<&Compte> = match &a.id {
                Some(id) => match comptes::trouver(&comptes, id) {
                    Some(c) => vec![c],
                    None => {
                        eprintln!(
                            "{} compte '{}' inconnu",
                            ui.err("erreur:"),
                            crate::http::assainir_texte(id)
                        );
                        return 1;
                    }
                },
                None => comptes.iter().collect(),
            };
            for c in liste {
                println!("{} {}", ui.fort("compte"), c.id());
                println!("  provider : {}", c.provider());
                println!("  email    : {}", c.email());
                if let Some(prefix) = c.vault_prefix() {
                    for suffixe in ["client_id", "oauth_token"] {
                        let cle = format!("{prefix}.{suffixe}");
                        let present = vault.existe(&cle);
                        println!(
                            "  vault {:<12}: {}",
                            suffixe,
                            if present { "présent" } else { "absent" }
                        );
                    }
                    let cle = format!("{prefix}.oauth_token");
                    if let Ok(j) = vault.get(&cle)
                        && let Some(t) = TokenSet::from_json(&j)
                    {
                        let now = maintenant();
                        match t.statut(now) {
                            Statut::Valide { expires_at } => println!(
                                "  token    : {} expire dans {} min (le {}",
                                ui.ok("valide"),
                                (expires_at - now) / 60,
                                date_lisible(expires_at)
                            ),
                            Statut::Expire { expires_at } => println!(
                                "  token    : {} depuis le {} (refresh {})",
                                ui.err("expiré"),
                                date_lisible(expires_at),
                                if t.refresh_token.is_some() {
                                    "disponible"
                                } else {
                                    "absent"
                                }
                            ),
                            Statut::Absent => {}
                        }
                        let (exp, scp) = token::infos_affichage(&t.access_token);
                        if let Some(exp) = exp {
                            println!("  jwt exp  : {} ({})", exp, date_lisible(exp));
                        }
                        if let Some(scp) = scp {
                            println!("  scopes   : {scp}");
                        }
                        // jamais la valeur du token
                    }
                } else {
                    println!("  vault    : mailclient.<id>.password (mot de passe IMAP)");
                }
            }
            0
        }
        Err(e) => {
            afficher_erreur(ui, &e.to_string());
            1
        }
    }
}

fn cmd_login(a: &Args, ui: &Ui) -> i32 {
    match ouvrir() {
        Ok((comptes, mut vault)) => {
            let c = match trouver_compte(&comptes, a) {
                Ok(c) => c,
                Err(e) => {
                    afficher_erreur(ui, &e.to_string());
                    return 1;
                }
            };
            let Some(prefix) = c.vault_prefix() else {
                eprintln!(
                    "{} le compte '{}' est IMAP (mot de passe au vault), pas OAuth2.",
                    ui.err("erreur:"),
                    crate::http::assainir_texte(c.id())
                );
                return 1;
            };
            let client_id = a
                .client_id
                .clone()
                .or_else(|| vault.get(&format!("{prefix}.client_id")).ok())
                .unwrap_or_default();
            if client_id.is_empty() {
                eprintln!(
                    "{} pas de client_id pour '{}' (vault {prefix}.client_id) — cree le compte via mailclient add_account.",
                    ui.err("erreur:"),
                    c.id()
                );
                return 1;
            }
            // Priorité : --client-id explicite > env android > client_id du vault.
            let client_id = match (&a.client_id, a.as_android) {
                (Some(c), _) => c.clone(),
                (None, true) => oauth::client_id_android(&client_id),
                (None, false) => client_id,
            };
            let flux = match c.provider() {
                "office365" => oauth::config_microsoft(c.tenant(), &client_id),
                "gmail" => {
                    let secret = vault.get(&format!("{prefix}.client_secret")).ok();
                    oauth::config_google(&client_id, secret)
                }
                autre => {
                    eprintln!("{} provider '{autre}' sans OAuth2", ui.err("erreur:"));
                    return 1;
                }
            };
            let flux = match flux {
                Ok(f) => f,
                Err(e) => {
                    afficher_erreur(ui, &e.to_string());
                    return 1;
                }
            };
            let http = crate::http::Http::new();
            println!(
                "{}",
                ui.etape(
                    1,
                    3,
                    &format!("demande du code pour {} ({})", c.email(), c.provider())
                )
            );
            let dc = match oauth::demander_device_code(&flux, &http, a.as_android) {
                Ok(d) => d,
                Err(e) => {
                    afficher_erreur(ui, &e.to_string());
                    return 1;
                }
            };
            println!();
            println!(
                "  {}",
                ui.etape(2, 3, "valide ce code dans ton navigateur :")
            );
            println!();
            println!(
                "    code     : {}",
                ui.fort(&crate::http::assainir_texte(&dc.user_code))
            );
            println!(
                "    adresse  : {}",
                ui.info(&crate::http::assainir_texte(&dc.verification_uri))
            );
            println!();
            println!("  {}", ui.etape(3, 3, "en attente de validation…"));
            let mut etat = |msg: &str| println!("    {msg}");
            let token = match oauth::poller_token(&flux, &http, &dc, a.as_android, &mut etat) {
                Ok(t) => t,
                Err(e) => {
                    afficher_erreur(ui, &e.to_string());
                    return 1;
                }
            };
            let cle = format!("{prefix}.oauth_token");
            if let Err(e) = vault.set(&cle, &token.to_json(), "token OAuth mailclient") {
                afficher_erreur(ui, &format!("ecriture vault impossible: {e}"));
                return 1;
            }
            println!(
                "  {} token stocké au vault ({}) — valide {} min, refresh {}",
                ui.ok("OK"),
                cle,
                ((token.expires_at - maintenant()).max(0)) / 60,
                if token.refresh_token.is_some() {
                    "présent"
                } else {
                    "absent"
                }
            );
            if a.as_android {
                println!(
                    "  {} mode Android (UA mobile + claims CP1, client_id {})",
                    ui.info("note:"),
                    client_id
                );
            }
            0
        }
        Err(e) => {
            afficher_erreur(ui, &e.to_string());
            1
        }
    }
}

fn cmd_refresh(a: &Args, ui: &Ui) -> i32 {
    match ouvrir() {
        Ok((comptes, mut vault)) => {
            let c = match trouver_compte(&comptes, a) {
                Ok(c) => c,
                Err(e) => {
                    afficher_erreur(ui, &e.to_string());
                    return 1;
                }
            };
            let Some(prefix) = c.vault_prefix() else {
                eprintln!("{} compte IMAP, rien a rafraichir", ui.err("erreur:"));
                return 1;
            };
            let cle = format!("{prefix}.oauth_token");
            let ancien = match vault.get(&cle).ok().and_then(|j| TokenSet::from_json(&j)) {
                Some(t) => t,
                None => {
                    eprintln!(
                        "{} pas de token pour '{}' — fais login d'abord",
                        ui.err("erreur:"),
                        c.id()
                    );
                    return 1;
                }
            };
            let Some(refresh) = ancien.refresh_token.clone() else {
                eprintln!("{} pas de refresh token — fais login", ui.err("erreur:"));
                return 1;
            };
            let client_id = a
                .client_id
                .clone()
                .or_else(|| vault.get(&format!("{prefix}.client_id")).ok())
                .unwrap_or_default();
            // Priorité : --client-id explicite > env android > client_id du vault.
            let client_id = match (&a.client_id, a.as_android) {
                (Some(c), _) => c.clone(),
                (None, true) => oauth::client_id_android(&client_id),
                (None, false) => client_id,
            };
            let flux = match c.provider() {
                "office365" => oauth::config_microsoft(c.tenant(), &client_id),
                "gmail" => oauth::config_google(
                    &client_id,
                    vault.get(&format!("{prefix}.client_secret")).ok(),
                ),
                _ => {
                    eprintln!("{} provider sans OAuth2", ui.err("erreur:"));
                    return 1;
                }
            };
            let flux = match flux {
                Ok(f) => f,
                Err(e) => {
                    afficher_erreur(ui, &e.to_string());
                    return 1;
                }
            };
            let http = crate::http::Http::new();
            match oauth::refresher(&flux, &http, &refresh, a.as_android) {
                Ok(t) => {
                    if let Err(e) = vault.set(&cle, &t.to_json(), "token OAuth mailclient") {
                        afficher_erreur(ui, &format!("ecriture vault: {e}"));
                        return 1;
                    }
                    println!(
                        "{} token rafraichi pour '{}' — valide {} min",
                        ui.ok("OK"),
                        c.id(),
                        ((t.expires_at - maintenant()).max(0)) / 60
                    );
                    0
                }
                Err(e) => {
                    afficher_erreur(ui, &e.to_string());
                    1
                }
            }
        }
        Err(e) => {
            afficher_erreur(ui, &e.to_string());
            1
        }
    }
}

fn cmd_logout(a: &Args, ui: &Ui) -> i32 {
    match ouvrir() {
        Ok((comptes, mut vault)) => {
            let c = match trouver_compte(&comptes, a) {
                Ok(c) => c,
                Err(e) => {
                    afficher_erreur(ui, &e.to_string());
                    return 1;
                }
            };
            let mut supprimes = 0;
            if let Some(prefix) = c.vault_prefix() {
                // client_id n'est pas un secret (id public de l'app) : on le garde, mailclient en a besoin.
                for suffixe in ["oauth_token", "client_secret"] {
                    let cle = format!("{prefix}.{suffixe}");
                    if vault.existe(&cle) {
                        if let Err(e) = vault.delete(&cle) {
                            afficher_erreur(ui, &format!("suppression {cle}: {e}"));
                            return 1;
                        }
                        supprimes += 1;
                    }
                }
            } else if let Compte::Imap(i) = c
                && vault.existe(&i.vault_password)
            {
                if let Err(e) = vault.delete(&i.vault_password) {
                    eprintln!(
                        "{} suppression {}: {e}",
                        ui.err("erreur:"),
                        i.vault_password
                    );
                    return 1;
                }
                supprimes += 1;
            }
            println!(
                "{} {} secret(s) supprimé(s) du vault pour '{}'",
                ui.ok("OK"),
                supprimes,
                c.id()
            );
            0
        }
        Err(e) => {
            afficher_erreur(ui, &e.to_string());
            1
        }
    }
}

fn cmd_doctor(ui: &Ui) -> i32 {
    let mut rc = 0;
    // vault joignable ?
    match Vault::lancer() {
        Ok(mut v) => match v.list() {
            Ok(liste) => println!("{} mozaic-vault OK ({} entrées)", ui.ok("OK"), liste.len()),
            Err(e) => {
                println!("{} vault.list: {e}", ui.err("KO"));
                rc = 1;
            }
        },
        Err(e) => {
            println!("{} mozaic-vault: {e}", ui.err("KO"));
            rc = 1;
        }
    }
    // comptes.json
    let root = comptes::racine();
    match comptes::charger(&root) {
        Ok(liste) => println!(
            "{} comptes.json OK ({} compte(s)) dans {}",
            ui.ok("OK"),
            liste.len(),
            root.display()
        ),
        Err(e) => {
            println!("{} {e}", ui.err("KO"));
            rc = 1;
        }
    }
    // binaire mailclient
    let binaire =
        std::env::var("MOZAIC_MAILCLIENT_BIN").unwrap_or_else(|_| "mozaic-mailclient".into());
    match std::process::Command::new(&binaire)
        .arg("--help-inexistant")
        .output()
    {
        Ok(_) => println!("{} {binaire} présent", ui.ok("OK")),
        Err(e) => {
            println!("{} {binaire}: {e}", ui.err("KO"));
            rc = 1;
        }
    }
    if rc == 0 {
        println!("{}", ui.ok("installation saine"));
    }
    rc
}

/// "2026-01-05 10:00 UTC" depuis un timestamp Unix (sans dep chrono).
pub fn date_lisible(ts: i64) -> String {
    let jours = ts.div_euclid(86_400);
    let reste = ts.rem_euclid(86_400);
    let (h, m, s) = (reste / 3600, (reste % 3600) / 60, reste % 60);
    let z = jours + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{m:02}:{s:02} UTC")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args() {
        let a = parser(&["login".into(), "o1".into(), "--as-android".into()]).unwrap();
        assert_eq!(a.commande, "login");
        assert_eq!(a.id.as_deref(), Some("o1"));
        assert!(a.as_android);
        let a = parser(&["list".into()]).unwrap();
        assert_eq!(a.commande, "list");
        assert!(!a.as_android);
        assert!(parser(&["login".into(), "--client-id".into()]).is_err());
        assert!(parser(&["--help".into()]).is_err());
    }

    #[test]
    fn date_lisible_epoch() {
        assert_eq!(date_lisible(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(date_lisible(1_767_268_800), "2026-01-01 12:00:00 UTC");
    }
}
