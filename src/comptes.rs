//! Comptes mailclient (même format que mozaic-mailclient) : lecture de
//! `~/.config/mozaic/mailclient/comptes.json` (ou `$MAILCLIENT_ROOT`).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Compte {
    Gmail(Gmail),
    Office365(Office365),
    Imap(Imap),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Gmail {
    pub id: String,
    pub email: String,
    pub vault_prefix: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Office365 {
    pub id: String,
    pub email: String,
    pub tenant: String,
    pub vault_prefix: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Imap {
    pub id: String,
    pub email: String,
    pub imap_host: String,
    pub imap_port: u16,
    pub smtp_host: String,
    pub smtp_port: u16,
    pub login: String,
    pub vault_password: String,
}

impl Compte {
    pub fn id(&self) -> &str {
        match self {
            Compte::Gmail(c) => &c.id,
            Compte::Office365(c) => &c.id,
            Compte::Imap(c) => &c.id,
        }
    }
    pub fn email(&self) -> &str {
        match self {
            Compte::Gmail(c) => &c.email,
            Compte::Office365(c) => &c.email,
            Compte::Imap(c) => &c.email,
        }
    }
    pub fn provider(&self) -> &'static str {
        match self {
            Compte::Gmail(_) => "gmail",
            Compte::Office365(_) => "office365",
            Compte::Imap(_) => "imap",
        }
    }
    /// Préfixe vault (mailclient.<id>) ou None pour IMAP.
    pub fn vault_prefix(&self) -> Option<&str> {
        match self {
            Compte::Gmail(c) => Some(&c.vault_prefix),
            Compte::Office365(c) => Some(&c.vault_prefix),
            Compte::Imap(_) => None,
        }
    }
    pub fn tenant(&self) -> &str {
        match self {
            Compte::Office365(c) => &c.tenant,
            _ => "common",
        }
    }
}

pub fn racine() -> PathBuf {
    if let Ok(r) = std::env::var("MAILCLIENT_ROOT") {
        return PathBuf::from(r);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".config/mozaic/mailclient")
}

/// Charge la config. Fichier absent = liste vide ; illisible/invalide = erreur nommée.
pub fn charger(root: &Path) -> Result<Vec<Compte>, String> {
    let chemin = root.join("comptes.json");
    if !chemin.exists() {
        return Ok(Vec::new());
    }
    let brut = std::fs::read_to_string(&chemin)
        .map_err(|e| format!("comptes.json illisible ({}): {e}", chemin.display()))?;
    serde_json::from_str(&brut)
        .map_err(|e| format!("comptes.json invalide ({}): {e}", chemin.display()))
}

pub fn trouver<'a>(comptes: &'a [Compte], id: &str) -> Option<&'a Compte> {
    comptes.iter().find(|c| c.id() == id)
}

/// id de compte valide : pas de traversal, pas de caractères de contrôle.
pub fn id_valide(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && !id.starts_with('.')
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Écrit comptes.json de façon atomique (tmp + rename). Un fichier illisible
/// est une erreur : on n'écrase jamais une config qu'on n'a pas comprise.
pub fn ecrire(root: &Path, comptes: &[Compte]) -> Result<(), String> {
    std::fs::create_dir_all(root)
        .map_err(|e| format!("création de {} impossible: {e}", root.display()))?;
    let chemin = root.join("comptes.json");
    let tmp = root.join("comptes.json.tmp");
    let json = serde_json::to_string_pretty(comptes)
        .map_err(|e| format!("sérialisation comptes.json: {e}"))?;
    std::fs::write(&tmp, format!("{json}\n"))
        .map_err(|e| format!("écriture de {} impossible: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &chemin)
        .map_err(|e| format!("remplacement de {} impossible: {e}", chemin.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_comptes_variantes() {
        let json = r#"[
            {"type":"office365","id":"o1","email":"a@x.com","tenant":"common","vault_prefix":"mailclient.o1"},
            {"type":"gmail","id":"g1","email":"b@gmail.com","vault_prefix":"mailclient.g1"},
            {"type":"imap","id":"i1","email":"c@x.com","imap_host":"imap.x.com","imap_port":993,"smtp_host":"smtp.x.com","smtp_port":587,"login":"c@x.com","vault_password":"mailclient.i1.password"}
        ]"#;
        let comptes: Vec<Compte> = serde_json::from_str(json).unwrap();
        assert_eq!(comptes.len(), 3);
        assert_eq!(trouver(&comptes, "o1").unwrap().provider(), "office365");
        assert_eq!(
            trouver(&comptes, "g1").unwrap().vault_prefix(),
            Some("mailclient.g1")
        );
        assert_eq!(trouver(&comptes, "i1").unwrap().vault_prefix(), None);
        assert!(trouver(&comptes, "zz").is_none());
    }

    #[test]
    fn id_validation() {
        assert!(id_valide("pro"));
        assert!(id_valide("a-b_c.d"));
        assert!(!id_valide(""));
        assert!(!id_valide("../evil"));
        assert!(!id_valide("a/b"));
        assert!(!id_valide(".cache"));
        assert!(!id_valide("a b"));
        assert!(!id_valide(&"x".repeat(65)));
    }

    #[test]
    fn ecrire_puis_relire() {
        let dir = std::env::temp_dir().join(format!("mozaic-auth-ecriture-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let comptes = vec![Compte::Office365(Office365 {
            id: "t9".into(),
            email: "t9@x.com".into(),
            tenant: "common".into(),
            vault_prefix: "mailclient.t9".into(),
        })];
        ecrire(&dir, &comptes).unwrap();
        let relus = charger(&dir).unwrap();
        assert_eq!(relus.len(), 1);
        assert_eq!(relus[0].id(), "t9");
        // réécriture remplace proprement
        ecrire(&dir, &comptes).unwrap();
        assert_eq!(charger(&dir).unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn comptes_absent_liste_vide() {
        let dir = std::env::temp_dir().join("mozaic-auth-test-absent");
        assert!(charger(&dir).unwrap().is_empty());
    }
}
