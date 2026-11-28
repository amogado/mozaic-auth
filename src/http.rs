//! HTTP minimal (ureq) : UA configurable (mode Android), timeout, plafond de
//! réponse, masquage systématique des secrets dans les erreurs.

use serde_json::Value;
use std::time::Duration;

use crate::Erreur;

pub const TIMEOUT_RESEAU_SECS: u64 = 15;
pub const TAILLE_REPONSE_MAX: usize = 1_048_576; // 1 Mo

/// User-Agent desktop par défaut.
pub const UA_DESKTOP: &str = "mozaic-auth/0.1.0 (mozaic CLI)";

/// User-Agent Android (mode --as-android) : un Pixel récent, Chrome Mobile.
pub const UA_ANDROID: &str = "Mozilla/5.0 (Linux; Android 14; Pixel 8 Build/UD1A.230803.041) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.6478.131 Mobile Safari/537.36";

pub struct Http {
    agent: ureq::Agent,
}

impl Default for Http {
    fn default() -> Self {
        Self::new()
    }
}

impl Http {
    pub fn new() -> Self {
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(TIMEOUT_RESEAU_SECS)))
            // On veut lire le body même en 4xx/5xx (ex. authorization_pending
            // en HTTP 400) : le statut est géré par l'appelant.
            .http_status_as_error(false)
            .build()
            .into();
        Http { agent }
    }

    /// POST form-urlencoded (OAuth2) : renvoie (statut HTTP, body texte brut).
    /// `ua` = User-Agent explicite. Le body d'erreur reste lisible par l'appelant.
    pub fn post_form_ua_brut(
        &self,
        url: &str,
        ua: &str,
        champs: &[(&str, &str)],
    ) -> Result<(u16, String), Erreur> {
        let reponse = self
            .agent
            .post(url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("User-Agent", ua)
            .send_form(champs.iter().copied())
            .map_err(|e| {
                Erreur(format!(
                    "POST {} : {}",
                    masquer_url(url),
                    nettoyer_erreur(&e.to_string())
                ))
            })?;
        let statut = reponse.status().as_u16();
        let mut corps = reponse.into_body();
        let texte = corps
            .with_config()
            .limit(TAILLE_REPONSE_MAX as u64)
            .read_to_string()
            .map_err(|e| {
                Erreur(format!(
                    "réponse illisible ({}): {}",
                    masquer_url(url),
                    nettoyer_erreur(&e.to_string())
                ))
            })?;
        Ok((statut, texte))
    }

    /// POST form-urlencoded exigeant un 2xx ; body JSON en retour.
    pub fn post_form_ua(
        &self,
        url: &str,
        ua: &str,
        champs: &[(&str, &str)],
    ) -> Result<Value, Erreur> {
        let (statut, texte) = self.post_form_ua_brut(url, ua, champs)?;
        if !(200..300).contains(&statut) {
            return Err(Erreur(format!(
                "HTTP {statut} depuis {} : {}",
                masquer_url(url),
                assainir_texte(&texte).chars().take(300).collect::<String>()
            )));
        }
        if texte.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&texte)
            .map_err(|e| Erreur(format!("JSON illisible depuis {} : {e}", masquer_url(url))))
    }
}

/// Assainit un texte d'origine externe avant affichage terminal : tout
/// caractère de contrôle (C0/C1/DEL, dont ESC — protège contre les injections
/// OSC 52 presse-papiers / OSC 8 hyperlien) devient '?'.
pub fn assainir_texte(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Retire le userinfo d'une URL (jamais de secret dans un message d'erreur).
pub fn masquer_url(url: &str) -> String {
    match url.find("://") {
        Some(i) => {
            let apres = &url[i + 3..];
            if let Some(at) = apres.find('@') {
                let suite = &apres[at + 1..];
                format!("{}://***@{}", &url[..i], suite)
            } else {
                url.to_string()
            }
        }
        None => {
            if let Some(at) = url.find('@') {
                format!("***@{}", &url[at + 1..])
            } else {
                url.to_string()
            }
        }
    }
}

/// Nettoie une erreur ureq : coupe avant tout bearer/cookie/token qui fuirait.
pub fn nettoyer_erreur(e: &str) -> String {
    let mut s = e.to_string();
    for mot in ["Bearer ", "authorization", "cookie", "token="] {
        if let Some(i) = s.to_lowercase().find(&mot.to_lowercase()) {
            s = format!("{}[masqué]", &s[..i]);
        }
    }
    s
}

/// Exige https (loopback accepté pour les tests) — fail-closed.
pub fn valider_url_https(url: &str, nom: &str) -> Result<(), String> {
    let u = url.to_ascii_lowercase();
    if u.starts_with("https://") {
        return Ok(());
    }
    let host = u
        .trim_start_matches("http://")
        .split(['/', '?', '#', ':'])
        .next()
        .unwrap_or("");
    if host == "127.0.0.1" || host == "localhost" || host == "[::1]" {
        return Ok(());
    }
    Err(format!(
        "{nom} doit être en https (http accepté seulement en loopback de test) : {}",
        masquer_url(url)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masquage_userinfo() {
        assert_eq!(
            masquer_url("https://user:secret@host:993/x"),
            "https://***@host:993/x"
        );
        assert_eq!(masquer_url("//u:s@h:9/x"), "***@h:9/x");
        assert_eq!(
            masquer_url("https://api.example/x"),
            "https://api.example/x"
        );
    }

    #[test]
    fn nettoyage_erreur_coupe_secret() {
        let e = nettoyer_erreur("POST https://x : bad uri Bearer abc.def token=zzz");
        assert!(!e.contains("abc.def"));
        assert!(!e.contains("zzz"));
        assert!(e.contains("[masqué]"));
    }

    #[test]
    fn https_ou_loopback() {
        assert!(valider_url_https("https://login.microsoftonline.com/x", "u").is_ok());
        assert!(valider_url_https("http://127.0.0.1:8899/token", "u").is_ok());
        assert!(valider_url_https("http://evil.example/token", "u").is_err());
    }

    #[test]
    fn assainir_texte_controle() {
        assert_eq!(assainir_texte("abc"), "abc");
        assert_eq!(assainir_texte("a\x1b]52;c;base64\x07b"), "a?]52;c;base64?b");
        assert_eq!(assainir_texte("a\r\nb"), "a??b");
        assert!(!assainir_texte("\u{1b}[31m").contains('\u{1b}'));
    }
}
