//! TokenSet OAuth2 + statut. Le token est stocké au vault (JSON) sous
//! `mailclient.<id>.oauth_token` — même clé que mozaic-mailclient.

use base64::Engine;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenSet {
    pub access_token: String,
    pub refresh_token: Option<String>,
    /// timestamp Unix d'expiration de l'access token
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Statut {
    /// pas de token au vault
    Absent,
    /// expires_at dans le futur
    Valide { expires_at: i64 },
    /// expiré (ou expires_at à 0/inconnu avec refresh présent)
    Expire { expires_at: i64 },
}

impl TokenSet {
    pub fn statut(&self, maintenant: i64) -> Statut {
        if self.expires_at > maintenant {
            Statut::Valide {
                expires_at: self.expires_at,
            }
        } else {
            Statut::Expire {
                expires_at: self.expires_at,
            }
        }
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    pub fn from_json(s: &str) -> Option<TokenSet> {
        serde_json::from_str(s).ok()
    }
}

/// Décode le payload d'un JWT **sans vérifier la signature** (lecture seule
/// locale pour l'affichage : exp, scope, aud). Jamais utilisé pour décider
/// d'accorder quoi que ce soit côté serveur.
pub fn payload_jwt_sans_verif(jwt: &str) -> Option<serde_json::Value> {
    let mut parties = jwt.split('.');
    parties.next()?;
    let payload = parties.next()?;
    let octets = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    serde_json::from_slice(&octets).ok()
}

/// Extrait exp (Unix) et scope du payload JWT.
pub fn infos_affichage(jwt: &str) -> (Option<i64>, Option<String>) {
    let p = payload_jwt_sans_verif(jwt);
    let exp = p
        .as_ref()
        .and_then(|v| v.get("exp"))
        .and_then(|e| e.as_i64().or_else(|| e.as_str()?.parse().ok()));
    let scope = p
        .as_ref()
        .and_then(|v| v.get("scp").or_else(|| v.get("scope")))
        .and_then(Value::as_str)
        .map(str::to_string);
    (exp, scope)
}

use serde_json::Value;

/// Rend un statut en texte court pour la table : "valide (42 min)" / "expiré" / "—".
pub fn statut_texte(s: &Statut, maintenant: i64) -> String {
    match s {
        Statut::Absent => "pas de token".to_string(),
        Statut::Valide { expires_at } => {
            let min = (expires_at - maintenant).max(0) / 60;
            if min >= 60 {
                format!("valide ({} h {:02} min)", min / 60, min % 60)
            } else {
                format!("valide ({min} min)")
            }
        }
        Statut::Expire { .. } => "expiré (refresh dispo)".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jwt_faux(exp: i64, scp: &str) -> String {
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256"}"#);
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(format!(r#"{{"exp":{exp},"scp":"{scp}"}}"#));
        format!("{header}.{payload}.signature-fausse")
    }

    #[test]
    fn decode_jwt_lecture_seule() {
        let jwt = jwt_faux(2_000_000_000, "Mail.Read Mail.Send");
        let (exp, scp) = infos_affichage(&jwt);
        assert_eq!(exp, Some(2_000_000_000));
        assert_eq!(scp.as_deref(), Some("Mail.Read Mail.Send"));
    }

    #[test]
    fn statut_token() {
        let t = TokenSet {
            access_token: "x".into(),
            refresh_token: Some("r".into()),
            expires_at: 1000,
        };
        assert_eq!(t.statut(500), Statut::Valide { expires_at: 1000 });
        assert_eq!(t.statut(1500), Statut::Expire { expires_at: 1000 });
        assert_eq!(statut_texte(&t.statut(500), 500), "valide (8 min)");
        assert_eq!(statut_texte(&Statut::Absent, 0), "pas de token");
    }

    #[test]
    fn roundtrip_json() {
        let t = TokenSet {
            access_token: "a".into(),
            refresh_token: None,
            expires_at: 42,
        };
        let s = t.to_json();
        assert!(!s.contains("a") || s.contains("\"a\""));
        let t2 = TokenSet::from_json(&s).unwrap();
        assert_eq!(t2.expires_at, 42);
    }
}
