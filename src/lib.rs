//! mozaic-auth : CLI de gestion des authentifications des comptes mailclient.
//!
//! - device flow OAuth2 (RFC 8628) avec mode `--as-android` (UA mobile +
//!   claims CP1) pour les comptes O365 sous Conditional Access / MAM
//! - secrets (client_id/secret, tokens) uniquement dans le trousseau via
//!   `mozaic-vault mcp` — jamais en clair
//! - contrat dans docs/specs/auth.md

pub mod cli;
pub mod comptes;
pub mod http;
pub mod oauth;
pub mod token;
pub mod vault;

#[derive(Debug)]
pub struct Erreur(pub String);

pub type Res<T> = Result<T, Erreur>;

impl From<String> for Erreur {
    fn from(s: String) -> Self {
        Erreur(s)
    }
}

impl std::fmt::Display for Erreur {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
