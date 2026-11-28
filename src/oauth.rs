//! OAuth2 device flow (RFC 8628) + refresh, commun Google / Microsoft.
//!
//! Mode Android (`as_android`) : User-Agent mobile + claims Conditional
//! Access CP1 sur toutes les requêtes token — pour tenter de connecter des
//! comptes O365 protégés par CA/MAM quand la policy autorise les clients
//! mobiles. Limites documentées dans docs/specs/auth.md §4.
//!
//! Fail-closed : aucune donnée reçue du serveur (error_description, champs du
//! device code) n'est jamais réimprimée telle quelle — un serveur compromis ne
//! doit pas pouvoir exfiltrer les secrets postés ni injecter des séquences
//! terminal. Les durées reçues sont clampées (pas d'overflow Instant/i64).

use serde_json::{Value, json};
use std::time::{Duration, Instant};

use crate::http::{Http, UA_ANDROID, UA_DESKTOP, assainir_texte, valider_url_https};
use crate::{Erreur, Res};

/// Plafonds fail-closed sur les durées reçues du serveur (jamais de confiance).
const EXPIRES_IN_MAX_DEVICE: u64 = 7 * 86_400; // 7 jours
const EXPIRES_IN_MAX_TOKEN: u64 = 30 * 86_400; // 30 jours

pub struct FluxOAuth {
    pub device_code_url: String,
    pub token_url: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub scope: String,
}

/// Config Microsoft (tenant) avec overrides env pour tests.
pub fn config_microsoft(tenant: &str, client_id: &str) -> Res<FluxOAuth> {
    let device = std::env::var("MOZAIC_AUTH_MS_DEVICE_URL").unwrap_or_else(|_| {
        format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0/devicecode")
    });
    let token = std::env::var("MOZAIC_AUTH_MS_TOKEN_URL").unwrap_or_else(|_| {
        format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token")
    });
    valider_url_https(&device, "MOZAIC_AUTH_MS_DEVICE_URL").map_err(Erreur)?;
    valider_url_https(&token, "MOZAIC_AUTH_MS_TOKEN_URL").map_err(Erreur)?;
    Ok(FluxOAuth {
        device_code_url: device,
        token_url: token,
        client_id: client_id.to_string(),
        client_secret: None, // client public (device flow MS)
        scope: std::env::var("MOZAIC_AUTH_MS_SCOPE")
            .unwrap_or_else(|_| "offline_access Mail.ReadWrite Mail.Send User.Read".to_string()),
    })
}

/// Config Google avec overrides env pour tests.
pub fn config_google(client_id: &str, client_secret: Option<String>) -> Res<FluxOAuth> {
    let device = std::env::var("MOZAIC_AUTH_GOOGLE_DEVICE_URL")
        .unwrap_or_else(|_| "https://oauth2.googleapis.com/device/code".into());
    let token = std::env::var("MOZAIC_AUTH_GOOGLE_TOKEN_URL")
        .unwrap_or_else(|_| "https://oauth2.googleapis.com/token".into());
    valider_url_https(&device, "MOZAIC_AUTH_GOOGLE_DEVICE_URL").map_err(Erreur)?;
    valider_url_https(&token, "MOZAIC_AUTH_GOOGLE_TOKEN_URL").map_err(Erreur)?;
    Ok(FluxOAuth {
        device_code_url: device,
        token_url: token,
        client_id: client_id.to_string(),
        client_secret,
        scope: "https://mail.google.com/".to_string(),
    })
}

/// Claims Conditional Access CP1 (demande à Azure d'évaluer les policies
/// de conformité côté token). Uniquement en mode Android.
pub fn claims_cp1() -> String {
    json!({"access_token": {"xms_cc": {"values": ["CP1"]}}}).to_string()
}

/// UA à utiliser selon le mode.
pub fn ua_pour(as_android: bool) -> &'static str {
    if as_android { UA_ANDROID } else { UA_DESKTOP }
}

/// client_id à utiliser en mode Android : env dédiée, sinon celui du compte.
/// Un `--client-id` explicite en CLI prime sur l'env (voir cli.rs).
pub fn client_id_android(client_id_compte: &str) -> String {
    std::env::var("MOZAIC_AUTH_ANDROID_CLIENT_ID")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| client_id_compte.to_string())
}

/// Extrait un code AADSTS d'un texte quelconque, sans jamais couper au milieu
/// d'un caractère multi-octets (slicing sûr).
pub fn extraire_code_aad(s: &str) -> Option<String> {
    let i = s.find("AADSTS")?;
    let mut code = String::from("AADSTS");
    for c in s[i + 6..].chars() {
        if code.chars().count() >= 11 {
            // AADSTS + 5 chiffres = 11 caractères
            break;
        }
        if c.is_ascii_alphanumeric() {
            code.push(c);
        } else {
            break;
        }
    }
    Some(code)
}

/// expires_at = maintenant + expires_in (clampé) - 60, sans overflow.
fn expires_at_depuis(v: &Value, maintenant: i64) -> Res<i64> {
    let brut = v.get("expires_in").and_then(Value::as_u64).unwrap_or(3600);
    let exp = brut.min(EXPIRES_IN_MAX_TOKEN) as i64;
    maintenant
        .checked_add(exp)
        .and_then(|x| x.checked_sub(60))
        .ok_or_else(|| Erreur("expires_in hors limites, réponse refusée".into()))
}

pub struct DeviceCode {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub interval: u64,
    pub expires_in: u64,
}

/// Étape 1 : demande le device code.
pub fn demander_device_code(flux: &FluxOAuth, http: &Http, as_android: bool) -> Res<DeviceCode> {
    let claims = claims_cp1();
    let mut champs = vec![
        ("client_id", flux.client_id.as_str()),
        ("scope", flux.scope.as_str()),
    ];
    if as_android {
        champs.push(("claims", claims.as_str()));
    }
    let reponse = http.post_form_ua(&flux.device_code_url, ua_pour(as_android), &champs)?;
    Ok(DeviceCode {
        device_code: reponse
            .get("device_code")
            .and_then(Value::as_str)
            .ok_or_else(|| Erreur("device code: réponse sans device_code".into()))?
            .to_string(),
        user_code: reponse
            .get("user_code")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        verification_uri: reponse
            .get("verification_uri")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        interval: reponse.get("interval").and_then(Value::as_u64).unwrap_or(5) as u64,
        expires_in: reponse
            .get("expires_in")
            .and_then(Value::as_u64)
            .unwrap_or(600),
    })
}

/// Étape 2 : poll le token endpoint jusqu'à validation humaine.
/// `on_poll` reçoit un message d'étape à afficher (ex. "en attente de validation…").
pub fn poller_token(
    flux: &FluxOAuth,
    http: &Http,
    dc: &DeviceCode,
    as_android: bool,
    on_poll: &mut dyn FnMut(&str),
) -> Res<crate::token::TokenSet> {
    let mut interval = dc.interval.max(1);
    // Clamp fail-closed : un serveur qui renvoie expires_in = u64::MAX ne doit
    // pas provoquer de panic (overflow) sur Instant + Duration.
    let duree = dc.expires_in.min(EXPIRES_IN_MAX_DEVICE);
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(duree))
        .ok_or_else(|| Erreur("expires_in du device code hors limites".into()))?;
    loop {
        if Instant::now() >= deadline {
            return Err(Erreur("device code expiré avant validation".into()));
        }
        std::thread::sleep(Duration::from_secs(interval));
        let claims = claims_cp1();
        let mut poll = vec![
            ("grant_type", "urn:ietf:params:oauth:grant_type:device_code"),
            ("device_code", dc.device_code.as_str()),
            ("client_id", flux.client_id.as_str()),
        ];
        if let Some(s) = &flux.client_secret {
            poll.push(("client_secret", s.as_str()));
        }
        if as_android {
            poll.push(("claims", claims.as_str()));
        }
        // Microsoft répond authorization_pending en HTTP 400 : on lit le body
        // même en erreur de statut.
        let res = http.post_form_ua_brut(&flux.token_url, ua_pour(as_android), &poll);
        let (statut, texte) = match res {
            Ok(x) => x,
            Err(e) => {
                if let Some(code) = extraire_code_aad(&e.0) {
                    return Err(Erreur(diagnostic_aad(&code)));
                }
                return Err(e);
            }
        };
        let v: Value = serde_json::from_str(&texte).unwrap_or(Value::Null);
        if let Some(access) = v.get("access_token").and_then(Value::as_str) {
            let maintenant = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            return Ok(crate::token::TokenSet {
                access_token: access.to_string(),
                refresh_token: v
                    .get("refresh_token")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                expires_at: expires_at_depuis(&v, maintenant)?,
            });
        }
        // Jamais de error_description à l'affichage : un serveur compromis
        // pourrait y répéter les secrets postés (client_secret, refresh_token).
        let err = v
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let desc_brut = v
            .get("error_description")
            .and_then(Value::as_str)
            .unwrap_or("");
        match err.as_str() {
            "authorization_pending" => {
                on_poll("en attente de validation dans le navigateur…");
                continue;
            }
            "slow_down" => {
                interval += 5;
                continue;
            }
            "expired_token" => {
                return Err(Erreur("le code a expiré, relance login".into()));
            }
            "" if (200..300).contains(&statut) => {
                return Err(Erreur(format!(
                    "réponse inattendue du token endpoint (HTTP {statut})"
                )));
            }
            autre => {
                if let Some(code) = extraire_code_aad(&format!("{autre} {desc_brut}")) {
                    return Err(Erreur(diagnostic_aad(&code)));
                }
                return Err(Erreur(format!(
                    "HTTP {statut} depuis le token endpoint : {}",
                    assainir_texte(autre)
                )));
            }
        }
    }
}

/// Refresh token. `as_android` rejoue les claims CP1.
pub fn refresher(
    flux: &FluxOAuth,
    http: &Http,
    refresh_token: &str,
    as_android: bool,
) -> Res<crate::token::TokenSet> {
    let claims = claims_cp1();
    let mut champs = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("client_id", flux.client_id.as_str()),
        ("scope", flux.scope.as_str()),
    ];
    if let Some(s) = &flux.client_secret {
        champs.push(("client_secret", s.as_str()));
    }
    if as_android {
        champs.push(("claims", claims.as_str()));
    }
    let (statut, texte) = http.post_form_ua_brut(&flux.token_url, ua_pour(as_android), &champs)?;
    let v: Value = serde_json::from_str(&texte).unwrap_or(Value::Null);
    let access = v
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            // error_description jamais affiché (peut répéter les secrets postés).
            let err = v
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let desc_brut = v
                .get("error_description")
                .and_then(Value::as_str)
                .unwrap_or("");
            if let Some(code) = extraire_code_aad(&format!("{err} {desc_brut}")) {
                Erreur(diagnostic_aad(&code))
            } else if err.is_empty() {
                Erreur(format!("HTTP {statut} depuis le token endpoint (refresh)"))
            } else {
                Erreur(format!(
                    "refresh refusé (HTTP {statut}) : {}",
                    assainir_texte(&err)
                ))
            }
        })?;
    let maintenant = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    Ok(crate::token::TokenSet {
        access_token: access.to_string(),
        // Un refresh_token vide renvoyé par le serveur ne doit pas écraser
        // l'ancien (fail-closed : on garde celui qu'on avait).
        refresh_token: v
            .get("refresh_token")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| Some(refresh_token.to_string())),
        expires_at: expires_at_depuis(&v, maintenant)?,
    })
}

/// Traduit les erreurs AAD connues en diagnostic lisible (fail-closed : on ne
/// prétend jamais qu'un CA/MAM est satisfait si Azure dit non). La description
/// brute du serveur n'est JAMAIS incluse (elle peut contenir des secrets écho).
pub fn diagnostic_aad(code: &str) -> String {
    let base = format!("Azure refuse ({code})");
    match code {
        "AADSTS50076" | "AADSTS50079" => format!(
            "{base} : Conditional Access exige une authentification interactive forte (MFA) que le device flow headless ne peut pas fournir. Relance avec --as-android si la policy autorise les clients mobiles."
        ),
        "AADSTS50173" => {
            format!(
                "{base} : le refresh token a expiré ou été révoqué — relance `mozaic-auth login`."
            )
        }
        "AADSTS50158" => format!(
            "{base} : session externe requise (policy MAM/CA) — le mode --as-android peut aider si la policy autorise les clients mobiles."
        ),
        "AADSTS700016" => {
            format!(
                "{base} : client_id inconnu de l'annuaire — vérifie le client_id (--client-id ou vault)."
            )
        }
        "AADSTS90002" => {
            format!("{base} : tenant inconnu — vérifie le tenant du compte.")
        }
        "invalid_grant" => {
            format!("{base} : grant invalide (refresh révoqué ou code déjà consommé).")
        }
        "invalid_client" => {
            format!("{base} : client_id/client_secret invalide pour ce endpoint.")
        }
        "AADSTS70003" => format!(
            "{base} : grant refusé — le client_id utilisé n'est pas autorisé pour ce scope/tenant. Microsoft a verrouillé les clients publics first-party (Azure CLI, VS Code…) : enregistre ta propre app 'public client' dans Microsoft Entra (portal.azure.com → App registrations → New → redirect http://localhost → API permissions Graph déléguées Mail.ReadWrite Mail.Send User.Read offline_access), puis relance avec --client-id <APP_ID>."
        ),
        "unauthorized_client" => format!(
            "{base} : cette app OAuth n'est pas autorisée pour le device flow, ou est en mode 'Test' — ajoute ton email comme Test user dans Google Cloud Console (OAuth consent screen), ou publie l'app."
        ),
        "access_denied" => format!(
            "{base} : consentement refusé — l'app est en mode Test et ton email n'est pas Test user, ou le scope Gmail API n'est pas activé."
        ),
        autre => format!("{autre} : erreur renvoyée par le serveur d'authentification."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims_cp1_forme() {
        let c = claims_cp1();
        let v: Value = serde_json::from_str(&c).unwrap();
        assert_eq!(v["access_token"]["xms_cc"]["values"][0], "CP1");
    }

    #[test]
    fn ua_mode() {
        assert_eq!(ua_pour(false), UA_DESKTOP);
        assert!(ua_pour(true).contains("Android"));
    }

    #[test]
    fn diagnostic_aad_sans_description() {
        for code in ["AADSTS50076", "AADSTS50079", "AADSTS50173", "AADSTS50158"] {
            let d = diagnostic_aad(code);
            assert!(d.contains(code), "{d}");
        }
        assert!(diagnostic_aad("AADSTS50076").contains("device flow"));
        let d = diagnostic_aad("AADSTS70003");
        assert!(d.contains("AADSTS70003") && d.contains("Entra"), "{d}");
        // Jamais de description du serveur dans le diagnostic (fail-closed).
        let d = diagnostic_aad("AADSTS50076");
        assert!(!d.contains("secret"), "{d}");
    }

    #[test]
    fn extraire_code_aad_slicing_sur() {
        assert_eq!(
            extraire_code_aad("zzAADSTS50076yyy"),
            Some("AADSTS50076".to_string())
        );
        // Jamais de panic char-boundary, même avec des caractères multi-octets.
        assert_eq!(extraire_code_aad("zzAADSTS€€€"), Some("AADSTS".to_string()));
        assert_eq!(extraire_code_aad("AADSTS50"), Some("AADSTS50".to_string()));
        assert_eq!(extraire_code_aad("rien ici"), None);
    }

    #[test]
    fn expires_at_clamp_sans_overflow() {
        let now = 1_700_000_000i64;
        // expires_in énorme (u64 proche de 2^63) : clampé, pas de panic/wrap.
        let v = json!({"expires_in": u64::MAX});
        let exp = expires_at_depuis(&v, now).unwrap();
        assert!(exp <= now + (EXPIRES_IN_MAX_TOKEN as i64));
        assert!(exp > now);
        // expires_in normal
        let v = json!({"expires_in": 3600});
        assert_eq!(expires_at_depuis(&v, now).unwrap(), now + 3600 - 60);
        // absent → défaut 3600
        let v = json!({});
        assert_eq!(expires_at_depuis(&v, now).unwrap(), now + 3540);
    }
}
