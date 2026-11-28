# mozaic-auth

CLI d'authentification pour les comptes mail de **mozaic-mailclient** : gère les
tokens OAuth2 (device flow RFC 8628) de comptes **Office 365 / Gmail**, avec un
mode `--as-android` (User-Agent mobile + claims Conditional Access CP1) pour
tenter de connecter des comptes O365 protégés par Conditional Access / MAM.

Les secrets ne quittent jamais le **mozaic-vault** (trousseau) : le CLI spawn
`mozaic-vault mcp` en stdio et lit/écrit les entrées
`mailclient.<id>.oauth_token`, `mailclient.<id>.client_id`,
`mailclient.<id>.client_secret`. mozaic-mailclient consomme ensuite ces mêmes
clés telles quelles.

## Installation

```sh
cargo install --path .          # ou: cargo install mozaic-auth (crates.io)
mozaic-auth doctor              # vérifie vault + comptes.json + mailclient
```

Prérequis : `mozaic-vault` installé. Le compte se crée directement :

```sh
# Office 365 — aucune app à enregistrer : client public Azure CLI par défaut
mozaic-auth add pro --email toi@ta-boite.com --provider office365
mozaic-auth login pro            # ou: login pro --as-android (CA/MAM)

# Gmail — app OAuth Google Cloud requise (voir procédure ci-dessous).
# Le client secret passe par env ou saisie stdin — JAMAIS en clair sur la
# ligne de commande (il finirait dans l'historique shell) :
MOZAIC_AUTH_GMAIL_CLIENT_SECRET=$(pbpaste) \
  mozaic-auth add perso --email toi@gmail.com --provider gmail --client-id <id>
mozaic-auth login perso

# IMAP standard (mot de passe via env MOZAIC_AUTH_IMAP_PASSWORD ou stdin)
mozaic-auth add imap1 --email toi@x.com --provider imap \
    --imap-host imap.x.com --smtp-host smtp.x.com --login toi@x.com
```

Pour O365, `--client-id` permet d'utiliser sa propre app Azure. **Recommandé** :
Microsoft verrouille les clients publics first-party (Azure CLI…) — erreur
`AADSTS70003`. Enregistre une app « public client » dans Entra :

1. portal.azure.com → Microsoft Entra ID → **App registrations** → New
2. Nom : `mozaic-mailclient` ; redirect URI : `http://localhost` (client public)
3. **API permissions** → Microsoft Graph → **Delegated** → `Mail.ReadWrite`,
   `Mail.Send`, `User.Read`, `offline_access` (le tenant peut exiger le
   consentement admin)
4. `mozaic-auth remove pro` puis `mozaic-auth add pro --email … --client-id <APP_ID>`

Pour le mode `--as-android` (CA/MAM), passe le client_id de cette même app
(ou d'une app « mobile » dédiée) via `--client-id` / `MOZAIC_AUTH_ANDROID_CLIENT_ID`.

## Créer l'app OAuth Google (Gmail) — 5 min

1. [console.cloud.google.com](https://console.cloud.google.com) → crée un projet
2. **APIs & Services → Library** → active **Gmail API**
3. **OAuth consent screen** → External (ou Internal si Workspace) → dans
   *Scopes* ajoute `https://mail.google.com/` → ajoute **ton email comme
   Test user** (tant que l'app est en « Testing ») → sauvegarde
4. **Credentials → Create OAuth client ID** → type **« TVs and Limited Input
   devices »** (active le device flow) → copie le **Client ID**
5. Le **Client secret** se récupère sur la même page ; colle-le dans ton
   presse-papiers (`pbpaste`) et utilise la commande `add` ci-dessus avec
   `MOZAIC_AUTH_GMAIL_CLIENT_SECRET=$(pbpaste)`

Si Google répond `unauthorized_client` / `access_denied` : app encore en mode
Test sans ton email en Test user, ou Gmail API non activée — le CLI traduit ces
erreurs (voir `diagnostic_aad`).

## Commandes

```
mozaic-auth add <id> --email <e> --provider office365|gmail|imap [options]
                                            # crée le compte (comptes.json + vault)
mozaic-auth remove <id>                     # supprime compte + secrets
mozaic-auth list                            # comptes + état du token
mozaic-auth login <id> [--as-android] [--client-id <id>]
mozaic-auth status [id]                     # détail : validité, exp, scopes
mozaic-auth refresh <id> [--as-android]     # refresh token
mozaic-auth logout <id>                     # supprime oauth_token/client_secret du vault
mozaic-auth doctor                          # diagnostic installation
```

Codes de sortie : `0` OK, `1` erreur nommée, `2` usage. Couleurs ANSI si TTY
(désactivées avec `NO_COLOR`). Aucun emoji.

## Mode Android (`--as-android`)

Pour les comptes O365 sous Conditional Access / MAM qui autorisent les clients
mobiles :

- User-Agent Android (Pixel 8 / Chrome Mobile) sur toutes les requêtes ;
- claims `{"access_token":{"xms_cc":{"values":["CP1"]}}}` sur le device code
  **et** le poll **et** le refresh ;
- client_id mobile : env `MOZAIC_AUTH_ANDROID_CLIENT_ID`, sinon celui du compte.

**Limites honnêtes** : le device flow reste headless — il ne satisfait pas seul
une policy CA exigeant un device compliant géré par un broker MAM. Les erreurs
Azure connues sont traduites en diagnostic lisible (`AADSTS50076/50079/50173/
50158/700016/90002…`) via `diagnostic_aad`. Le CLI ne prétend jamais qu'un CA
est satisfait si Azure répond non.

## Sécurité (fail-closed)

- Jamais de secret dans stdout/stderr ni dans les messages d'erreur (userinfo
  d'URL masqué, bearer/cookie tronqués) — prouvé par test avec une canary dans
  le `client_secret`.
- URLs des endpoints OAuth exigent **https** (http accepté seulement en
  loopback de test) — refus avant tout appel réseau.
- Réponses plafonnées à 1 Mo, timeout réseau 15 s.
- `logout` conserve `client_id` (id public de l'app, non secret, utile à
  mailclient) et supprime `oauth_token` + `client_secret`.

## Env

| Variable | Rôle |
|---|---|
| `MAILCLIENT_ROOT` | racine des comptes (défaut `~/.config/mozaic/mailclient`) |
| `MOZAIC_VAULT_BIN` | binaire du vault (défaut `mozaic-vault`) |
| `MOZAIC_AUTH_ANDROID_CLIENT_ID` | client_id mobile pour `--as-android` |
| `MOZAIC_AUTH_MS_DEVICE_URL` / `MOZAIC_AUTH_MS_TOKEN_URL` | override endpoints Microsoft (tests) |
| `MOZAIC_AUTH_GOOGLE_DEVICE_URL` / `MOZAIC_AUTH_GOOGLE_TOKEN_URL` | override endpoints Google (tests) |
| `MOZAIC_MAILCLIENT_BIN` | binaire testé par `doctor` |
| `NO_COLOR` | désactive les couleurs |

## Tests

```sh
cargo test        # 13 unitaires + 3 E2E (faux vault stdio + faux serveur OAuth local)
```

## Licence

PolyForm-Noncommercial-1.0.0
