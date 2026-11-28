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

Prérequis : `mozaic-vault` installé et un compte créé via mozaic-mailclient
(outil MCP `add_account`), qui dépose `client_id` (et `client_secret` pour
Gmail) au vault.

## Commandes

```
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
