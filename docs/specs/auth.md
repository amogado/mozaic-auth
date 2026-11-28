# Spécification mozaic-auth — CLI de gestion des authentifications

## 1. Objectif

CLI `mozaic-auth` (top UX) pour gérer les authentifications des comptes mail
de `mozaic-mailclient` :

- lister les comptes et l'état de leur token (expiré / valide / absent)
- se connecter par **device flow OAuth2** (RFC 8628) avec affichage du code
  à valider dans un navigateur
- **mode `--as-android`** : se faire passer pour un appareil Android (User-Agent
  mobile + claims Conditional Access `CP1` + client public mobile) pour
  tenter de connecter des comptes O365 protégés par Conditional Access / MAM
- rafraîchir les tokens ; `logout` supprime les secrets locaux du vault
  (révocation côté serveur non incluse : le token reste valide côté Azure
  jusqu'à expiration — note de conception, pas un oubli)
- diagnostiquer l'installation (`doctor`)

Les secrets (client_secret, tokens) vivent **uniquement** dans le trousseau via
`mozaic-vault` (spawn en stdio), jamais en clair dans un fichier, un log ou
la sortie du CLI.

## 2. Contrat CLI

```
mozaic-auth add <id> --email <e> --provider office365|gmail|imap [options]
                                          # crée le compte : comptes.json (écriture
                                          # atomique tmp+rename, jamais d'écrasement
                                          # d'un fichier illisible) + secrets au vault
                                          # office365: --tenant (défaut common),
                                          #   --client-id (défaut client public Azure CLI
                                          #   04b07795-8ddb-461a-bbee-02f9e1bf7b46)
                                          # gmail: --client-id + --client-secret requis
                                          # imap: --imap-host/--imap-port/--smtp-host/
                                          #   --smtp-port/--login ; mdp via env
                                          #   MOZAIC_AUTH_IMAP_PASSWORD ou stdin
mozaic-auth remove <id>                   # supprime le compte (json + clés vault)
mozaic-auth list                          # table des comptes + état token
mozaic-auth login <id> [--as-android] [--client-id <id>]   # le compte <id> doit exister dans comptes.json (créé via mailclient add_account)
mozaic-auth status [id]                   # détail token (décodage JWT local, exp/scp)
mozaic-auth refresh <id> [--as-android]   # refresh token
mozaic-auth logout <id>                   # supprime oauth_token/client_secret du vault (client_id conservé, non secret)
mozaic-auth doctor                        # vault OK ? binaires ? comptes.json lisible ?
mozaic-auth help
```

Sortie : couleurs ANSI si TTY (désactivé par `NO_COLOR` ou non-TTY), tables
alignées, étapes `[1/3]`. Aucun emoji. Codes de sortie : 0 OK, 1 erreur
métier, 2 usage.

## 3. Comptes

Lecture de `~/.config/mozaic/mailclient/comptes.json` (même format que
mozaic-mailclient). Un compte OAuth a un `vault_prefix` = `mailclient.<id>` ;
les clés vault du compte :

- `mailclient.<id>.client_id`
- `mailclient.<id>.client_secret` (gmail uniquement, client confidentiel)
- `mailclient.<id>.oauth_token` (JSON TokenSet : access_token, refresh_token, expires_at)

Le token est écrit sous `mailclient.<id>.oauth_token` → mozaic-mailclient
l'utilise tel quel, aucune étape supplémentaire.

### O365 : enregistrer une app publique Entra (recommandé)

Les clients publics first-party (Azure CLI `04b07795-…`) sont refusés par
beaucoup de tenants → `AADSTS70003`. Procédure : portal.azure.com → Entra ID →
App registrations → New → redirect `http://localhost` (public client) → API
permissions Graph déléguées (Mail.ReadWrite Mail.Send User.Read
offline_access) → puis `--client-id <APP_ID>`. Le scope est overridable via
`MOZAIC_AUTH_MS_SCOPE`.

### Device compliant : ce qui est possible ou pas (lu à ton encontre, bivwak.com)

- « App device compliant » n'existe pas dans Entra. Il y a (a) **device
  compliant** = le Mac est enrôlé Intune/Entra join, prouvé uniquement via le
  broker SSO (PRT) — jamais via un device flow headless, même si le Mac est
  compliant : Azure ne peut pas lier le token au device → AADSTS50076/50079 ;
  et (b) **app protection / MAM** = apps mobiles avec broker → d'où --as-android.
- Pistes réalistes : policy « MFA » seule (validation navigateur avec MFA) ;
  Mac enregistré dans Entra + CA « compliant OR registered » (broker seul en
  profite) ; exempter le client_id de l'app de la CA ; ou CA « app protection »
  ciblée que --as-android peut satisfaire.
- Broker SSO (MSAL + PRT) = seul vrai passage « compliant device » pour un CLI
  sur Mac, mais hors device flow : chantier séparé si besoin.

## 4. Mode Android (Conditional Access / MAM)

`--as-android` transforme la requête OAuth2 :

- `User-Agent` Android mobile (Pixel, Chrome Mobile) au lieu du UA ureq
- champ `claims` = `{"access_token":{"xms_cc":{"values":["CP1"]}}}` sur les
  appels device-code ET refresh (demande à Azure d'évaluer les policies CP1)
- `client_id` mobile par défaut (env `MOZAIC_AUTH_ANDROID_CLIENT_ID`, sinon
  la valeur du compte), overridable par `--client-id`

**Limites honnêtes (fail-closed)** : un device flow headless ne peut pas
satisfaire seul une policy CA « appareil conforme » (inscription Intune/MDM)
ni MAM avec broker. Si Azure renvoie `AADSTS50076`/`AADSTS50079`
(interactive MFA requise), `AADSTS50173` (refresh expiré) ou
`AADSTS50158`/policy MAM, le CLI affiche un diagnostic clair et ne prétend
pas réussir. Le mode Android augmente les chances quand la policy autorise
les clients mobiles publics / navigateur Android.

## 5. Sécurité (fail-closed)

- Jamais de secret dans stdout/stderr/fichiers (canary testée en e2e)
- Erreurs HTTP masquées (userinfo d'URL, bearer) — même règles que mailclient
- URLs OAuth exigent https (loopback accepté pour les tests)
- `logout` supprime oauth_token/client_secret du vault (client_id conservé : id public, utile à mailclient)
- doctor ne lit aucune valeur de secret (métadonnées uniquement)

## 6. Tests

- unitaires : parsing args, rendu table, UA/claims builders, statut token
- e2e : faux vault (python, `MOZAIC_VAULT_BIN`) + faux serveur OAuth
  (device code → poll → token → refresh) ; canary ; vérification que le
  mode Android envoie bien le UA Android + claims côté serveur ; logout
  supprime les clés ; scénario « serveur compromis » (expires_in=u64::MAX,
  expires_in=2^63, ESC dans user_code, error_description avec canary) :
  aucun panic, aucune fuite, aucun caractère de contrôle à l'écran.
