# Guide d'installation et de paramétrage

Ce guide installe **Mail MCP** de A à Z sur un hébergement PHP mutualisé, puis le relie à Claude (claude.ai,
application mobile, sessions Claude Code dans le cloud). Comptez environ 45 minutes la première fois.

> [!IMPORTANT]
> Aucune valeur secrète (mot de passe, clé, secret TOTP, Client Secret) ne doit être committée, collée dans un
> chat ou envoyée par e-mail. Elles vivent uniquement dans `config/` sur le serveur, en `chmod 600`.

## Sommaire

1. [Ce qu'il vous faut](#1-ce-quil-vous-faut)
2. [Préparer la boîte mail](#2-préparer-la-boîte-mail)
3. [Préparer l'hébergement](#3-préparer-lhébergement)
4. [Installer le code](#4-installer-le-code)
5. [Remplir la configuration](#5-remplir-la-configuration)
6. [Générer les secrets](#6-générer-les-secrets)
7. [Verrouiller les permissions et vérifier](#7-verrouiller-les-permissions-et-vérifier)
8. [Connecter Claude](#8-connecter-claude)
9. [Activer l'envoi (optionnel)](#9-activer-lenvoi-optionnel)
10. [Déploiement automatique par GitHub Actions (optionnel)](#10-déploiement-automatique-par-github-actions-optionnel)
11. [Durcissement optionnel](#11-durcissement-optionnel)
12. [Exploitation au quotidien](#12-exploitation-au-quotidien)
13. [Dépannage](#13-dépannage)

---

## 1. Ce qu'il vous faut

| Élément | Détail |
|---|---|
| Hébergement | Apache avec `.htaccess` (mod_rewrite), PHP-FPM **≥ 8.3**, accès **SSH**, **Composer**. Pas besoin de root, de démon ni de Docker. |
| Extensions PHP | `pdo_sqlite`, `openssl`, `mbstring`, `sodium` (présentes chez la plupart des hébergeurs). |
| Un sous-domaine | par ex. `mcp.mondomaine.ch`, avec un certificat HTTPS (Let's Encrypt). |
| Une boîte mail IMAP | accessible en IMAPS (port 993), avec possibilité de créer un **mot de passe d'application**. |
| Une application TOTP | Aegis, 2FAS, Google Authenticator, 1Password, Bitwarden… |
| Un compte Claude | avec accès aux connecteurs personnalisés (claude.ai → *Paramètres → Connecteurs*). |

Vérifiez PHP en SSH :

```sh
php -v                                              # 8.3 ou plus
php -m | grep -E -i '^(pdo_sqlite|openssl|mbstring|sodium)$'   # 4 lignes attendues
composer --version
```

> Le PHP en ligne de commande et celui du site peuvent différer : choisissez la même version dans le panneau
> d'hébergement et, si besoin, utilisez le binaire versionné (`php8.3`, `/opt/php8.3/bin/php`…).

## 2. Préparer la boîte mail

1. **Créez un mot de passe d'application** dédié, nommé par exemple « Claude MCP », dans les paramètres de sécurité
   de votre fournisseur mail. **N'utilisez jamais votre mot de passe principal** : c'est ce mot de passe d'application
   que vous révoquerez en cas de problème.
2. **Notez les serveurs** de votre fournisseur :
   - IMAP : hôte, port **993** (TLS implicite) ;
   - SMTP (seulement si vous activerez l'envoi) : hôte, port **465** de préférence.
3. **Notez le nom exact des dossiers** Brouillons, Envoyés et Corbeille. Ils varient selon les fournisseurs
   (`Drafts`, `Brouillons`, `INBOX.Drafts`…). En cas de doute, laissez les valeurs par défaut : l'outil
   `list_folders` vous donnera les vrais noms une fois Claude connecté (voir [§ 8](#8-connecter-claude)).
4. Vérifiez que votre fournisseur gère la commande IMAP **MOVE** (c'est le cas de Dovecot, Gmail, Fastmail,
   Microsoft 365 et de la plupart des serveurs actuels). Sans elle, `update_draft` est refusé plutôt que de risquer
   une suppression.

## 3. Préparer l'hébergement

Dans le panneau de votre hébergeur :

1. **Créez le sous-domaine** `mcp.mondomaine.ch`. Vous réglerez sa racine web à l'étape 4.
2. **Activez le certificat** Let's Encrypt et, si le panneau le propose, la redirection forcée vers HTTPS.
3. **Choisissez PHP 8.3 ou plus** pour ce site.
4. **Désactivez `display_errors`** (souvent dans « Paramètres PHP »). L'application le force déjà à `Off`, mais
   autant ne pas compter sur elle seule.

## 4. Installer le code

Choisissez **une** des deux dispositions. Si vous comptez utiliser le déploiement automatique (§ 10), prenez
directement la **B** : vous éviterez une migration plus tard.

### A. Disposition simple (mises à jour à la main)

```sh
cd ~                                        # ou le dossier de sites de votre hébergeur
git clone https://github.com/xiff/Mcp-php-mail.git
cd Mcp-php-mail
composer install --no-dev --optimize-autoloader
cp config/config.example.php config/config.php
mkdir -p var && chmod 700 config var && chmod 600 config/config.php
```

**Racine web du sous-domaine** : `…/Mcp-php-mail/public`

Dans la suite, « le dossier du projet » désigne `Mcp-php-mail/`.

### B. Disposition par versions (déploiement automatique)

```
mcp/
├── current -> releases/initial      la racine web pointe sur current/public
├── releases/initial/                 le code
└── shared/
    ├── config/   config.php + keys/  (jamais touché par la CI)
    └── var/      base SQLite + logs  (jamais touché par la CI)
```

```sh
cd ~
mkdir -p mcp/releases mcp/shared/var && chmod 700 mcp/shared mcp/shared/var
git clone https://github.com/xiff/Mcp-php-mail.git mcp/releases/initial
cd mcp/releases/initial
composer install --no-dev --optimize-autoloader
mv config ../../shared/config
ln -s ../../shared/config config && ln -s ../../shared/var var
cp config/config.example.php config/config.php
chmod 700 config && chmod 600 config/config.php
cd ~/mcp && ln -s releases/initial current
```

**Racine web du sous-domaine** : `…/mcp/current/public`

Dans la suite, « le dossier du projet » désigne `mcp/current/` (les commandes `php bin/…` s'y lancent).

> Dans les deux cas, **seul `public/` est exposé sur le web** : il ne contient que `index.php` et `.htaccess`.
> Configuration, clés, base et journaux restent en dehors.

## 5. Remplir la configuration

Ouvrez `config/config.php` (avec `nano` ou `vim`) et remplissez les valeurs ci-dessous. Les champs marqués
**« § 6 »** sont produits par les scripts de l'étape suivante : laissez-les vides pour l'instant.

### Général

| Clé | Valeur |
|---|---|
| `base_url` | URL publique **sans slash final** : `https://mcp.mondomaine.ch`. L'URL du connecteur sera `{base_url}/mcp`. |
| `var_dir` | Laissez la valeur par défaut (`dirname(__DIR__) . '/var'`). |
| `keys_dir` | Laissez la valeur par défaut (`__DIR__ . '/keys'`). |

### `owner` : vous

| Clé | Valeur |
|---|---|
| `username` | Votre identifiant de connexion à l'écran d'autorisation (par ex. `owner`, ou ce que vous voulez). |
| `password_hash` | § 6 (`bin/hash-password.php`). |
| `totp_secret` | § 6 (`bin/create-totp.php`). |

### `oauth`

| Clé | Valeur |
|---|---|
| `encryption_key` | § 6 (`bin/generate-keys.php`). Sert aussi à signer les brouillons du connecteur : **la changer rend les brouillons existants non modifiables par Claude**. |
| `allowed_origins` | Laissez `['https://claude.ai']`. |
| `dcr_enabled` | Laissez `false` (voir § 8 si claude.ai ne propose pas les champs Client ID / Secret). |
| `dcr_max_clients`, `dcr_redirect_uris` | Laissez les valeurs par défaut. |

### `imap`

| Clé | Valeur |
|---|---|
| `host` | Serveur IMAP de votre fournisseur (par ex. `imap.mondomaine.ch`). |
| `port` | `993`. Le TLS implicite est obligatoire et le certificat est vérifié. |
| `username` | Adresse e-mail complète. C'est aussi l'adresse d'expédition des brouillons. |
| `password` | Le **mot de passe d'application** créé au § 2. |
| `timeout` | `10` (secondes). |
| `drafts_folder` | Nom exact du dossier Brouillons. |
| `sent_folder` | Nom exact du dossier Envoyés (utilisé par `get_thread` et pour la copie des envois). |
| `trash_folder` | Nom exact de la Corbeille (où `update_draft` **déplace** l'ancienne version). |
| `from_name` | Nom affiché de l'expéditeur dans les brouillons (facultatif). |

### `send` : envoi

Laissez `enabled => false` pour l'instant. Tout est expliqué au [§ 9](#9-activer-lenvoi-optionnel).

## 6. Générer les secrets

Depuis le dossier du projet, **dans cet ordre** (chaque script lit `config.php`) :

```sh
php bin/generate-keys.php
```
Crée `config/keys/private.key` et `public.key` (RSA 3072, signature des jetons) et **affiche une clé** :
copiez-la dans `oauth.encryption_key`.

```sh
php bin/hash-password.php
```
Demande deux fois votre mot de passe propriétaire (**16 caractères minimum**, saisie masquée) et affiche un hash
Argon2id : copiez-le dans `owner.password_hash`. Ce mot de passe ne sert qu'à l'écran d'autorisation ; prenez une
phrase longue rangée dans votre gestionnaire de mots de passe, **différente** de celle de votre boîte mail.

```sh
php bin/create-totp.php
```
Nécessite `base_url` et `owner.username` déjà remplis. Affiche :
- le secret : copiez-le dans `owner.totp_secret` ;
- une URI `otpauth://…` : importez-la dans votre application TOTP. Pour un QR code, générez-le **localement**
  (`qrencode -t ansiutf8 'otpauth://…'` dans le terminal), jamais avec un site web.

Vérifiez que l'application affiche bien un code à 6 chiffres qui change toutes les 30 secondes.

```sh
php bin/create-client.php
```
Crée le client OAuth de claude.ai et affiche **Client ID** et **Client Secret**. Le secret n'est montré **qu'une
seule fois** : notez-le dans votre gestionnaire de mots de passe. Sans argument, l'URL de retour est
`https://claude.ai/api/mcp/auth_callback` (la bonne pour claude.ai, le mobile et les sessions cloud).

Enfin, effacez l'historique du terminal :

```sh
history -c
```

## 7. Verrouiller les permissions et vérifier

```sh
chmod 600 config/config.php config/keys/*
chmod 700 config config/keys var
```

Le dossier `var/log` est créé automatiquement (en 700) à la première requête.

Lancez la vérification externe depuis le dossier du projet (sur le serveur ou sur une copie du dépôt sur votre
ordinateur ; il faut `curl`) :

```sh
bin/check-exposure.sh https://mcp.mondomaine.ch
```

Chaque ligne doit commencer par `ok` : aucun fichier sensible n'est servi, `/mcp` sans jeton répond `401` avec
`resource_metadata`, et HTTP redirige vers HTTPS. Une ligne `EXPOSÉ` ou `ÉCHEC` doit être corrigée **avant** d'aller
plus loin (voir [§ 13](#13-dépannage)).

Contrôle manuel facultatif :

```sh
curl -s https://mcp.mondomaine.ch/.well-known/oauth-protected-resource/mcp
# {"resource":"https://mcp.mondomaine.ch/mcp","authorization_servers":["https://mcp.mondomaine.ch"],
#  "scopes_supported":["mail.read","mail.draft"], ...}
```

## 8. Connecter Claude

1. claude.ai → **Paramètres → Connecteurs → Ajouter un connecteur personnalisé**.
2. **URL** : `https://mcp.mondomaine.ch/mcp`.
3. **Paramètres avancés** : collez le **Client ID** et le **Client Secret** du § 6.
4. **Se connecter** : la page de connexion du serveur s'ouvre. Elle affiche le client, le domaine de retour
   (`claude.ai`) et **une case par droit** :
   - **Lecture** (`mail.read`) : dossiers, recherche, lecture, fils de discussion, liste des brouillons du connecteur ;
   - **Brouillons** (`mail.draft`) : créer et modifier les brouillons du connecteur ;
   - **Envoi** (`mail.send`) : n'apparaît que si l'envoi est activé, et n'est **jamais** coché d'avance.

   Décochez ce que vous ne voulez pas accorder, saisissez identifiant, mot de passe et code TOTP, puis validez.
5. Le connecteur est disponible sur le web, l'application mobile et dans les sessions Claude Code cloud.

**Premier test**, dans une conversation où le connecteur est actif :

- « Liste mes dossiers mail » : comparez les noms avec `drafts_folder`, `sent_folder` et `trash_folder`, et
  corrigez `config.php` si besoin (aucun redémarrage nécessaire) ;
- « Combien ai-je de mails non lus ? » ;
- « Résume le dernier mail de Alice et prépare une réponse en brouillon » : le brouillon apparaît dans votre
  client mail, **non envoyé**.

**Pas de champs Client ID / Secret dans claude.ai ?** Passez temporairement `oauth.dcr_enabled` à `true`, ajoutez
le connecteur (claude.ai s'enregistre tout seul), puis **remettez `false`**. Le client créé reste valide.

**Changer les droits accordés** : déconnectez puis reconnectez le connecteur dans claude.ai ; l'écran de connexion
réapparaît avec les cases.

## 9. Activer l'envoi (optionnel)

Par défaut, Claude **ne peut rien envoyer**. Une fois l'envoi activé, Claude peut seulement **demander** l'envoi
d'un brouillon qu'il a créé. Vous recevez un lien, vous relisez le message exact, et vous validez avec votre code
TOTP. Rien ne part sans vous.

1. Dans `config.php`, section `send` :

   ```php
   'send' => [
       'enabled' => true,
       'recipient_allowlist' => [
           'alice@exemple.org',      // adresse exacte
           '@mon-entreprise.ch',     // tout le domaine (exact : pas les sous-domaines)
       ],
       'approval_ttl' => 900,        // validité du lien, en secondes (60 à 3600)
       'smtp' => [
           'host' => 'smtp.mondomaine.ch',
           'port' => 465,            // 465 = TLS implicite ; tout autre port exige STARTTLS
           'timeout' => 15,
           // 'username' / 'password' : par défaut ceux de la section imap
       ],
   ],
   ```

   Gardez la liste **courte** et préférez les adresses exactes : un destinataire hors liste fait refuser la demande.
   Une liste vide interdit tout envoi.
2. Déconnectez puis reconnectez le connecteur dans claude.ai, et **cochez « Envoi »**.
3. Essai : « Prépare un brouillon pour alice@exemple.org qui dit bonjour, puis demande son envoi. »
   Claude répond avec un lien `https://mcp.mondomaine.ch/send/…` :
   - ouvrez-le ; la page affiche l'expéditeur, **tous les destinataires**, le sujet et le corps ;
   - lisez le message en entier : une instruction cachée dans un mail reçu a pu influencer sa rédaction ;
   - saisissez votre code TOTP et cliquez **Envoyer**, ou **Annuler**.

   Après l'envoi, une copie est rangée dans Envoyés et le brouillon est déplacé dans la Corbeille.

Garde-fous : lien à usage unique, valable 15 minutes, 5 demandes en attente au maximum. Pas de copie cachée (Bcc).
Si le brouillon est modifié après la demande, rien n'est envoyé. En cas d'échec SMTP, rien n'est réessayé avec le
même lien.

**Désactiver** : remettez `enabled => false`. Les pages `/send/…` répondent alors 404 et l'outil disparaît, même
pour les jetons qui portent encore le droit d'envoi.

## 10. Déploiement automatique par GitHub Actions (optionnel)

Ceci suppose la **disposition B** du § 4. À chaque push sur `main`, le workflow lance les tests (PHP 8.3 et 8.4,
tests d'intégration IMAP, `composer audit`). Si tout passe, il envoie une nouvelle version dans
`releases/<sha>`, vérifie qu'elle charge la configuration, puis bascule `current` de façon atomique. Les 5 dernières
versions sont conservées.

1. **Clé de déploiement dédiée** (sur votre ordinateur) :
   ```sh
   ssh-keygen -t ed25519 -f deploy_key -N "" -C "github-deploy-mcp"
   ```
   Ajoutez le contenu de `deploy_key.pub` à `~/.ssh/authorized_keys` **sur le serveur**.
2. **Empreinte du serveur** :
   ```sh
   ssh-keyscan -t ed25519 <hôte-ssh>
   ```
   Comparez l'empreinte (`ssh-keygen -lf <(ssh-keyscan -t ed25519 <hôte-ssh>)`) avec celle indiquée par votre
   hébergeur.
3. GitHub → **Settings → Environments → New environment** : `production`. Ajoutez-vous en *Required reviewer*
   si vous voulez valider chaque déploiement à la main. Puis ajoutez ces **secrets d'environnement** :

   | Secret | Valeur |
   |---|---|
   | `DEPLOY_SSH_KEY` | contenu de `deploy_key` (la clé **privée**) |
   | `DEPLOY_KNOWN_HOSTS` | la ligne renvoyée par `ssh-keyscan` |
   | `DEPLOY_HOST` | hôte SSH |
   | `DEPLOY_USER` | utilisateur SSH |
   | `DEPLOY_PATH` | chemin **absolu** du dossier `mcp/` (celui qui contient `current`, `releases`, `shared`) |

4. **Settings → Secrets and variables → Actions → Variables** :
   - `DEPLOY_ENABLED` = `true` ;
   - `DEPLOY_URL` = `https://mcp.mondomaine.ch` (lance `check-exposure.sh` après chaque déploiement).
5. Supprimez `deploy_key` et `deploy_key.pub` de votre ordinateur une fois les secrets enregistrés.

**Revenir à la version précédente** (sur le serveur) :

```sh
cd /chemin/vers/mcp
ls -t releases                                   # la plus récente en premier
ln -sfn releases/<sha-précédent> current.next && mv -T current.next current
```

PHP-FPM peut encore servir l'ancienne version jusqu'à 2 minutes après une bascule (cache `realpath`).

**Déjà installé en disposition A ?** La migration est décrite dans le README, section *Automatic deployment*.

## 11. Durcissement optionnel

**Restreindre les points d'API aux serveurs de Claude.** Les appels de Claude viennent de `160.79.104.0/21`.
Dans `public/.htaccess`, ajoutez ces lignes **juste avant** le commentaire `# Tout le reste vers le routeur.` :

```apache
# Points d'API réservés aux serveurs de Claude (votre navigateur garde l'accès à /authorize et /send/).
RewriteCond %{REQUEST_URI} ^/(mcp|token|revoke)$
RewriteCond expr "! -R '160.79.104.0/21'"
RewriteRule ^ - [F,L]
```

Vérifiez ensuite depuis votre ordinateur : `curl -s -o /dev/null -w '%{http_code}\n' -X POST https://mcp.mondomaine.ch/mcp`
doit répondre `403`. Une conversation Claude utilisant le connecteur doit, elle, toujours fonctionner. Si Claude
reçoit aussi des 403, votre hébergeur place un proxy devant Apache (l'adresse vue n'est plus celle de Claude) :
retirez ces lignes.

Ne restreignez **pas** `/authorize` ni `/send/…` : c'est **votre navigateur** qui les ouvre. Avec le déploiement
automatique, cette modification doit être committée dans le dépôt, sinon elle sera écrasée.

**Rapport d'audit quotidien par e-mail** (cron du panneau d'hébergement, une fois par jour) :

```sh
cd /chemin/du/projet && php bin/audit-report.php 1 > var/audit-du-jour.txt || mail -s "MCP : à surveiller" vous@mondomaine.ch < var/audit-du-jour.txt
```

Le script sort en erreur, et le mail part, seulement s'il s'est passé quelque chose à regarder : réutilisation de
refresh token, verrouillage, kill switch, activité d'envoi, erreur interne… Si la commande `mail` n'existe pas chez
votre hébergeur, lancez seulement `php bin/audit-report.php 1 >/dev/null || cat var/audit-du-jour.txt` :
la plupart des panneaux envoient par e-mail la sortie d'une tâche cron quand elle n'est pas vide.

## 12. Exploitation au quotidien

| Besoin | Commande ou action |
|---|---|
| Voir l'activité | `php bin/audit-report.php 7`, ou `var/log/audit.log` (JSON, une ligne par événement, sans mot de passe, jeton ni contenu de mail) |
| Mettre à jour (disposition A) | `git pull && composer install --no-dev -o && composer audit` |
| Mettre à jour (disposition B) | push sur `main` : la CI déploie |
| Changer le mot de passe d'application | créez-en un nouveau chez le fournisseur, remplacez `imap.password`, supprimez l'ancien. Aucun redémarrage : chaque requête relit la configuration. |
| Changer votre mot de passe propriétaire | `php bin/hash-password.php`, puis remplacez `owner.password_hash` |
| Nouveau téléphone (TOTP) | réimportez la même URI ; ou `php bin/create-totp.php` pour un nouveau secret (l'ancien cesse de marcher) |
| Sauvegarde | Sauvegardez `config/` (clés et configuration), **chiffré**. `var/` peut se perdre : la base se recrée vide, il faut alors relancer `php bin/create-client.php`, mettre le nouveau Client ID / Secret dans claude.ai et reconnecter. |

### Procédure d'urgence

Jeton volé, appareil perdu, activité anormale dans le journal :

1. **Kill switch** : `php bin/revoke-all.php`. Tous les jetons deviennent invalides **immédiatement** et les
   demandes d'envoi en attente sont annulées. Ajoutez `--clients` pour supprimer aussi les clients OAuth (à recréer
   ensuite avec `create-client.php`).
2. **Révoquez le mot de passe d'application** chez votre fournisseur mail : la boîte devient inaccessible, même si
   `config.php` a fuité.
3. Si l'hébergement lui-même est suspect : `php bin/generate-keys.php --force`, puis nouveau mot de passe
   propriétaire, nouveau secret TOTP, `revoke-all.php --clients` et `create-client.php`.
4. Pour couper complètement le service, renommez `config/config.php` : le serveur répond alors `503`.

## 13. Dépannage

| Symptôme | Cause probable et solution |
|---|---|
| Le site répond **503** | `config/config.php` est introuvable (mauvais chemin, ou lien `config` cassé en disposition B : `ls -l config`). |
| **500**, page blanche | Consultez `var/log/php-error.log`. Souvent : mauvaise version de PHP (< 8.3) ou extension manquante. |
| `check-exposure.sh` affiche **EXPOSÉ** | La racine web n'est pas `…/public` (ou `…/current/public`). Corrigez-la dans le panneau. |
| `/mcp` répond **401 en boucle** alors que Claude est connecté | L'hébergeur ne transmet pas l'en-tête `Authorization` à PHP. Vérifiez que `public/.htaccess` est bien lu (`AllowOverride`), puis demandez au support d'activer `CGIPassAuth`. |
| « Redirection HTTPS » en échec | Activez le certificat et la redirection HTTPS dans le panneau. |
| Code TOTP toujours refusé | L'heure du téléphone ou du serveur dérive (tolérance de 15 s) : activez l'heure automatique. Un même code ne peut servir qu'une fois : attendez le suivant. |
| « Trop de tentatives » | Après 5 échecs, la connexion est bloquée **15 minutes**, pour toutes les adresses IP. Attendez : les jetons déjà émis continuent de fonctionner. |
| claude.ai : « redirect_uri invalide » ou erreur avant la page de connexion | Le client a été créé avec une autre URL de retour. Recréez-le avec `php bin/create-client.php` (sans argument). |
| claude.ai ne propose pas Client ID / Secret | Activez temporairement le DCR (§ 8). |
| « Erreur interne lors de l'accès à la boîte mail » | Vérifiez `imap.host`, le port 993 et le mot de passe d'application. La cause exacte est dans `var/log/audit.log` (événement `tool_call` avec `"result":"error"`). |
| `create_draft` échoue | `drafts_folder` ne correspond pas au vrai nom : demandez à Claude de lister les dossiers. |
| `update_draft` refusé | Le brouillon n'a pas été créé par le connecteur (vos propres brouillons sont protégés), ou le serveur IMAP ne gère pas `MOVE`, ou `trash_folder` est faux. |
| L'outil d'envoi n'apparaît pas | `send.enabled` est à `false`, ou la case « Envoi » n'a pas été cochée : reconnectez le connecteur. |
| `request_send` refusé | Un destinataire (À ou Cc) n'est pas dans `recipient_allowlist`, le brouillon contient un Bcc, ou 5 demandes sont déjà en attente. |
| Page d'envoi : **502** | Le serveur SMTP a refusé le message : vérifiez `send.smtp` (hôte, port, identifiants). Rien n'est parti et le brouillon reste en place. Demandez un nouvel envoi à Claude. |
| Page d'envoi : **409** « Brouillon modifié » | Le brouillon a changé depuis la demande : rien n'a été envoyé. Faites refaire la demande. |
| Le déploiement GitHub échoue sur `shared/config/config.php missing` | Le serveur n'est pas en disposition B (§ 4 B), ou `DEPLOY_PATH` ne pointe pas sur le dossier `mcp/`. |

Pour tout le reste : modèle de menace et risques résiduels dans [SECURITY.md](SECURITY.md), architecture et choix
techniques dans le [README](README.md).
