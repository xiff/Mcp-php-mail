<?php

// Copiez ce fichier en config/config.php (chmod 600). Ne le committez JAMAIS.
// Les valeurs marquées « bin/… » sont produites par les scripts CLI.

return [
    // URL publique (sans slash final). La ressource MCP est {base_url}/mcp.
    'base_url' => 'https://mcp.mondomaine.ch',

    // Dossiers privés, frères de public/ (permissions 700).
    'var_dir' => dirname(__DIR__) . '/var',
    'keys_dir' => __DIR__ . '/keys',          // bin/generate-keys.php

    'owner' => [
        'username' => 'owner',
        'password_hash' => '',                // bin/hash-password.php (Argon2id)
        'totp_secret' => '',                  // bin/create-totp.php
    ],

    'oauth' => [
        'encryption_key' => '',               // bin/generate-keys.php (clé defuse)
        // Origines autorisées sur l'endpoint MCP (en-tête Origin, si présent).
        'allowed_origins' => ['https://claude.ai'],
        // Enregistrement dynamique (RFC 7591) : désactivé par défaut.
        'dcr_enabled' => false,
        'dcr_max_clients' => 2,
        // Liste blanche EXACTE des redirect_uri acceptées par le DCR.
        'dcr_redirect_uris' => ['https://claude.ai/api/mcp/auth_callback'],
    ],

    'imap' => [
        'host' => 'imap.example.com',          // serveur IMAP de votre fournisseur (TLS 993)
        'port' => 993,
        'username' => 'moi@mondomaine.ch',
        'password' => '',                     // MOT DE PASSE D'APPLICATION dédié
        'timeout' => 10,
        'drafts_folder' => 'Drafts',
        'sent_folder' => 'Sent',              // get_thread y cherche vos réponses ; copie des envois validés
        'trash_folder' => 'Trash',            // update_draft y DÉPLACE l'ancienne version (jamais supprimée)
        'from_name' => '',
    ],

    // Envoi (outil request_send + page /send/… validée par TOTP). DÉSACTIVÉ par défaut.
    // Claude ne peut jamais envoyer seul : il demande, vous relisez et validez avec votre code TOTP.
    'send' => [
        'enabled' => false,
        // Destinataires autorisés : adresse exacte ou '@domaine.tld' (domaine exact, sans sous-domaines).
        // Liste vide = aucun envoi possible, même activé.
        'recipient_allowlist' => [],
        'approval_ttl' => 900,                // validité du lien de validation, en secondes (60 à 3600)
        'smtp' => [
            'host' => 'smtp.example.com',      // SMTP de votre fournisseur
            'port' => 465,                     // 465 = TLS implicite ; autre port = STARTTLS obligatoire
            'timeout' => 15,
            // 'username' / 'password' : par défaut ceux de la section imap.
        ],
    ],
];
