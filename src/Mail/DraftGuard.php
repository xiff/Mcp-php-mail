<?php

declare(strict_types=1);

namespace MailMcp\Mail;

/**
 * Marque les brouillons créés par ce connecteur : en-tête X-MCP-Draft = HMAC(Message-ID).
 * Seuls les brouillons portant une signature valide peuvent être modifiés ou soumis à l'envoi :
 * les brouillons écrits par l'utilisateur ailleurs restent intouchables, et un mail entrant
 * ne peut pas forger la signature (clé secrète du serveur).
 */
final class DraftGuard
{
    public const HEADER = 'X-MCP-Draft';
    /** Préfixe fixe : permet SEARCH HEADER X-MCP-Draft "v1." (une valeur vide est refusée par IMAP). */
    public const PREFIX = 'v1.';

    private readonly string $key;

    public function __construct(#[\SensitiveParameter] string $secret)
    {
        $this->key = hash('sha256', 'mcp-draft-v1:' . $secret, true);
    }

    public function sign(string $messageId): string
    {
        return self::PREFIX . hash_hmac('sha256', 'draft:' . self::bare($messageId), $this->key);
    }

    public function isOwn(?string $messageId, ?string $tag): bool
    {
        return $messageId !== null && $tag !== null && self::bare($messageId) !== ''
            && hash_equals($this->sign($messageId), trim($tag));
    }

    public static function bare(string $messageId): string
    {
        return trim($messageId, " <>\t");
    }
}
