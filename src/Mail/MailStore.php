<?php

declare(strict_types=1);

namespace MailMcp\Mail;

/**
 * Accès bas niveau à la boîte. Volontairement SANS suppression, EXPUNGE ni modification
 * de drapeaux. Le seul déplacement possible passe par MOVE (atomique et réversible) ;
 * Tools ne l'utilise que pour mettre à la Corbeille un brouillon signé par ce connecteur.
 * Les entrées sont déjà validées par Tools.
 *
 * Résumé : array{uid:int,date:?string,from:string,to:list<string>,subject:string,snippet:string,
 *   flags:list<string>,message_id:?string,mcp_tag:?string}
 */
interface MailStore
{
    /** @return list<string> */
    public function listFolders(): array;

    /** @return array{messages:int,unseen:int} */
    public function status(string $folder): array;

    /**
     * Plus récents d'abord. Critères (tous facultatifs) : text, from, to, subject (string),
     * since, before (DateTimeImmutable), unseen, has_attachment (bool),
     * header (array{0:string,1:string}), max_uid (int, pagination).
     *
     * @return list<array> résumés
     */
    public function search(string $folder, array $criteria, int $limit): array;

    /**
     * Résumé + cc, references, in_reply_to, text, html, attachments:list<array{name:string,type:string,size:?int}>.
     */
    public function getMessage(string $folder, int $uid): ?array;

    /** Message brut (en-têtes + corps), pour vérifier et envoyer un brouillon validé. */
    public function rawMessage(string $folder, int $uid): ?string;

    /** APPEND. Retourne l'UID si le serveur le fournit (UIDPLUS). */
    public function appendMessage(string $folder, string $rawMessage, array $flags): ?int;

    /** MOVE uniquement (RFC 6851) : lève une exception si le serveur ne le gère pas. */
    public function moveMessage(string $folder, int $uid, string $target): void;
}
