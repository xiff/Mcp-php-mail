<?php

declare(strict_types=1);

namespace MailMcp\Mail;

use DirectoryTree\ImapEngine\BodyStructurePart;
use DirectoryTree\ImapEngine\Mailbox;
use DirectoryTree\ImapEngine\Message;

/**
 * Implémentation ImapEngine (PHP pur, sans ext-imap). TLS implicite (993) avec
 * vérification du certificat, timeout court, connexion paresseuse fermée par close().
 * Tous les accès au corps utilisent BODY.PEEK : la lecture ne pose jamais \Seen.
 */
final class ImapMailStore implements MailStore
{
    private const MAX_PART_BYTES = 2_000_000;

    private ?Mailbox $mailbox;

    /** $mailbox : injection réservée aux tests d'intégration (serveur local sans TLS). */
    public function __construct(private readonly array $cfg, ?Mailbox $mailbox = null)
    {
        $this->mailbox = $mailbox;
    }

    public function listFolders(): array
    {
        $out = [];
        foreach ($this->mailbox()->folders()->get() as $folder) {
            $out[] = $folder->path();
        }

        return $out;
    }

    public function status(string $folder): array
    {
        $s = $this->mailbox()->folders()->findOrFail($folder)->status();

        return ['messages' => (int) ($s['MESSAGES'] ?? 0), 'unseen' => (int) ($s['UNSEEN'] ?? 0)];
    }

    public function search(string $folder, array $c, int $limit): array
    {
        $q = $this->mailbox()->folders()->findOrFail($folder)->messages()
            ->leaveUnread()->withHeaders()->withFlags()->withBodyStructure();
        foreach (['text', 'from', 'to', 'subject', 'since', 'before'] as $k) {
            if (($c[$k] ?? null) !== null) {
                $q->{$k}($c[$k]);
            }
        }
        if ($c['unseen'] ?? false) {
            $q->unseen();
        }
        if ($c['has_attachment'] ?? false) {
            // shortcut: IMAP ne sait pas chercher « a une pièce jointe » ; multipart/mixed est l'approximation usuelle.
            $q->header('Content-Type', 'multipart/mixed');
        }
        if (isset($c['header'])) {
            $q->header($c['header'][0], $c['header'][1]);
        }
        if (isset($c['max_uid'])) {
            $q->uid(1, $c['max_uid']);
        }

        $out = [];
        foreach ($q->newest()->limit($limit)->get() as $m) {
            $out[] = $this->summary($m);
        }

        return $out;
    }

    public function getMessage(string $folder, int $uid): ?array
    {
        $m = $this->find($folder, $uid);
        if ($m === null) {
            return null;
        }
        $textPart = $this->textPart($m, false);
        $htmlPart = $this->textPart($m, true);
        $attachments = [];
        foreach ($m->bodyStructure()?->flatten() ?? [] as $p) {
            if ($p->isAttachment()) {
                $attachments[] = ['name' => (string) $p->filename(), 'type' => $p->contentType(), 'size' => $p->size()];
            }
        }

        return $this->summary($m, false) + [
            'cc' => array_map(fn ($a) => $a->email(), $m->cc()),
            'references' => $m->header('References')?->getRawValue(),
            'in_reply_to' => $m->header('In-Reply-To')?->getRawValue(),
            'text' => $textPart ? $this->fetchPart($m, $textPart) : null,
            'html' => $htmlPart ? $this->fetchPart($m, $htmlPart) : null,
            'attachments' => $attachments,
        ];
    }

    public function rawMessage(string $folder, int $uid): ?string
    {
        $m = $this->mailbox()->folders()->findOrFail($folder)->messages()
            ->leaveUnread()->withHeaders()->withBody()->find($uid);

        // shortcut: ImapEngine recolle en-têtes et corps (espaces de bord du corps retirés) ; sans effet sur nos brouillons.
        return $m instanceof Message ? (string) $m : null;
    }

    public function appendMessage(string $folder, string $rawMessage, array $flags): ?int
    {
        $uid = $this->mailbox()->folders()->findOrFail($folder)->messages()->append($rawMessage, $flags);

        return $uid > 0 ? $uid : null;
    }

    public function moveMessage(string $folder, int $uid, string $target): void
    {
        // MOVE seulement : le repli copie + \Deleted + EXPUNGE global effacerait d'autres messages.
        if (!in_array('MOVE', $this->mailbox()->capabilities(), true)) {
            throw new \RuntimeException('IMAP server lacks MOVE capability');
        }
        $m = $this->mailbox()->folders()->findOrFail($folder)->messages()->find($uid);
        if (!$m instanceof Message) {
            throw new \RuntimeException('Message not found');
        }
        $m->move($target);
    }

    public function close(): void
    {
        if ($this->mailbox?->connected()) {
            $this->mailbox->disconnect();
        }
        $this->mailbox = null;
    }

    public function __destruct()
    {
        try {
            $this->close();
        } catch (\Throwable) {
        }
    }

    private function find(string $folder, int $uid): ?Message
    {
        $m = $this->mailbox()->folders()->findOrFail($folder)->messages()
            ->leaveUnread()->withHeaders()->withFlags()->withBodyStructure()->find($uid);

        return $m instanceof Message ? $m : null;
    }

    private function summary(Message $m, bool $withSnippet = true): array
    {
        $snippet = '';
        if ($withSnippet) {
            $part = $this->textPart($m, false) ?? $this->textPart($m, true);
            $snippet = $part ? (string) $this->fetchPart($m, $part) : '';
            if ($part?->isHtml()) {
                $snippet = HtmlToText::convert($snippet);
            }
        }

        return [
            'uid' => $m->uid(),
            'date' => $m->date()?->toIso8601String(),
            'from' => (string) $m->from()?->email(),
            'to' => array_map(fn ($a) => $a->email(), $m->to()),
            'subject' => (string) $m->subject(),
            'snippet' => $snippet,
            'flags' => array_values(array_map('strval', $m->flags())),
            'message_id' => $m->messageId(),
            'mcp_tag' => $m->header(DraftGuard::HEADER)?->getRawValue(),
        ];
    }

    private function mailbox(): Mailbox
    {
        return $this->mailbox ??= new Mailbox([
            'host' => $this->cfg['host'],
            'port' => (int) ($this->cfg['port'] ?? 993),
            'encryption' => 'ssl',
            'validate_cert' => true,
            'timeout' => (int) ($this->cfg['timeout'] ?? 10),
            'username' => $this->cfg['username'],
            'password' => $this->cfg['password'],
            'debug' => false,
        ]);
    }

    private function textPart(Message $m, bool $html): ?BodyStructurePart
    {
        foreach ($m->bodyStructure()?->flatten() ?? [] as $p) {
            if (!$p->isAttachment() && ($html ? $p->isHtml() : $p->isText()) && ($p->size() ?? 0) <= self::MAX_PART_BYTES) {
                return $p;
            }
        }

        return null;
    }

    private function fetchPart(Message $m, BodyStructurePart $p): ?string
    {
        $raw = $m->bodyPart($p->partNumber(), true);
        if ($raw === null) {
            return null;
        }
        $raw = match (strtolower((string) $p->encoding())) {
            'base64' => (string) base64_decode($raw),
            'quoted-printable' => quoted_printable_decode($raw),
            default => $raw,
        };
        $charset = $p->charset() ?: 'UTF-8';
        if (strcasecmp($charset, 'UTF-8') !== 0) {
            try {
                $raw = (string) mb_convert_encoding($raw, 'UTF-8', $charset);
            } catch (\ValueError) {
                // jeu de caractères inconnu : on garde l'octet brut, nettoyé ci-dessous
            }
        }

        return mb_scrub($raw, 'UTF-8');
    }
}
