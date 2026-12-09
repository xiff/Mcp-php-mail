<?php

declare(strict_types=1);

namespace MailMcp\Mail;

/** Envoi d'un message déjà validé par l'humain. Appelé uniquement depuis la page /send. */
interface Sender
{
    /** @param list<string> $recipients */
    public function send(string $rawMessage, string $from, array $recipients): void;
}
