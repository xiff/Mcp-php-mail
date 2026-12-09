<?php

declare(strict_types=1);

namespace MailMcp\Mail;

use Symfony\Component\Mailer\Envelope;
use Symfony\Component\Mailer\Transport\Smtp\EsmtpTransport;
use Symfony\Component\Mime\Address;
use Symfony\Component\Mime\RawMessage;

/**
 * SMTP avec TLS obligatoire et certificat vérifié : TLS implicite sur 465, STARTTLS exigé sinon.
 */
final class SmtpSender implements Sender
{
    public function __construct(private readonly array $cfg)
    {
    }

    public function send(string $rawMessage, string $from, array $recipients): void
    {
        $port = (int) ($this->cfg['port'] ?? 465);
        $transport = new EsmtpTransport($this->cfg['host'], $port, $port === 465);
        $transport->setRequireTls(true);
        $transport->setUsername($this->cfg['username']);
        $transport->setPassword($this->cfg['password']);
        $transport->getStream()->setTimeout((float) ($this->cfg['timeout'] ?? 15));
        try {
            $transport->send(new RawMessage($rawMessage),
                new Envelope(new Address($from), array_map(fn (string $r) => new Address($r), $recipients)));
        } finally {
            $transport->stop();
        }
    }
}
