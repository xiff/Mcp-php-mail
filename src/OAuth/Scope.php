<?php

declare(strict_types=1);

namespace MailMcp\OAuth;

use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Entities\Traits\EntityTrait;
use League\OAuth2\Server\Entities\Traits\ScopeTrait;

final class Scope implements ScopeEntityInterface
{
    use EntityTrait;
    use ScopeTrait;

    public const READ = 'mail.read';
    public const DRAFT = 'mail.draft';
    /** Demander un envoi : rien ne part sans validation humaine (TOTP) sur le serveur. */
    public const SEND = 'mail.send';
    /** Droit unique de la v1, accepté pour les jetons existants : vaut READ + DRAFT. */
    public const LEGACY = 'mail';

    public const DESCRIPTIONS = [
        self::READ => 'Lire vos dossiers et messages',
        self::DRAFT => 'Créer et modifier les brouillons créés par ce connecteur',
        self::SEND => 'Demander l\'envoi d\'un brouillon (chaque envoi exige votre validation avec code TOTP)',
    ];

    public function __construct(string $id)
    {
        $this->setIdentifier($id);
    }

    /**
     * Normalise une liste de droits : développe LEGACY, retire l'inconnu et les doublons.
     *
     * @param list<string> $ids
     * @return list<string>
     */
    public static function normalize(array $ids, bool $sendEnabled): array
    {
        $out = [];
        foreach ($ids as $id) {
            array_push($out, ...($id === self::LEGACY ? [self::READ, self::DRAFT] : [$id]));
        }
        $known = $sendEnabled ? [self::READ, self::DRAFT, self::SEND] : [self::READ, self::DRAFT];

        return array_values(array_intersect($known, $out));
    }
}
