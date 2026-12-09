<?php

declare(strict_types=1);

namespace MailMcp\Tests;

use MailMcp\AuditLog;
use MailMcp\Mail\DraftGuard;
use MailMcp\Mail\MailStore;
use MailMcp\Mcp\ToolError;
use MailMcp\Mcp\Tools;
use Mcp\Schema\Result\CallToolResult;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ToolsTest extends TestCase
{
    private FakeMailStore $store;
    private Tools $tools;
    private DraftGuard $guard;
    private string $logFile;
    private array $sendRequests = [];

    protected function setUp(): void
    {
        $this->store = new FakeMailStore();
        $this->logFile = sys_get_temp_dir() . '/mailmcp-tools-' . bin2hex(random_bytes(4)) . '.log';
        $this->guard = new DraftGuard('test-secret');
        $this->tools = $this->makeTools(true);
    }

    private function makeTools(bool $send): Tools
    {
        return new Tools($this->store, new AuditLog($this->logFile), $this->guard, [
            'from_address' => 'moi@example.ch', 'from_name' => 'Moi', 'drafts_folder' => 'Drafts', 'sent_folder' => 'Sent',
            'trash_folder' => 'Trash', 'send_enabled' => $send, 'recipient_allowlist' => ['bob@example.org', '@partner.example'],
        ], $send ? function (string $folder, int $uid, string $hash, array $recipients) {
            $this->sendRequests[] = compact('folder', 'uid', 'hash', 'recipients');

            return ['url' => 'https://mcp.test/send/xyz', 'expires_at' => '2026-12-09T12:00:00+00:00'];
        } : null);
    }

    private function draft(array $to = ['bob@example.org'], string $subject = 'Sujet', string $body = 'Corps du brouillon'): int
    {
        return $this->tools->createDraft(['to' => $to, 'subject' => $subject, 'body_text' => $body])['uid'];
    }

    public function testMailStoreHasNoDeleteFlagOrExpungeMethods(): void
    {
        $methods = array_map(fn ($m) => $m->getName(), (new \ReflectionClass(MailStore::class))->getMethods());
        $this->assertSame(['listFolders', 'status', 'search', 'getMessage', 'rawMessage', 'appendMessage', 'moveMessage'], $methods);
    }

    // ------------------------------------------------------------ recherche

    public function testSearchPassesCriteriaAndWrapsUntrustedContent(): void
    {
        $r = $this->tools->searchMessages(['folder' => 'INBOX', 'query' => 'facture', 'from' => 'alice', 'to' => 'moi', 'subject' => 'Bon',
            'since' => '2026-01-31', 'before' => '2026-12-01', 'unseen_only' => true, 'has_attachment' => true, 'limit' => 50, 'cursor' => 44]);
        [, $folder, $c, $limit] = $this->store->calls[0];
        $this->assertSame(['INBOX', 50], [$folder, $limit]);
        $this->assertSame(['facture', 'alice', 'moi', 'Bon', true, true, 43],
            [$c['text'], $c['from'], $c['to'], $c['subject'], $c['unseen'], $c['has_attachment'], $c['max_uid']]);
        $this->assertSame('2026-12-01', $c['before']->format('Y-m-d'));
        $this->assertSame(Tools::UNTRUSTED_NOTICE, $r['notice']);
        $msg = $r['messages'][0];
        $this->assertSame(['INBOX', 43], [$msg['folder'], $msg['uid']]);
        $this->assertArrayHasKey('subject', $msg['untrusted_content']);
        $this->assertArrayNotHasKey('subject', $msg);
        $this->assertNull($r['next_cursor']);
    }

    public function testSearchSnippetIsCappedAndPaginationCursor(): void
    {
        $r = $this->tools->searchMessages(['folder' => 'INBOX', 'limit' => 2]);
        $this->assertSame([44, 43], array_column($r['messages'], 'uid'));
        $this->assertSame(43, $r['next_cursor']);
        $r2 = $this->tools->searchMessages(['folder' => 'INBOX', 'limit' => 2, 'cursor' => 43]);
        $this->assertSame([42], array_column($r2['messages'], 'uid'));
        $this->assertLessThanOrEqual(200, mb_strlen($r2['messages'][0]['untrusted_content']['snippet']));
        $this->assertSame([], $this->tools->searchMessages(['folder' => 'INBOX', 'cursor' => 1])['messages']);
    }

    public function testSearchAcrossFoldersMergesByDate(): void
    {
        $r = $this->tools->searchMessages(['folders' => ['INBOX', 'Sent'], 'limit' => 3]);
        $this->assertSame([['INBOX', 44], ['INBOX', 43], ['Sent', 5]], array_map(fn ($m) => [$m['folder'], $m['uid']], $r['messages']));
        $this->assertNull($r['next_cursor']);
    }

    public static function badSearch(): array
    {
        return [
            'dossier inconnu' => [['folder' => 'Inbox']],
            'dossier injection' => [['folder' => "INBOX\r\nA1 DELETE INBOX"]],
            'ni folder ni folders' => [[]],
            'folder et folders' => [['folder' => 'INBOX', 'folders' => ['Sent']]],
            'folders vide' => [['folders' => []]],
            'folders trop' => [['folders' => array_fill(0, 11, 'INBOX')]],
            'folders inconnu' => [['folders' => ['INBOX', 'Nope']]],
            'cursor multi' => [['folders' => ['INBOX'], 'cursor' => 5]],
            'cursor 0' => [['folder' => 'INBOX', 'cursor' => 0]],
            'limit 0' => [['folder' => 'INBOX', 'limit' => 0]],
            'limit 51' => [['folder' => 'INBOX', 'limit' => 51]],
            'limit chaîne' => [['folder' => 'INBOX', 'limit' => '10']],
            'date invalide' => [['folder' => 'INBOX', 'since' => '2026-02-30']],
            'date format' => [['folder' => 'INBOX', 'before' => '30.01.2026']],
            'since après before' => [['folder' => 'INBOX', 'since' => '2026-05-01', 'before' => '2026-04-01']],
            'query CRLF' => [['folder' => 'INBOX', 'query' => "a\r\nA2 LOGOUT"]],
            'subject trop long' => [['folder' => 'INBOX', 'subject' => str_repeat('a', 201)]],
            'to tableau' => [['folder' => 'INBOX', 'to' => ['x']]],
            'unseen chaîne' => [['folder' => 'INBOX', 'unseen_only' => 'yes']],
            'has_attachment int' => [['folder' => 'INBOX', 'has_attachment' => 1]],
        ];
    }

    #[DataProvider('badSearch')]
    public function testSearchRejectsBadInput(array $args): void
    {
        $this->expectException(ToolError::class);
        $this->tools->searchMessages($args);
    }

    public function testMailboxStatus(): void
    {
        $all = $this->tools->mailboxStatus([]);
        $this->assertCount(5, $all['folders']);
        $this->assertSame(['folder' => 'INBOX', 'messages' => 3, 'unseen' => 2], $all['folders'][0]);
        $this->assertSame([['folder' => 'Sent', 'messages' => 1, 'unseen' => 1]], $this->tools->mailboxStatus(['folder' => 'Sent'])['folders']);
        $this->expectException(ToolError::class);
        $this->tools->mailboxStatus(['folder' => 'Nope']);
    }

    // ------------------------------------------------------------ lecture

    public function testGetMessageConvertsHtmlTruncatesAndHidesAttachments(): void
    {
        $r = $this->tools->getMessage(['folder' => 'INBOX', 'uid' => 42]);
        $body = $r['untrusted_content']['body_text'];
        $this->assertStringStartsWith('Salut toi', $body);
        $this->assertStringNotContainsString('alert', $body);
        $this->assertStringNotContainsString('track.example', $body);
        $this->assertStringNotContainsString('<', $body);
        $this->assertTrue($r['truncated']);
        $this->assertLessThanOrEqual(50_000, strlen($body));
        $this->assertSame([['name' => 'facture.pdf', 'type' => 'application/pdf', 'size' => 12345]], $r['untrusted_content']['attachments']);
    }

    public static function badGet(): array
    {
        return [[['folder' => 'INBOX', 'uid' => 0]], [['folder' => 'INBOX', 'uid' => -3]], [['folder' => 'INBOX', 'uid' => '42']],
            [['folder' => 'INBOX', 'uid' => 1.5]], [['folder' => 'INBOX', 'uid' => 4294967296]], [['folder' => 'Nope', 'uid' => 42]],
            [['folder' => 'INBOX', 'uid' => 99]]];
    }

    #[DataProvider('badGet')]
    public function testGetMessageAndThreadRejectBadInput(array $args): void
    {
        foreach (['getMessage', 'getThread'] as $method) {
            try {
                $this->tools->{$method}($args);
                $this->fail("$method accepted " . json_encode($args));
            } catch (ToolError) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testGetThreadFollowsReferencesAcrossInboxAndSent(): void
    {
        $r = $this->tools->getThread(['folder' => 'INBOX', 'uid' => 43]);
        $this->assertSame([['INBOX', 42], ['Sent', 5], ['INBOX', 43]], array_map(fn ($m) => [$m['folder'], $m['uid']], $r['messages']));
        $this->assertSame('Ma réponse', $r['messages'][1]['untrusted_content']['snippet']);
        $this->assertSame(Tools::UNTRUSTED_NOTICE, $r['notice']);
        // Un message sans références reste seul.
        $this->assertSame([44], array_column($this->tools->getThread(['folder' => 'INBOX', 'uid' => 44])['messages'], 'uid'));
    }

    // ------------------------------------------------------------ brouillons

    public function testCreateDraftIsSignedAndHasReplyHeaders(): void
    {
        $r = $this->tools->createDraft(['to' => ['bob@example.org'], 'subject' => 'Re: Bonjour', 'body_text' => "Merci !\nÀ bientôt", 'in_reply_to_uid' => 42]);
        $this->assertSame('draft_saved', $r['status']);
        $raw = $this->store->raws['Drafts'][$r['uid']];
        $this->assertMatchesRegularExpression('/^In-Reply-To: <abc123@example.org>\r$/m', $raw);
        $this->assertMatchesRegularExpression('/^References: <old1@example.org> <abc123@example.org>\r$/m', $raw);
        $this->assertStringContainsString('From: Moi <moi@example.ch>', $raw);
        $m = $this->store->msgs['Drafts'][$r['uid']];
        $this->assertTrue($this->guard->isOwn($m['message_id'], $m['mcp_tag']));
        $this->assertStringEndsWith('@example.ch', $m['message_id']);
        $this->assertFalse((new DraftGuard('autre-secret'))->isOwn($m['message_id'], $m['mcp_tag']));
    }

    public function testListDraftsShowsOnlyOwnSignedDrafts(): void
    {
        $uid = $this->draft();
        $r = $this->tools->listDrafts();
        $this->assertSame([$uid], array_column($r['drafts'], 'uid'), 'ni le brouillon perso (7) ni la signature forgée (8)');
        $this->assertSame(['bob@example.org'], $r['drafts'][0]['to']);
    }

    public function testUpdateDraftReplacesAndMovesOldVersionToTrash(): void
    {
        $this->tools->createDraft(['to' => ['bob@example.org'], 'subject' => 'Re: Bonjour', 'body_text' => 'v1', 'in_reply_to_uid' => 42]);
        $uid = array_key_last($this->store->msgs['Drafts']);
        $r = $this->tools->updateDraft(['uid' => $uid, 'subject' => 'Re: Bonjour (corrigé)']);
        $this->assertSame('draft_updated', $r['status']);
        $this->assertArrayNotHasKey($uid, $this->store->msgs['Drafts']);
        $this->assertSame(['v1'], array_column($this->store->msgs['Trash'], 'text'));
        $new = $this->store->msgs['Drafts'][$r['uid']];
        $this->assertSame(['Re: Bonjour (corrigé)', 'v1', ['bob@example.org']], [$new['subject'], $new['text'], $new['to']]);
        $this->assertSame('<abc123@example.org>', $new['in_reply_to']);
        $this->assertTrue($this->guard->isOwn($new['message_id'], $new['mcp_tag']));
    }

    public function testUpdateDraftRefusesForeignDrafts(): void
    {
        foreach ([7, 8] as $uid) {
            try {
                $this->tools->updateDraft(['uid' => $uid, 'subject' => 'piraté']);
                $this->fail("brouillon $uid modifié");
            } catch (ToolError $e) {
                $this->assertStringContainsString('pas un brouillon créé par ce connecteur', $e->getMessage());
            }
        }
        $this->assertSame([], $this->store->msgs['Trash']);
        $this->expectException(ToolError::class);
        $this->tools->updateDraft(['uid' => $this->draft()]);
    }

    public function testUpdateDraftWithoutMoveDoesNothing(): void
    {
        $uid = $this->draft();
        $this->store->moveSupported = false;
        $r = $this->tools->run('update_draft', [], fn () => $this->tools->updateDraft(['uid' => $uid, 'body_text' => 'v2']));
        $this->assertTrue($r->isError);
        $this->assertCount(3, $this->store->msgs['Drafts'], 'rien ajouté');
    }

    public function testUpdateDraftAppendFailureKeepsOldVersionInTrash(): void
    {
        $uid = $this->draft();
        $this->store->failAppend = true;
        try {
            $this->tools->updateDraft(['uid' => $uid, 'body_text' => 'v2']);
            $this->fail('pas d\'erreur');
        } catch (ToolError $e) {
            $this->assertStringContainsString('Corbeille', $e->getMessage());
        }
        $this->assertCount(1, $this->store->msgs['Trash']);
    }

    public static function badDraft(): array
    {
        $ok = ['to' => ['bob@example.org'], 'subject' => 'S', 'body_text' => 'B'];

        return self::badDraftFields() + [
            'uid réponse invalide' => [['in_reply_to_uid' => 0] + $ok],
            'dossier réponse inconnu' => [['in_reply_to_uid' => 42, 'in_reply_to_folder' => 'X'] + $ok],
        ];
    }

    public static function badDraftFields(): array
    {
        $ok = ['to' => ['bob@example.org'], 'subject' => 'S', 'body_text' => 'B'];

        return [
            'to vide' => [['to' => []] + $ok],
            'to chaîne' => [['to' => 'bob@example.org'] + $ok],
            'adresse invalide' => [['to' => ['pas-une-adresse']] + $ok],
            'injection en-tête' => [['to' => ["bob@example.org\r\nBcc: x@evil.example"]] + $ok],
            'trop de destinataires' => [['to' => array_fill(0, 21, 'a@example.org')] + $ok],
            'sujet CRLF' => [['subject' => "S\r\nBcc: x@evil.example"] + $ok],
            'sujet trop long' => [['subject' => str_repeat('s', 256)] + $ok],
            'corps trop long' => [['body_text' => str_repeat('b', 100_001)] + $ok],
            'corps binaire' => [['body_text' => "a\x00b"] + $ok],
        ];
    }

    #[DataProvider('badDraft')]
    public function testCreateDraftRejectsBadInput(array $args): void
    {
        $this->expectException(ToolError::class);
        $this->tools->createDraft($args);
    }

    #[DataProvider('badDraftFields')]
    public function testUpdateDraftRejectsBadInput(array $args): void
    {
        $this->expectException(ToolError::class);
        $this->tools->updateDraft(['uid' => $this->draft()] + $args);
    }

    // ------------------------------------------------------------ demande d'envoi

    public function testRequestSendCreatesApprovalLinkOnly(): void
    {
        $uid = $this->draft(['bob@example.org', 'Eve@Partner.Example']);
        $r = $this->tools->requestSend(['uid' => $uid]);
        $this->assertSame('awaiting_human_approval', $r['status']);
        $this->assertStringContainsString('RIEN N\'A ÉTÉ ENVOYÉ', $r['note']);
        $this->assertSame([['folder' => 'Drafts', 'uid' => $uid, 'hash' => hash('sha256', $this->store->raws['Drafts'][$uid]),
            'recipients' => ['bob@example.org', 'eve@partner.example']]], $this->sendRequests);
    }

    public function testRequestSendRefusals(): void
    {
        foreach ([
            'hors liste' => fn () => $this->draft(['bob@example.org', 'mallory@evil.example']),
            'sous-domaine' => fn () => $this->draft(['x@evilpartner.example']),
            'brouillon perso' => fn () => 7,
            'signature forgée' => fn () => 8,
        ] as $case => $uid) {
            $r = $this->tools->run('request_send', [], fn () => $this->tools->requestSend(['uid' => $uid()]));
            $this->assertTrue($r->isError, $case);
        }
        $uid = $this->draft();
        $this->store->raws['Drafts'][$uid] = "Bcc: spy@evil.example\r\n" . $this->store->raws['Drafts'][$uid];
        $this->assertTrue($this->tools->run('request_send', [], fn () => $this->tools->requestSend(['uid' => $uid]))->isError, 'Bcc');
        $this->assertTrue($this->makeTools(false)->run('request_send', [], fn () => $this->makeTools(false)->requestSend(['uid' => $this->draft()]))->isError, 'désactivé');
        $this->assertSame([], $this->sendRequests);
    }

    public function testAllowlistMatching(): void
    {
        $list = ['bob@example.org', '@partner.example'];
        $this->assertTrue(Tools::allowed('BOB@example.org', $list));
        $this->assertTrue(Tools::allowed('a@partner.example', $list));
        $this->assertFalse(Tools::allowed('a@sub.evilpartner.example', $list));
        $this->assertFalse(Tools::allowed('bob@example.org.evil', $list));
        $this->assertFalse(Tools::allowed('x@y.z', []));
    }

    public function testRunReturnsGenericErrorsAndLogsWithoutBody(): void
    {
        $r = $this->tools->run('create_draft', ['to' => ['bob@example.org'], 'subject' => 'S', 'body_text' => 'CONTENU-PRIVE'],
            fn () => throw new \RuntimeException('imap password=hunter2 failed'));
        $this->assertInstanceOf(CallToolResult::class, $r);
        $this->assertTrue($r->isError);
        $this->assertSame('Erreur interne lors de l\'accès à la boîte mail.', $r->content[0]->text);
        $log = file_get_contents($this->logFile);
        $this->assertStringNotContainsString('CONTENU-PRIVE', $log);
        $this->assertStringContainsString('"tool":"create_draft"', $log);
    }
}
