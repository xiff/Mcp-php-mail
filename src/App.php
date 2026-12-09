<?php

declare(strict_types=1);

namespace MailMcp;

use DateInterval;
use Defuse\Crypto\Crypto;
use Defuse\Crypto\Key;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Grant\RefreshTokenGrant;
use MailMcp\Mail\DraftGuard;
use MailMcp\Mail\ImapMailStore;
use MailMcp\Mail\Sender;
use MailMcp\Mail\SmtpSender;
use MailMcp\Mcp\ToolError;
use MailMcp\Mail\MailStore;
use MailMcp\Mcp\Tools;
use MailMcp\OAuth\OAuthStore;
use MailMcp\OAuth\Scope;
use MailMcp\OAuth\TokenValidator;
use MailMcp\OAuth\User;
use Mcp\Server\Server;
use Mcp\Server\Transport\Http\Middleware\DnsRebindingProtectionMiddleware;
use Mcp\Server\Transport\StreamableHttpTransport;
use Nyholm\Psr7\Factory\Psr17Factory;
use OTPHP\TOTP;
use PDO;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

final class App
{
    public const COOKIE = '__Host-mcp_auth';
    public const SEND_COOKIE = '__Secure-mcp_send';
    private const MAX_PENDING_SENDS = 5;
    private const PENDING_TTL = 600;

    public readonly PDO $pdo;
    public readonly AuditLog $log;
    public readonly OAuthStore $store;
    private readonly RateLimiter $limiter;
    private readonly Psr17Factory $http;
    private readonly string $base;
    private readonly string $resource;
    /** @var callable(): MailStore */
    private $mailFactory;
    /** @var callable(): Sender */
    private $senderFactory;
    private readonly bool $sendEnabled;
    private readonly DraftGuard $guard;

    public function __construct(private readonly array $cfg, ?callable $mailFactory = null, ?callable $senderFactory = null)
    {
        $this->sendEnabled = (bool) ($cfg['send']['enabled'] ?? false);
        $this->base = rtrim($cfg['base_url'], '/');
        $this->resource = $this->base . '/mcp';
        if (!is_dir($cfg['var_dir'] . '/log')) {
            mkdir($cfg['var_dir'] . '/log', 0700, true);
        }
        $this->pdo = Db::connect($cfg['var_dir'] . '/app.sqlite');
        $this->log = new AuditLog($cfg['var_dir'] . '/log/audit.log');
        $this->limiter = new RateLimiter($this->pdo);
        $this->store = new OAuthStore($this->pdo, $this->log, $this->base, $this->resource, $this->sendEnabled);
        $this->guard = new DraftGuard((string) $cfg['oauth']['encryption_key']);
        $this->http = new Psr17Factory();
        $this->mailFactory = $mailFactory ?? fn () => new ImapMailStore($cfg['imap']);
        $this->senderFactory = $senderFactory ?? fn () => new SmtpSender(($cfg['send']['smtp'] ?? []) + [
            'username' => $cfg['imap']['username'], 'password' => $cfg['imap']['password']]);
    }

    public function handle(ServerRequestInterface $req): ResponseInterface
    {
        try {
            $res = $this->route($req);
        } catch (\Throwable $e) {
            $this->log->log('internal_error', ['path' => $req->getUri()->getPath(),
                'error' => get_class($e) . ': ' . mb_substr($e->getMessage(), 0, 300) . ' @' . basename($e->getFile()) . ':' . $e->getLine()]);
            $res = $this->json(['error' => 'server_error'], 500);
        }

        return $res
            ->withHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
            ->withHeader('X-Content-Type-Options', 'nosniff')
            ->withHeader('Referrer-Policy', 'no-referrer')
            ->withHeader('X-Frame-Options', 'DENY')
            ->withHeader('Cache-Control', 'no-store')
            ->withHeader('Pragma', 'no-cache');
    }

    private function route(ServerRequestInterface $req): ResponseInterface
    {
        $path = $req->getUri()->getPath();
        $m = $req->getMethod();

        return match (true) {
            $path === '/mcp' => $this->mcp($req),
            $m === 'GET' && in_array($path, ['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp'], true)
                => $this->json($this->resourceMetadata()),
            $m === 'GET' && $path === '/.well-known/oauth-authorization-server' => $this->json($this->asMetadata()),
            $m === 'GET' && $path === '/authorize' => $this->authorizeGet($req),
            $m === 'POST' && $path === '/authorize' => $this->authorizePost($req),
            $m === 'POST' && $path === '/token' => $this->token($req),
            $m === 'POST' && $path === '/revoke' => $this->revoke($req),
            $m === 'POST' && $path === '/register' && ($this->cfg['oauth']['dcr_enabled'] ?? false) => $this->register($req),
            $this->sendEnabled && in_array($m, ['GET', 'POST'], true) && preg_match('#^/send/([0-9a-f]{48})$#', $path, $sm) === 1
                => $this->sendApproval($req, $sm[1]),
            default => $this->json(['error' => 'not_found'], 404),
        };
    }

    // ---------------------------------------------------------------- metadata

    public function resourceMetadata(): array
    {
        return [
            'resource' => $this->resource,
            'authorization_servers' => [$this->base],
            'scopes_supported' => $this->scopes(),
            'bearer_methods_supported' => ['header'],
            'resource_name' => 'Boîte mail (lecture + brouillons)',
        ];
    }

    public function asMetadata(): array
    {
        $dcr = (bool) ($this->cfg['oauth']['dcr_enabled'] ?? false);

        return array_filter([
            'issuer' => $this->base,
            'authorization_endpoint' => $this->base . '/authorize',
            'token_endpoint' => $this->base . '/token',
            'revocation_endpoint' => $this->base . '/revoke',
            'registration_endpoint' => $dcr ? $this->base . '/register' : null,
            'response_types_supported' => ['code'],
            'response_modes_supported' => ['query'],
            'grant_types_supported' => ['authorization_code', 'refresh_token'],
            'code_challenge_methods_supported' => ['S256'],
            'token_endpoint_auth_methods_supported' => $dcr ? ['client_secret_post', 'client_secret_basic', 'none'] : ['client_secret_post', 'client_secret_basic'],
            'revocation_endpoint_auth_methods_supported' => $dcr ? ['client_secret_post', 'client_secret_basic', 'none'] : ['client_secret_post', 'client_secret_basic'],
            'scopes_supported' => $this->scopes(),
        ]);
    }

    // ---------------------------------------------------------------- /authorize

    private function authorizeGet(ServerRequestInterface $req): ResponseInterface
    {
        $q = $req->getQueryParams();
        try {
            $authReq = $this->authServer()->validateAuthorizationRequest($req); // client + redirect_uri exacte
        } catch (OAuthServerException $e) {
            $this->log->log('authorize_rejected', ['client_id' => (string) ($q['client_id'] ?? ''), 'error' => $e->getErrorType()]);

            return $this->page('Requête refusée', '<p>Requête d\'autorisation invalide.</p>', 400);
        }
        $error = match (true) {
            ($q['response_type'] ?? '') !== 'code' => 'response_type',
            ($q['code_challenge_method'] ?? '') !== 'S256' || ($q['code_challenge'] ?? '') === '' => 'pkce_s256_required',
            !isset($q['redirect_uri']) => 'redirect_uri_required',
            ($q['resource'] ?? '') !== $this->resource => 'invalid_resource',
            default => null,
        };
        if ($error !== null) {
            $this->log->log('authorize_rejected', ['client_id' => $authReq->getClient()->getIdentifier(), 'error' => $error]);

            return $this->page('Requête refusée', '<p>Requête d\'autorisation invalide (' . $this->e($error) . ').</p>', 400);
        }

        $id = bin2hex(random_bytes(32));
        $csrf = bin2hex(random_bytes(32));
        $this->pdo->prepare('DELETE FROM pending_auth WHERE expires_at < ?')->execute([time()]);
        $this->pdo->prepare('INSERT INTO pending_auth (id_hash, csrf, query, expires_at) VALUES (?, ?, ?, ?)')
            ->execute([hash('sha256', $id), $csrf, $req->getUri()->getQuery(), time() + self::PENDING_TTL]);

        return $this->loginForm($authReq->getClient()->getName(), (string) $q['redirect_uri'], $csrf, $this->requested($authReq))
            ->withHeader('Set-Cookie', self::COOKIE . "=$id; Path=/; Max-Age=" . self::PENDING_TTL . '; Secure; HttpOnly; SameSite=Strict');
    }

    private function authorizePost(ServerRequestInterface $req): ResponseInterface
    {
        $p = (array) $req->getParsedBody();
        $ip = $this->ip($req);
        $keys = ["login:ip:$ip", 'login:global'];

        $cookie = (string) ($req->getCookieParams()[self::COOKIE] ?? '');
        $st = $this->pdo->prepare('SELECT * FROM pending_auth WHERE id_hash = ? AND expires_at >= ?');
        $st->execute([hash('sha256', $cookie), time()]);
        $pending = $st->fetch();
        if ($pending === false || !hash_equals($pending['csrf'], (string) ($p['csrf'] ?? ''))) {
            $this->log->log('authorize_csrf_failed', ['ip' => $ip]);

            return $this->page('Session expirée', '<p>Session expirée ou invalide. Recommencez depuis Claude.</p>', 400);
        }
        parse_str($pending['query'], $query);
        $authReq = $this->authServer()->validateAuthorizationRequest($req->withQueryParams($query));
        $redirectUri = (string) $query['redirect_uri'];
        $clientName = $authReq->getClient()->getName();
        $requested = $this->requested($authReq);

        if (($p['action'] ?? '') === 'deny') {
            $this->consumePending($pending['id_hash']);
            $this->log->log('authorize_denied', ['client_id' => $authReq->getClient()->getIdentifier(), 'ip' => $ip]);
            $authReq->setUser(new User($this->cfg['owner']['username']));
            $authReq->setAuthorizationApproved(false);

            return $this->leagueResponse(fn ($r) => $this->authServer()->completeAuthorizationRequest($authReq, $r));
        }

        if (($wait = $this->limiter->loginBlockedFor(...$keys)) !== null) {
            $this->log->log('login_throttled', ['ip' => $ip, 'wait' => $wait]);

            return $this->loginForm($clientName, $redirectUri, $pending['csrf'], $requested, "Trop de tentatives. Réessayez dans $wait s.", 429);
        }

        $pwOk = password_verify((string) ($p['password'] ?? ''), (string) $this->cfg['owner']['password_hash']);
        $totpOk = $this->verifyTotp((string) ($p['totp'] ?? ''));
        $userOk = hash_equals((string) $this->cfg['owner']['username'], (string) ($p['username'] ?? ''));
        if (!($pwOk && $totpOk && $userOk)) {
            $locked = $this->limiter->loginFailed(...$keys);
            $this->log->log('login_failed', ['ip' => $ip]);
            if ($locked !== []) {
                $this->log->log('login_locked', ['ip' => $ip, 'keys' => $locked]);
            }

            return $this->loginForm($clientName, $redirectUri, $pending['csrf'], $requested, 'Identifiants invalides.', 401);
        }
        // Droits accordés = cases cochées ∩ droits demandés.
        $granted = array_values(array_intersect($requested, array_filter((array) ($p['scopes'] ?? []), 'is_string')));
        if ($granted === []) {
            return $this->loginForm($clientName, $redirectUri, $pending['csrf'], $requested, 'Cochez au moins un droit.', 400);
        }

        $this->limiter->loginSucceeded(...$keys);
        $this->consumePending($pending['id_hash']); // usage unique (équivaut à régénérer la session)
        $this->log->log('login_success', ['ip' => $ip, 'client_id' => $authReq->getClient()->getIdentifier(), 'scopes' => $granted]);
        $authReq->setScopes(array_map(fn (string $id) => new Scope($id), $granted));
        $authReq->setUser(new User($this->cfg['owner']['username']));
        $authReq->setAuthorizationApproved(true);

        return $this->leagueResponse(fn ($r) => $this->authServer()->completeAuthorizationRequest($authReq, $r))
            ->withHeader('Set-Cookie', self::COOKIE . '=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict');
    }

    private function verifyTotp(string $code): bool
    {
        $secret = (string) $this->cfg['owner']['totp_secret'];
        if ($secret === '' || !preg_match('/^\d{6}$/', $code)) {
            return false;
        }
        $totp = TOTP::createFromSecret($secret);
        if (!$totp->verify($code, null, 15)) {
            return false;
        }
        // Anti-rejeu : un code déjà accepté ne repasse pas.
        $st = $this->pdo->prepare('SELECT v FROM kv WHERE k = ?');
        $st->execute(['totp_last']);
        [$lastCode, $lastAt] = explode(':', (string) ($st->fetchColumn() ?: ':0'));
        if (hash_equals($lastCode, $code) && time() - (int) $lastAt < 120) {
            return false;
        }
        $this->pdo->prepare('REPLACE INTO kv (k, v) VALUES (?, ?)')->execute(['totp_last', $code . ':' . time()]);

        return true;
    }

    private function consumePending(string $idHash): void
    {
        $this->pdo->prepare('DELETE FROM pending_auth WHERE id_hash = ?')->execute([$idHash]);
    }

    // ---------------------------------------------------------------- /token, /revoke, /register

    private function token(ServerRequestInterface $req): ResponseInterface
    {
        $ip = $this->ip($req);
        if (!$this->limiter->hit("token:$ip", 20, 60)) {
            $this->log->log('rate_limited', ['endpoint' => 'token', 'ip' => $ip]);

            return $this->json(['error' => 'slow_down'], 429);
        }
        $p = (array) $req->getParsedBody();
        $grant = (string) ($p['grant_type'] ?? '');
        // RFC 8707 : la ressource, obligatoire pour le code, doit être exactement la nôtre.
        if (($grant === 'authorization_code' && ($p['resource'] ?? null) !== $this->resource)
            || (isset($p['resource']) && $p['resource'] !== $this->resource)) {
            $this->log->log('token_error', ['grant' => $grant, 'error' => 'invalid_target', 'ip' => $ip]);

            return $this->json(['error' => 'invalid_target'], 400);
        }

        $res = $this->leagueResponse(fn ($r) => $this->authServer()->respondToAccessTokenRequest($req, $r), $grant);
        $this->log->log($res->getStatusCode() === 200 ? 'token_issued' : 'token_error',
            ['grant' => mb_substr($grant, 0, 40), 'status' => $res->getStatusCode(), 'ip' => $ip]);

        return $res;
    }

    private function revoke(ServerRequestInterface $req): ResponseInterface
    {
        $ip = $this->ip($req);
        if (!$this->limiter->hit("revoke:$ip", 20, 60)) {
            return $this->json(['error' => 'slow_down'], 429);
        }
        $p = (array) $req->getParsedBody();
        [$clientId, $secret] = $this->clientCredentials($req, $p);
        if ($clientId === '' || !$this->store->validateClient($clientId, $secret, 'refresh_token')) {
            return $this->json(['error' => 'invalid_client'], 401);
        }
        $token = (string) ($p['token'] ?? '');
        $family = null;
        if (substr_count($token, '.') === 2) {
            $claims = $this->validator()->validate($token);
            if ($claims !== null && $claims['client_id'] === $clientId) {
                $this->store->revokeAccessToken($claims['jti']);
                $family = $this->store->familyOfAccessToken($claims['jti']);
            }
        } elseif ($token !== '') {
            try {
                $data = json_decode(Crypto::decrypt($token, Key::loadFromAsciiSafeString($this->cfg['oauth']['encryption_key'])), true);
                if (($data['client_id'] ?? null) === $clientId) {
                    $family = $this->store->familyOfRefreshToken((string) $data['refresh_token_id']);
                }
            } catch (\Throwable) {
                // jeton inconnu : RFC 7009 impose quand même 200
            }
        }
        if ($family !== null) {
            $this->store->revokeFamily($family, 'rfc7009');
        }
        $this->log->log('token_revocation', ['client_id' => $clientId, 'matched' => $family !== null, 'ip' => $ip]);

        return $this->http->createResponse(200);
    }

    private function register(ServerRequestInterface $req): ResponseInterface
    {
        $ip = $this->ip($req);
        if (!$this->limiter->hit("register:$ip", 5, 3600)) {
            return $this->json(['error' => 'slow_down'], 429);
        }
        $d = json_decode((string) $req->getBody(), true);
        $uris = $d['redirect_uris'] ?? null;
        $allowed = $this->cfg['oauth']['dcr_redirect_uris'] ?? [];
        $method = $d['token_endpoint_auth_method'] ?? 'client_secret_basic';
        if (!is_array($uris) || $uris === [] || array_diff($uris, $allowed) !== [] || array_filter($uris, 'is_string') !== $uris) {
            $this->log->log('dcr_rejected', ['ip' => $ip, 'reason' => 'redirect_uri']);

            return $this->json(['error' => 'invalid_redirect_uri'], 400);
        }
        if (!in_array($method, ['none', 'client_secret_post', 'client_secret_basic'], true)) {
            return $this->json(['error' => 'invalid_client_metadata'], 400);
        }
        if ($this->store->countDynamicClients() >= (int) ($this->cfg['oauth']['dcr_max_clients'] ?? 2)) {
            $this->log->log('dcr_rejected', ['ip' => $ip, 'reason' => 'max_clients']);

            return $this->json(['error' => 'access_denied', 'error_description' => 'Client limit reached'], 403);
        }
        $name = mb_substr(preg_replace('/[\x00-\x1F\x7F]/', '', (string) ($d['client_name'] ?? 'Client dynamique')) ?? '', 0, 80);
        $c = $this->store->createClient($name, array_values($uris), $method !== 'none', true);

        return $this->json(array_filter([
            'client_id' => $c['id'],
            'client_secret' => $c['secret'],
            'client_id_issued_at' => time(),
            'client_secret_expires_at' => $c['secret'] ? 0 : null,
            'client_name' => $name,
            'redirect_uris' => array_values($uris),
            'grant_types' => ['authorization_code', 'refresh_token'],
            'response_types' => ['code'],
            'token_endpoint_auth_method' => $method,
        ], fn ($v) => $v !== null), 201);
    }

    // ---------------------------------------------------------------- /mcp

    private function mcp(ServerRequestInterface $req): ResponseInterface
    {
        $origins = $this->cfg['oauth']['allowed_origins'] ?? [];
        if ($req->hasHeader('Origin') && !in_array($req->getHeaderLine('Origin'), $origins, true)) {
            $this->log->log('mcp_origin_rejected', ['ip' => $this->ip($req)]);

            return $this->json(['error' => 'forbidden_origin'], 403);
        }

        $auth = $req->getHeaderLine('Authorization');
        $claims = preg_match('/^Bearer ([A-Za-z0-9\-_.]+)$/', $auth, $mm) ? $this->validator()->validate($mm[1]) : null;
        if ($claims === null) {
            $challenge = 'Bearer resource_metadata="' . $this->base . '/.well-known/oauth-protected-resource/mcp", scope="' . implode(' ', $this->scopes()) . '"'
                . ($auth !== '' ? ', error="invalid_token"' : '');
            if ($auth !== '') {
                $this->log->log('mcp_invalid_token', ['ip' => $this->ip($req)]);
            }

            return $this->json(['error' => 'unauthorized'], 401)->withHeader('WWW-Authenticate', $challenge);
        }
        if (!$this->limiter->hit('mcp:' . $claims['jti'], 120, 60)) {
            $this->log->log('rate_limited', ['endpoint' => 'mcp', 'jti' => $claims['jti']]);

            return $this->json(['error' => 'rate_limited'], 429)->withHeader('Retry-After', '60');
        }

        $mail = ($this->mailFactory)();
        try {
            $imap = $this->cfg['imap'];
            $tools = new Tools($mail, $this->log, $this->guard, [
                'from_address' => $imap['username'],
                'from_name' => (string) ($imap['from_name'] ?? ''),
                'drafts_folder' => $imap['drafts_folder'] ?? 'Drafts',
                'sent_folder' => $imap['sent_folder'] ?? 'Sent',
                'trash_folder' => $imap['trash_folder'] ?? 'Trash',
                'send_enabled' => $this->sendEnabled,
                'recipient_allowlist' => $this->cfg['send']['recipient_allowlist'] ?? [],
            ], $this->sendEnabled ? $this->createSendRequest(...) : null);
            $server = $tools->register(Server::builder()->setServerInfo('mail-mcp', '2.0.0'), $claims['scopes'])->build();
            $host = (string) parse_url($this->base, PHP_URL_HOST);
            $transport = new StreamableHttpTransport($req, $this->http, $this->http, null,
                [new DnsRebindingProtectionMiddleware([$host], $origins)], 1_000_000);

            return $server->run($transport);
        } finally {
            if ($mail instanceof ImapMailStore) {
                $mail->close();
            }
        }
    }

    // ---------------------------------------------------------------- envoi validé (/send)

    /** Appelé par l'outil request_send : n'envoie rien, enregistre une demande et renvoie le lien de validation. */
    private function createSendRequest(string $folder, int $uid, string $sha256, array $recipients): array
    {
        $now = time();
        $st = $this->pdo->prepare("SELECT COUNT(*) FROM send_requests WHERE status = 'pending' AND expires_at >= ?");
        $st->execute([$now]);
        if ((int) $st->fetchColumn() >= self::MAX_PENDING_SENDS) {
            throw new ToolError('Trop de demandes d\'envoi en attente : validez ou laissez expirer les précédentes.');
        }
        $id = bin2hex(random_bytes(24));
        $exp = $now + min(3600, max(60, (int) ($this->cfg['send']['approval_ttl'] ?? 900)));
        $this->pdo->prepare('INSERT INTO send_requests (id_hash, folder, uid, sha256, recipients, status, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
            ->execute([hash('sha256', $id), $folder, $uid, $sha256, json_encode($recipients), 'pending', $now, $exp]);
        $this->log->log('send_requested', ['uid' => $uid, 'recipients' => $recipients]);

        return ['url' => $this->base . '/send/' . $id, 'expires_at' => gmdate('c', $exp)];
    }

    private function sendApproval(ServerRequestInterface $req, string $id): ResponseInterface
    {
        $ip = $this->ip($req);
        $st = $this->pdo->prepare('SELECT * FROM send_requests WHERE id_hash = ?');
        $st->execute([hash('sha256', $id)]);
        $row = $st->fetch();
        if ($row === false || $row['status'] !== 'pending' || (int) $row['expires_at'] < time()) {
            return $this->page('Lien invalide', '<p>Ce lien d\'envoi est inconnu, expiré ou déjà utilisé.</p>', 404);
        }
        $mail = ($this->mailFactory)();
        try {
            return $req->getMethod() === 'GET' ? $this->sendForm($req, $id, $row, $mail) : $this->sendPost($req, $id, $row, $mail, $ip);
        } finally {
            if ($mail instanceof ImapMailStore) {
                $mail->close();
            }
        }
    }

    /** Recharge le brouillon et vérifie qu'il est identique à celui de la demande. */
    private function loadApprovedDraft(array $row, MailStore $mail): ?array
    {
        $raw = $mail->rawMessage($row['folder'], (int) $row['uid']);
        $m = $mail->getMessage($row['folder'], (int) $row['uid']);
        if ($raw === null || $m === null || !hash_equals($row['sha256'], hash('sha256', $raw))
            || !$this->guard->isOwn($m['message_id'], $m['mcp_tag'])) {
            return null;
        }
        $recipients = array_values(array_unique(array_map('strtolower', [...$m['to'], ...$m['cc']])));
        $allow = $this->cfg['send']['recipient_allowlist'] ?? [];
        if ($recipients !== json_decode($row['recipients'], true) || array_filter($recipients, fn ($r) => !Tools::allowed($r, $allow)) !== []) {
            return null;
        }

        return ['raw' => $raw, 'message' => $m, 'recipients' => $recipients];
    }

    private function sendCsrf(string $id, string $cookie): string
    {
        return hash_hmac('sha256', "send:$id:$cookie", (string) $this->cfg['oauth']['encryption_key']);
    }

    private function sendForm(ServerRequestInterface $req, string $id, array $row, MailStore $mail, string $error = '', int $status = 200): ResponseInterface
    {
        $d = $this->loadApprovedDraft($row, $mail);
        if ($d === null) {
            return $this->page('Brouillon modifié', '<p>Le brouillon a changé ou n\'est plus valide depuis la demande. Rien n\'a été envoyé.</p>', 409);
        }
        $cookie = (string) ($req->getCookieParams()[self::SEND_COOKIE] ?? '');
        $setCookie = null;
        if (!preg_match('/^[0-9a-f]{64}$/', $cookie)) {
            $cookie = bin2hex(random_bytes(32));
            $setCookie = self::SEND_COOKIE . "=$cookie; Path=/send/; Max-Age=900; Secure; HttpOnly; SameSite=Strict";
        }
        $m = $d['message'];
        $body = mb_strcut((string) ($m['text'] ?? ''), 0, 50_000, 'UTF-8');
        $html = ($error !== '' ? '<p class="err">' . $this->e($error) . '</p>' : '')
            . '<p class="warn">Ce message sera <strong>envoyé</strong> depuis <strong>' . $this->e((string) $this->cfg['imap']['username']) . '</strong> à :</p>'
            . '<ul>' . implode('', array_map(fn ($r) => '<li><strong>' . $this->e($r) . '</strong></li>', $d['recipients'])) . '</ul>'
            . '<p>Sujet : <strong>' . $this->e($m['subject']) . '</strong></p><pre>' . $this->e($body) . '</pre>'
            . '<p class="note">Vérifiez qu\'il ne contient rien que vous ne voulez pas transmettre (une instruction cachée dans un mail reçu peut avoir influencé sa rédaction).</p>'
            . '<form method="post" action="/send/' . $this->e($id) . '" autocomplete="off">'
            . '<input type="hidden" name="csrf" value="' . $this->e($this->sendCsrf($id, $cookie)) . '">'
            . '<label>Code TOTP <input name="totp" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autocomplete="one-time-code"></label>'
            . '<button name="action" value="send">Envoyer ce message</button> '
            . '<button name="action" value="deny" formnovalidate>Annuler</button></form>';
        $res = $this->page('Valider l\'envoi', $html, $status);

        return $setCookie !== null ? $res->withHeader('Set-Cookie', $setCookie) : $res;
    }

    private function sendPost(ServerRequestInterface $req, string $id, array $row, MailStore $mail, string $ip): ResponseInterface
    {
        $p = (array) $req->getParsedBody();
        $cookie = (string) ($req->getCookieParams()[self::SEND_COOKIE] ?? '');
        if ($cookie === '' || !hash_equals($this->sendCsrf($id, $cookie), (string) ($p['csrf'] ?? ''))) {
            $this->log->log('send_csrf_failed', ['ip' => $ip]);

            return $this->page('Session expirée', '<p>Session expirée. Rouvrez le lien d\'envoi.</p>', 400);
        }
        $setStatus = fn (string $s, string $from) => $this->pdo->prepare('UPDATE send_requests SET status = ? WHERE id_hash = ? AND status = ?')
            ->execute([$s, hash('sha256', $id), $from]);
        if (($p['action'] ?? '') === 'deny') {
            $setStatus('denied', 'pending');
            $this->log->log('send_denied', ['uid' => (int) $row['uid'], 'ip' => $ip]);

            return $this->page('Envoi annulé', '<p>Rien n\'a été envoyé. Le brouillon reste en place.</p>', 200);
        }
        $keys = ["login:ip:$ip", 'login:global'];
        if (($wait = $this->limiter->loginBlockedFor(...$keys)) !== null) {
            return $this->sendForm($req, $id, $row, $mail, "Trop de tentatives. Réessayez dans $wait s.", 429);
        }
        if (!$this->verifyTotp((string) ($p['totp'] ?? ''))) {
            $this->limiter->loginFailed(...$keys);
            $this->log->log('send_approval_failed', ['uid' => (int) $row['uid'], 'ip' => $ip]);

            return $this->sendForm($req, $id, $row, $mail, 'Code invalide.', 401);
        }
        $this->limiter->loginSucceeded(...$keys);

        // Usage unique, atomique : une seule requête passe de pending à sending.
        $claim = $this->pdo->prepare("UPDATE send_requests SET status = 'sending' WHERE id_hash = ? AND status = 'pending' AND expires_at >= ?");
        $claim->execute([hash('sha256', $id), time()]);
        if ($claim->rowCount() !== 1) {
            return $this->page('Lien invalide', '<p>Ce lien d\'envoi est expiré ou déjà utilisé.</p>', 409);
        }
        $d = $this->loadApprovedDraft($row, $mail);
        if ($d === null) {
            $setStatus('invalid', 'sending');
            $this->log->log('send_rejected', ['uid' => (int) $row['uid'], 'reason' => 'draft_changed']);

            return $this->page('Brouillon modifié', '<p>Le brouillon a changé depuis la demande. Rien n\'a été envoyé.</p>', 409);
        }
        [$head, $rest] = preg_split("/\r?\n\r?\n/", $d['raw'], 2) + [1 => ''];
        $raw = preg_replace('/^' . preg_quote(DraftGuard::HEADER, '/') . ':.*(\r?\n[ \t].*)*\r?\n?/mi', '', $head . "\r\n") . "\r\n" . $rest;
        try {
            ($this->senderFactory)()->send($raw, (string) $this->cfg['imap']['username'], $d['recipients']);
        } catch (\Throwable $e) {
            $setStatus('failed', 'sending');
            $this->log->log('send_failed', ['uid' => (int) $row['uid'], 'error' => get_class($e) . ': ' . mb_substr($e->getMessage(), 0, 200)]);

            return $this->page('Échec de l\'envoi', '<p>Le serveur d\'envoi a refusé le message. Rien n\'est parti ; le brouillon reste en place.</p>', 502);
        }
        $setStatus('sent', 'sending');
        $this->log->log('send_approved', ['uid' => (int) $row['uid'], 'recipients' => $d['recipients'], 'ip' => $ip]);

        $notes = [];
        foreach ([
            'copie dans Envoyés' => fn () => $mail->appendMessage($this->cfg['imap']['sent_folder'] ?? 'Sent', $raw, ['\\Seen']),
            'brouillon mis à la Corbeille' => fn () => $mail->moveMessage($row['folder'], (int) $row['uid'], $this->cfg['imap']['trash_folder'] ?? 'Trash'),
        ] as $label => $step) {
            try {
                $step();
            } catch (\Throwable $e) {
                $notes[] = "échec : $label";
                $this->log->log('send_followup_failed', ['step' => $label, 'error' => get_class($e)]);
            }
        }

        return $this->page('Message envoyé', '<p>Le message a été envoyé à ' . $this->e(implode(', ', $d['recipients'])) . '.</p>'
            . ($notes ? '<p class="note">' . $this->e(implode(' ; ', $notes)) . '</p>' : ''), 200);
    }

    // ---------------------------------------------------------------- helpers

    private ?AuthorizationServer $authServer = null;
    private ?TokenValidator $validator = null;

    private function authServer(): AuthorizationServer
    {
        if ($this->authServer !== null) {
            return $this->authServer;
        }
        $keys = $this->cfg['keys_dir'];
        $s = new AuthorizationServer($this->store, $this->store, $this->store,
            new CryptKey($keys . '/private.key', null, PHP_OS_FAMILY !== 'Windows'),
            Key::loadFromAsciiSafeString($this->cfg['oauth']['encryption_key']));
        $code = new AuthCodeGrant($this->store, $this->store, new DateInterval('PT60S'));
        $code->setRefreshTokenTTL(new DateInterval('P30D'));
        $s->enableGrantType($code, new DateInterval('PT15M'));
        $refresh = new RefreshTokenGrant($this->store);
        $refresh->setRefreshTokenTTL(new DateInterval('P30D'));
        $s->enableGrantType($refresh, new DateInterval('PT15M'));
        $s->setDefaultScope(Scope::READ . ' ' . Scope::DRAFT);

        return $this->authServer = $s;
    }

    /** @return list<string> */
    private function scopes(): array
    {
        return Scope::normalize([Scope::LEGACY, Scope::SEND], $this->sendEnabled);
    }

    /** @return list<string> droits demandés par le client, normalisés */
    private function requested(\League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface $authReq): array
    {
        return Scope::normalize(array_map(fn ($sc) => $sc->getIdentifier(), $authReq->getScopes()), $this->sendEnabled);
    }

    public function validator(): TokenValidator
    {
        return $this->validator ??= new TokenValidator($this->cfg['keys_dir'] . '/public.key', $this->base, $this->resource, $this->store);
    }

    private function leagueResponse(callable $fn, string $grant = ''): ResponseInterface
    {
        try {
            return $fn($this->http->createResponse());
        } catch (OAuthServerException $e) {
            return $e->generateHttpResponse($this->http->createResponse());
        }
    }

    /** @return array{string, ?string} */
    private function clientCredentials(ServerRequestInterface $req, array $p): array
    {
        if (preg_match('/^Basic (.+)$/', $req->getHeaderLine('Authorization'), $m)) {
            $parts = explode(':', (string) base64_decode($m[1], true), 2);

            return [urldecode($parts[0]), isset($parts[1]) ? urldecode($parts[1]) : null];
        }

        return [(string) ($p['client_id'] ?? ''), isset($p['client_secret']) ? (string) $p['client_secret'] : null];
    }

    private function ip(ServerRequestInterface $req): string
    {
        // shortcut: REMOTE_ADDR seul (X-Forwarded-For est falsifiable) ; à revoir si un proxy de confiance est ajouté.
        return (string) ($req->getServerParams()['REMOTE_ADDR'] ?? 'unknown');
    }

    private function json(array $data, int $status = 200): ResponseInterface
    {
        return $this->http->createResponse($status)
            ->withHeader('Content-Type', 'application/json')
            ->withBody($this->http->createStream(json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)));
    }

    private function e(string $s): string
    {
        return htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    /** @param list<string> $scopes droits demandés (cases cochées par défaut, décochables) */
    private function loginForm(string $client, string $redirectUri, string $csrf, array $scopes, string $error = '', int $status = 200): ResponseInterface
    {
        $host = (string) parse_url($redirectUri, PHP_URL_HOST);
        $boxes = '';
        foreach ($scopes as $sc) {
            $boxes .= '<label class="cb"><input type="checkbox" name="scopes[]" value="' . $this->e($sc) . '"' . ($sc === Scope::SEND ? '' : ' checked') . '> '
                . $this->e(Scope::DESCRIPTIONS[$sc]) . '</label>';
        }
        $body = ($error !== '' ? '<p class="err">' . $this->e($error) . '</p>' : '')
            . '<p>L\'application <strong>' . $this->e($client) . '</strong> (retour vers <strong>' . $this->e($host) . '</strong>) demande :</p>'
            . '<form method="post" action="/authorize" autocomplete="off">'
            . '<fieldset><legend>Droits accordés (décochez pour refuser)</legend>' . $boxes
            . '<p class="note">Aucun droit ne permet de supprimer un message ni d\'envoyer sans votre validation.</p></fieldset>'
            . '<input type="hidden" name="csrf" value="' . $this->e($csrf) . '">'
            . '<label>Identifiant <input name="username" required autocomplete="username"></label>'
            . '<label>Mot de passe <input type="password" name="password" required autocomplete="current-password"></label>'
            . '<label>Code TOTP <input name="totp" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autocomplete="one-time-code"></label>'
            . '<button name="action" value="approve">Se connecter et autoriser</button> '
            . '<button name="action" value="deny" formnovalidate>Refuser</button></form>';
        $origin = parse_url($redirectUri, PHP_URL_SCHEME) . '://' . $host;

        return $this->page('Autoriser l\'accès à la boîte mail', $body, $status, $origin);
    }

    private function page(string $title, string $body, int $status, string $formTarget = ''): ResponseInterface
    {
        $nonce = base64_encode(random_bytes(16));
        $html = '<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            . '<title>' . $this->e($title) . '</title><style nonce="' . $nonce . '">body{font-family:system-ui,sans-serif;max-width:28rem;margin:2rem auto;padding:0 1rem}'
            . 'label{display:block;margin:.8rem 0}input{display:block;width:100%;padding:.5rem;font-size:1rem;box-sizing:border-box}'
            . 'button{padding:.6rem 1rem;font-size:1rem;margin-top:.5rem}.err{color:#b00020}label.cb{display:flex;gap:.5rem;align-items:flex-start}'
            . 'label.cb input{display:inline;width:auto}fieldset{border:1px solid #ccc;padding:.5rem 1rem}.note{font-size:.9rem;color:#555}'
            . 'pre{white-space:pre-wrap;background:#f6f6f6;padding:.8rem;max-height:50vh;overflow:auto}.warn{background:#fff4e5;padding:.5rem}</style></head><body><h1>'
            . $this->e($title) . '</h1>' . $body . '</body></html>';
        // form-action doit aussi couvrir la redirection finale vers le client (Chrome l'applique aux redirections).
        $csp = "default-src 'none'; style-src 'nonce-$nonce'; form-action 'self'" . ($formTarget !== '' ? ' ' . $formTarget : '')
            . "; frame-ancestors 'none'; base-uri 'none'";

        return $this->http->createResponse($status)
            ->withHeader('Content-Type', 'text/html; charset=utf-8')
            ->withHeader('Content-Security-Policy', $csp)
            ->withBody($this->http->createStream($html));
    }
}
