#!/usr/bin/env php
<?php
// Résumé du journal d'audit (rotations comprises) sur les N derniers jours.
// Usage : php bin/audit-report.php [jours=7] [fichier]   (sans fichier : var_dir/log/audit.log de la config)
// Code de sortie 2 si un événement à surveiller est présent (utilisable en tâche cron + e-mail).

declare(strict_types=1);

const ALERTS = ['token_family_revoked', 'login_locked', 'kill_switch', 'send_requested', 'send_approved', 'send_failed',
    'send_rejected', 'send_csrf_failed', 'send_approval_failed', 'authorize_csrf_failed', 'draft_update_partial', 'internal_error'];

function report(array $lines, int $since): array
{
    $events = $tools = $failIps = $alerts = [];
    foreach ($lines as $line) {
        $e = json_decode($line, true);
        if (!is_array($e) || !isset($e['ts'], $e['event']) || strtotime((string) $e['ts']) < $since) {
            continue;
        }
        $ev = (string) $e['event'];
        $events[$ev] = ($events[$ev] ?? 0) + 1;
        if ($ev === 'tool_call') {
            $k = ($e['tool'] ?? '?') . ' (' . ($e['result'] ?? '?') . ')';
            $tools[$k] = ($tools[$k] ?? 0) + 1;
        }
        if (in_array($ev, ['login_failed', 'send_approval_failed'], true) && isset($e['ip'])) {
            $failIps[$e['ip']] = ($failIps[$e['ip']] ?? 0) + 1;
        }
        if (in_array($ev, ALERTS, true)) {
            $alerts[] = $e['ts'] . ' ' . $ev;
        }
    }
    arsort($events);
    arsort($tools);
    arsort($failIps);

    return compact('events', 'tools', 'failIps', 'alerts');
}

function render(array $r, int $days): string
{
    $out = "Audit — $days derniers jours\n";
    foreach (['events' => 'Événements', 'tools' => 'Appels d\'outils', 'failIps' => 'Échecs d\'authentification par IP'] as $k => $title) {
        $out .= "\n$title\n" . ($r[$k] === [] ? "  (aucun)\n" : '');
        foreach (array_slice($r[$k], 0, 30, true) as $name => $n) {
            $out .= sprintf("  %6d  %s\n", $n, $name);
        }
    }
    $out .= "\nÀ surveiller\n" . ($r['alerts'] === [] ? "  (rien)\n" : '');
    foreach (array_slice($r['alerts'], -50) as $a) {
        $out .= "  $a\n";
    }

    return $out;
}

if (in_array('--self-test', $argv, true)) {
    $now = time();
    $r = report([
        json_encode(['ts' => gmdate('c', $now), 'event' => 'tool_call', 'tool' => 'search_messages', 'result' => 'ok']),
        json_encode(['ts' => gmdate('c', $now), 'event' => 'login_failed', 'ip' => '203.0.113.9']),
        json_encode(['ts' => gmdate('c', $now), 'event' => 'token_family_revoked']),
        json_encode(['ts' => gmdate('c', $now - 30 * 86400), 'event' => 'login_failed', 'ip' => '198.51.100.1']),
        'not json',
    ], $now - 7 * 86400);
    assert($r['events'] === ['tool_call' => 1, 'login_failed' => 1, 'token_family_revoked' => 1]);
    assert($r['tools'] === ['search_messages (ok)' => 1]);
    assert($r['failIps'] === ['203.0.113.9' => 1]);
    assert(count($r['alerts']) === 1);
    echo "self-test ok\n";
    exit(0);
}

$days = max(1, (int) ($argv[1] ?? 7));
if (isset($argv[2])) {
    $file = $argv[2];
} else {
    require __DIR__ . '/bootstrap.php';
    $file = load_config()['var_dir'] . '/log/audit.log';
}
$lines = [];
foreach (array_reverse(array_merge([$file], glob($file . '.[0-9]') ?: [])) as $f) {
    if (is_readable($f)) {
        array_push($lines, ...file($f, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES));
    }
}
$r = report($lines, time() - $days * 86400);
echo render($r, $days);
exit($r['alerts'] === [] ? 0 : 2);
