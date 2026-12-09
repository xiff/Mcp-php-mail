<?php

declare(strict_types=1);

namespace MailMcp\Tests;

use PHPUnit\Framework\TestCase;

final class AuditReportTest extends TestCase
{
    public function testSelfTest(): void
    {
        exec(escapeshellarg(PHP_BINARY) . ' -d zend.assertions=1 -d assert.exception=1 ' . escapeshellarg(dirname(__DIR__) . '/bin/audit-report.php') . ' --self-test 2>&1', $out, $code);
        $this->assertSame(0, $code, implode("\n", $out));
        $this->assertSame(['self-test ok'], $out);
    }
}
