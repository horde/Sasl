<?php

declare(strict_types=1);

/**
 * Copyright 2026 Horde LLC (http://www.horde.org/)
 *
 * See the enclosed file LICENSE for license information (LGPL). If you
 * did not receive this file, see http://www.horde.org/licenses/lgpl21.
 *
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */

namespace Horde\Sasl\Test\Unit\Credentials;

use Horde\Sasl\Credentials\AnonymousCredentials;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * RFC 4505 §3 trace-information constraints.
 *
 * @author  Ralf Lang <ralf.lang@ralf-lang.de>
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */
#[CoversClass(AnonymousCredentials::class)]
class AnonymousCredentialsTest extends TestCase
{
    public function testDefaultsToEmptyTrace(): void
    {
        $credentials = new AnonymousCredentials();
        $this->assertSame('', $credentials->authcid());
        $this->assertNull($credentials->authzid());
    }

    public function testAcceptsEmailTraceInformation(): void
    {
        $credentials = new AnonymousCredentials('someone@example.com');
        $this->assertSame('someone@example.com', $credentials->authcid());
        $this->assertNull($credentials->authzid());
    }

    public function testAcceptsOpaqueTraceInformation(): void
    {
        $credentials = new AnonymousCredentials('guest-session-42');
        $this->assertSame('guest-session-42', $credentials->authcid());
    }

    public function testRejectsCarriageReturn(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new AnonymousCredentials("trace\rwith-cr");
    }

    public function testRejectsLineFeed(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new AnonymousCredentials("trace\nwith-lf");
    }

    public function testRejectsTraceLongerThan255Octets(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new AnonymousCredentials(str_repeat('a', 256));
    }

    public function testAccepts255OctetTrace(): void
    {
        $credentials = new AnonymousCredentials(str_repeat('a', 255));
        $this->assertSame(255, strlen($credentials->authcid()));
    }
}
