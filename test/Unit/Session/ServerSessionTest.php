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

namespace Horde\Sasl\Test\Unit\Session;

use Horde\Sasl\Data\Response;
use Horde\Sasl\Mechanism\PlainServerMechanism;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;
use Horde\Sasl\Session\ServerSession;
use Horde\Sasl\Test\Stub\InMemoryPasswordLookup;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * @author  Ralf Lang <ralf.lang@ralf-lang.de>
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */
#[CoversClass(ServerSession::class)]
class ServerSessionTest extends TestCase
{
    public function testDelegatesToWrappedMechanism(): void
    {
        $mechanism = new PlainServerMechanism(
            new InMemoryPasswordLookup(['tim' => 'tanstaaftanstaaf']),
        );
        $session = new ServerSession($mechanism);

        $this->assertSame(MechanismName::Plain, $session->mechanismName());
        $this->assertSame(Role::Server, $session->role());
        $this->assertFalse($session->usesChannelBinding());
        $this->assertFalse($session->isComplete());

        $challenge = $session->initialChallenge();
        $this->assertFalse($challenge->hasData());

        $final = $session->step(Response::bytes("\0tim\0tanstaaftanstaaf"));
        $this->assertFalse($final->hasData());
        $this->assertTrue($session->isComplete());
        $this->assertSame('tim', $session->authorizationId());
        $this->assertFalse($session->additionalData()->hasData());
    }
}
