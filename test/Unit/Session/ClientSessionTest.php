<?php


/**
 * Copyright 2026 The Horde Project (https://www.horde.org/)
 *
 * See the enclosed file LICENSE for license information (LGPL-2.1-only). If you
 * did not receive this file, see https://www.horde.org/licenses/lgpl21.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @license  https://www.horde.org/licenses/lgpl21 LGPL-2.1-only
 */

declare(strict_types=1);

namespace Horde\Sasl\Test\Unit\Session;

use Horde\Sasl\Credentials\PasswordCredentials;
use Horde\Sasl\Credentials\PlainSecret;
use Horde\Sasl\Data\AdditionalData;
use Horde\Sasl\Mechanism\PlainClientMechanism;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;
use Horde\Sasl\Session\ClientSession;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(ClientSession::class)]
class ClientSessionTest extends TestCase
{
    public function testDelegatesToWrappedMechanism(): void
    {
        $mechanism = new PlainClientMechanism(
            new PasswordCredentials('tim', new PlainSecret('tanstaaftanstaaf')),
        );
        $session = new ClientSession($mechanism);

        $this->assertSame(MechanismName::Plain, $session->mechanismName());
        $this->assertSame(Role::Client, $session->role());
        $this->assertFalse($session->usesChannelBinding());
        $this->assertFalse($session->isComplete());

        $ir = $session->initialResponse();
        $this->assertSame("\0tim\0tanstaaftanstaaf", $ir->octets());
        $this->assertTrue($session->isComplete());

        $session->consumeAdditionalData(AdditionalData::none());
    }
}
