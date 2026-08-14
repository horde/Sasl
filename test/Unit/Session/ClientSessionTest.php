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

use Horde\Sasl\Credentials\PasswordCredentials;
use Horde\Sasl\Credentials\PlainSecret;
use Horde\Sasl\Data\AdditionalData;
use Horde\Sasl\Mechanism\PlainClientMechanism;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;
use Horde\Sasl\Session\ClientSession;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * @author  Ralf Lang <ralf.lang@ralf-lang.de>
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */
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
