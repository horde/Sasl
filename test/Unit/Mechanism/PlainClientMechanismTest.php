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

namespace Horde\Sasl\Test\Unit\Mechanism;

use Horde\Sasl\Credentials\PasswordCredentials;
use Horde\Sasl\Credentials\PlainSecret;
use Horde\Sasl\Data\AdditionalData;
use Horde\Sasl\Data\Challenge;
use Horde\Sasl\Exception\MechanismException;
use Horde\Sasl\Mechanism\PlainClientMechanism;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * @author  Ralf Lang <ralf.lang@ralf-lang.de>
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */
#[CoversClass(PlainClientMechanism::class)]
class PlainClientMechanismTest extends TestCase
{
    public function testIdentity(): void
    {
        $mech = $this->mechanism('user', 'pencil');
        $this->assertSame(MechanismName::Plain, $mech->name());
        $this->assertSame(Role::Client, $mech->role());
        $this->assertFalse($mech->usesChannelBinding());
    }

    public function testInitialResponseWithoutAuthzid(): void
    {
        $mech = $this->mechanism('tim', 'tanstaaftanstaaf');
        $ir = $mech->initialResponse();

        $this->assertTrue($ir->hasData());
        // RFC 4616: [authzid] NUL authcid NUL passwd — no authzid here.
        $this->assertSame("\0tim\0tanstaaftanstaaf", $ir->octets());
    }

    public function testInitialResponseWithAuthzid(): void
    {
        $mech = $this->mechanism('tim', 'tanstaaftanstaaf', 'Kurt');
        $ir = $mech->initialResponse();

        $this->assertSame("Kurt\0tim\0tanstaaftanstaaf", $ir->octets());
    }

    public function testCompleteAfterInitialResponse(): void
    {
        $mech = $this->mechanism('user', 'pencil');
        $this->assertFalse($mech->isComplete());
        $mech->initialResponse();
        $this->assertTrue($mech->isComplete());
    }

    public function testStepThrowsBecauseSingleShot(): void
    {
        $mech = $this->mechanism('user', 'pencil');
        $this->expectException(MechanismException::class);
        $mech->step(Challenge::empty());
    }

    public function testConsumeAdditionalDataIsNoop(): void
    {
        $mech = $this->mechanism('user', 'pencil');
        $mech->consumeAdditionalData(AdditionalData::none());
        $this->assertTrue(true);
    }

    private function mechanism(string $user, string $pass, ?string $authzid = null): PlainClientMechanism
    {
        return new PlainClientMechanism(
            new PasswordCredentials($user, new PlainSecret($pass), $authzid),
        );
    }
}
