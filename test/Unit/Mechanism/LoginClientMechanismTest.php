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
use Horde\Sasl\Mechanism\LoginClientMechanism;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * @author  Ralf Lang <ralf.lang@ralf-lang.de>
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */
#[CoversClass(LoginClientMechanism::class)]
class LoginClientMechanismTest extends TestCase
{
    public function testIdentity(): void
    {
        $mech = $this->mechanism('user', 'pencil');
        $this->assertSame(MechanismName::Login, $mech->name());
        $this->assertSame(Role::Client, $mech->role());
        $this->assertFalse($mech->usesChannelBinding());
    }

    public function testInitialResponseIsNoneBecauseServerFirst(): void
    {
        $mech = $this->mechanism('user', 'pencil');
        $ir = $mech->initialResponse();

        $this->assertFalse($ir->hasData());
        $this->assertFalse($mech->isComplete());
    }

    public function testStepsSendUsernameThenPassword(): void
    {
        $mech = $this->mechanism('tim', 'tanstaaftanstaaf');
        $mech->initialResponse();

        $first = $mech->step(Challenge::bytes('Username:'));
        $this->assertSame('tim', $first->octets());
        $this->assertFalse($mech->isComplete());

        $second = $mech->step(Challenge::bytes('Password:'));
        $this->assertSame('tanstaaftanstaaf', $second->octets());
        $this->assertTrue($mech->isComplete());
    }

    public function testThirdStepThrows(): void
    {
        $mech = $this->mechanism('user', 'pencil');
        $mech->step(Challenge::bytes('Username:'));
        $mech->step(Challenge::bytes('Password:'));

        $this->expectException(MechanismException::class);
        $mech->step(Challenge::empty());
    }

    public function testConsumeAdditionalDataIsNoop(): void
    {
        $mech = $this->mechanism('user', 'pencil');
        $mech->consumeAdditionalData(AdditionalData::none());
        $this->assertTrue(true);
    }

    private function mechanism(string $user, string $pass): LoginClientMechanism
    {
        return new LoginClientMechanism(
            new PasswordCredentials($user, new PlainSecret($pass)),
        );
    }
}
