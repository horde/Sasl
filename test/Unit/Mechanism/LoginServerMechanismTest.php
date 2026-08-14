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

use Horde\Sasl\Data\Response;
use Horde\Sasl\Exception\AuthenticationFailedException;
use Horde\Sasl\Exception\MechanismException;
use Horde\Sasl\Mechanism\LoginServerMechanism;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;
use Horde\Sasl\Test\Stub\InMemoryPasswordLookup;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * @author  Ralf Lang <ralf.lang@ralf-lang.de>
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */
#[CoversClass(LoginServerMechanism::class)]
class LoginServerMechanismTest extends TestCase
{
    public function testIdentity(): void
    {
        $mech = $this->mechanism();
        $this->assertSame(MechanismName::Login, $mech->name());
        $this->assertSame(Role::Server, $mech->role());
        $this->assertFalse($mech->usesChannelBinding());
    }

    public function testInitialChallengeAsksForUsername(): void
    {
        $mech = $this->mechanism();
        $challenge = $mech->initialChallenge();
        $this->assertTrue($challenge->hasData());
        $this->assertSame('Username:', $challenge->octets());
    }

    public function testFullExchangeSucceeds(): void
    {
        $mech = $this->mechanism();
        $mech->initialChallenge();

        $challenge = $mech->step(Response::bytes('tim'));
        $this->assertSame('Password:', $challenge->octets());
        $this->assertFalse($mech->isComplete());

        $final = $mech->step(Response::bytes('tanstaaftanstaaf'));
        $this->assertFalse($final->hasData());
        $this->assertTrue($mech->isComplete());
        $this->assertSame('tim', $mech->authorizationId());
    }

    public function testWrongPasswordFails(): void
    {
        $mech = $this->mechanism();
        $mech->step(Response::bytes('tim'));

        $this->expectException(AuthenticationFailedException::class);
        $mech->step(Response::bytes('wrongpassword'));
    }

    public function testThirdStepThrows(): void
    {
        $mech = $this->mechanism();
        $mech->step(Response::bytes('tim'));
        $mech->step(Response::bytes('tanstaaftanstaaf'));

        $this->expectException(MechanismException::class);
        $mech->step(Response::empty());
    }

    private function mechanism(): LoginServerMechanism
    {
        return new LoginServerMechanism(
            new InMemoryPasswordLookup(['tim' => 'tanstaaftanstaaf']),
        );
    }
}
