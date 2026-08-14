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

use Horde\Sasl\Data\AdditionalData;
use Horde\Sasl\Data\Response;
use Horde\Sasl\Exception\AuthenticationFailedException;
use Horde\Sasl\Exception\MechanismException;
use Horde\Sasl\Mechanism\PlainServerMechanism;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;
use Horde\Sasl\Test\Stub\InMemoryPasswordLookup;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * @author  Ralf Lang <ralf.lang@ralf-lang.de>
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */
#[CoversClass(PlainServerMechanism::class)]
class PlainServerMechanismTest extends TestCase
{
    public function testIdentity(): void
    {
        $mech = $this->mechanism();
        $this->assertSame(MechanismName::Plain, $mech->name());
        $this->assertSame(Role::Server, $mech->role());
        $this->assertFalse($mech->usesChannelBinding());
    }

    public function testInitialChallengeIsNoneBecauseClientFirst(): void
    {
        $mech = $this->mechanism();
        $challenge = $mech->initialChallenge();
        $this->assertFalse($challenge->hasData());
    }

    public function testStepAcceptsValidCredentials(): void
    {
        $mech = $this->mechanism();
        $challenge = $mech->step(Response::bytes("\0tim\0tanstaaftanstaaf"));

        $this->assertFalse($challenge->hasData());
        $this->assertTrue($mech->isComplete());
        $this->assertSame('tim', $mech->authorizationId());
        $this->assertSame(AdditionalData::none()->hasData(), $mech->additionalData()->hasData());
    }

    public function testStepHonorsExplicitAuthzid(): void
    {
        $mech = $this->mechanism();
        $mech->step(Response::bytes("kurt\0tim\0tanstaaftanstaaf"));

        $this->assertSame('kurt', $mech->authorizationId());
    }

    public function testStepRejectsWrongPassword(): void
    {
        $mech = $this->mechanism();
        $this->expectException(AuthenticationFailedException::class);
        $mech->step(Response::bytes("\0tim\0wrongpassword"));
    }

    public function testStepRejectsUnknownUser(): void
    {
        $mech = $this->mechanism();
        $this->expectException(AuthenticationFailedException::class);
        $mech->step(Response::bytes("\0nobody\0whatever"));
    }

    public function testStepRejectsMalformedResponse(): void
    {
        $mech = $this->mechanism();
        $this->expectException(MechanismException::class);
        $mech->step(Response::bytes('not-a-valid-plain-response'));
    }

    public function testSecondStepThrows(): void
    {
        $mech = $this->mechanism();
        $mech->step(Response::bytes("\0tim\0tanstaaftanstaaf"));

        $this->expectException(MechanismException::class);
        $mech->step(Response::empty());
    }

    public function testAuthorizationIdThrowsBeforeCompletion(): void
    {
        $mech = $this->mechanism();
        $this->expectException(MechanismException::class);
        $mech->authorizationId();
    }

    private function mechanism(): PlainServerMechanism
    {
        return new PlainServerMechanism(
            new InMemoryPasswordLookup(['tim' => 'tanstaaftanstaaf']),
        );
    }
}
