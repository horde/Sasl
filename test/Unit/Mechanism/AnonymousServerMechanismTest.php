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

namespace Horde\Sasl\Test\Unit\Mechanism;

use Horde\Sasl\Data\Response;
use Horde\Sasl\Exception\MechanismException;
use Horde\Sasl\Mechanism\AnonymousServerMechanism;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * RFC 4505 ANONYMOUS, server side.
 *
 * @author  Ralf Lang <ralf.lang@ralf-lang.de>
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */
#[CoversClass(AnonymousServerMechanism::class)]
class AnonymousServerMechanismTest extends TestCase
{
    public function testIdentity(): void
    {
        $mech = new AnonymousServerMechanism();
        $this->assertSame(MechanismName::Anonymous, $mech->name());
        $this->assertSame(Role::Server, $mech->role());
        $this->assertFalse($mech->usesChannelBinding());
        $this->assertFalse($mech->isComplete());
    }

    public function testInitialChallengeIsAbsentBecauseClientGoesFirst(): void
    {
        $mech = new AnonymousServerMechanism();
        $this->assertFalse($mech->initialChallenge()->hasData());
    }

    public function testAcceptsResponseWithTraceInformation(): void
    {
        $mech = new AnonymousServerMechanism();

        $challenge = $mech->step(Response::bytes('someone@example.com'));
        $this->assertFalse($challenge->hasData());
        $this->assertTrue($mech->isComplete());
        $this->assertSame('someone@example.com', $mech->authorizationId());
        $this->assertFalse($mech->additionalData()->hasData());
    }

    public function testAcceptsResponseWithoutTraceInformationAndFallsBack(): void
    {
        $mech = new AnonymousServerMechanism();

        $mech->step(Response::empty());
        $this->assertSame('anonymous', $mech->authorizationId());
    }

    public function testRejectsCarriageReturnInTrace(): void
    {
        $mech = new AnonymousServerMechanism();

        $this->expectException(MechanismException::class);
        $mech->step(Response::bytes("bad\rtrace"));
    }

    public function testRejectsLineFeedInTrace(): void
    {
        $mech = new AnonymousServerMechanism();

        $this->expectException(MechanismException::class);
        $mech->step(Response::bytes("bad\ntrace"));
    }

    public function testRejectsTraceLongerThan255Octets(): void
    {
        $mech = new AnonymousServerMechanism();

        $this->expectException(MechanismException::class);
        $mech->step(Response::bytes(str_repeat('a', 256)));
    }

    public function testSecondStepThrowsBecauseExchangeAlreadyCompleted(): void
    {
        $mech = new AnonymousServerMechanism();
        $mech->step(Response::empty());

        $this->expectException(MechanismException::class);
        $mech->step(Response::empty());
    }

    public function testAuthorizationIdThrowsBeforeCompletion(): void
    {
        $mech = new AnonymousServerMechanism();

        $this->expectException(MechanismException::class);
        $mech->authorizationId();
    }
}
