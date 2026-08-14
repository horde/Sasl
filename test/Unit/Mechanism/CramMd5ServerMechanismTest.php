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
use Horde\Sasl\Mechanism\CramMd5ServerMechanism;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;
use Horde\Sasl\Test\Stub\InMemoryPasswordLookup;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * @author  Ralf Lang <ralf.lang@ralf-lang.de>
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */
#[CoversClass(CramMd5ServerMechanism::class)]
class CramMd5ServerMechanismTest extends TestCase
{
    /** RFC 2195 §3 test vector. */
    private const CHALLENGE = '<1896.697170952@postoffice.reston.mci.net>';
    private const PASSWORD = 'tanstaaftanstaaf';
    private const DIGEST = 'b913a602c7eda7a495b4e6e7334d3890';

    public function testIdentity(): void
    {
        $mech = $this->mechanism();
        $this->assertSame(MechanismName::CramMd5, $mech->name());
        $this->assertSame(Role::Server, $mech->role());
        $this->assertFalse($mech->usesChannelBinding());
    }

    public function testInitialChallengeIsInjectedValue(): void
    {
        $mech = $this->mechanism();
        $challenge = $mech->initialChallenge();
        $this->assertSame(self::CHALLENGE, $challenge->octets());
    }

    public function testStepAcceptsRfcVector(): void
    {
        $mech = $this->mechanism();
        $mech->initialChallenge();

        $final = $mech->step(Response::bytes('tim ' . self::DIGEST));

        $this->assertFalse($final->hasData());
        $this->assertTrue($mech->isComplete());
        $this->assertSame('tim', $mech->authorizationId());
    }

    public function testStepRejectsWrongDigest(): void
    {
        $mech = $this->mechanism();
        $this->expectException(AuthenticationFailedException::class);
        $mech->step(Response::bytes('tim deadbeefdeadbeefdeadbeefdeadbe'));
    }

    public function testStepRejectsMalformedResponse(): void
    {
        $mech = $this->mechanism();
        $this->expectException(MechanismException::class);
        $mech->step(Response::bytes('no-space-here'));
    }

    public function testGeneratesChallengeWhenNoneInjected(): void
    {
        $mech = new CramMd5ServerMechanism(new InMemoryPasswordLookup([]));
        $challenge = $mech->initialChallenge();
        $this->assertTrue($challenge->hasData());
        $this->assertNotSame('', $challenge->octets());
    }

    private function mechanism(): CramMd5ServerMechanism
    {
        return new CramMd5ServerMechanism(
            new InMemoryPasswordLookup(['tim' => self::PASSWORD]),
            self::CHALLENGE,
        );
    }
}
