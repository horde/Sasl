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
use Horde\Sasl\Mechanism\CramMd5ClientMechanism;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * @author  Ralf Lang <ralf.lang@ralf-lang.de>
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */
#[CoversClass(CramMd5ClientMechanism::class)]
class CramMd5ClientMechanismTest extends TestCase
{
    public function testIdentity(): void
    {
        $mech = $this->mechanism('user', 'pencil');
        $this->assertSame(MechanismName::CramMd5, $mech->name());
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

    public function testStepMatchesRfc2195Vector(): void
    {
        // RFC 2195 §3 example.
        $mech = $this->mechanism('tim', 'tanstaaftanstaaf');
        $response = $mech->step(Challenge::bytes('<1896.697170952@postoffice.reston.mci.net>'));

        $this->assertSame(
            'tim b913a602c7eda7a495b4e6e7334d3890',
            $response->octets(),
        );
        $this->assertTrue($mech->isComplete());
    }

    public function testSecondStepThrowsBecauseSingleShot(): void
    {
        $mech = $this->mechanism('user', 'pencil');
        $mech->step(Challenge::bytes('<challenge@example.com>'));

        $this->expectException(MechanismException::class);
        $mech->step(Challenge::bytes('<challenge2@example.com>'));
    }

    public function testConsumeAdditionalDataIsNoop(): void
    {
        $mech = $this->mechanism('user', 'pencil');
        $mech->consumeAdditionalData(AdditionalData::none());
        $this->assertTrue(true);
    }

    private function mechanism(string $user, string $pass): CramMd5ClientMechanism
    {
        return new CramMd5ClientMechanism(
            new PasswordCredentials($user, new PlainSecret($pass)),
        );
    }
}
