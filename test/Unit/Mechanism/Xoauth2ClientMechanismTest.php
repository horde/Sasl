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

use Horde\Sasl\Credentials\PlainSecret;
use Horde\Sasl\Credentials\TokenCredentials;
use Horde\Sasl\Data\AdditionalData;
use Horde\Sasl\Data\Challenge;
use Horde\Sasl\Exception\AuthenticationFailedException;
use Horde\Sasl\Mechanism\Xoauth2ClientMechanism;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * @author  Ralf Lang <ralf.lang@ralf-lang.de>
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */
#[CoversClass(Xoauth2ClientMechanism::class)]
class Xoauth2ClientMechanismTest extends TestCase
{
    public function testIdentity(): void
    {
        $mech = $this->mechanism();
        $this->assertSame(MechanismName::Xoauth2, $mech->name());
        $this->assertSame(Role::Client, $mech->role());
        $this->assertFalse($mech->usesChannelBinding());
    }

    public function testInitialResponseWireFormat(): void
    {
        $mech = $this->mechanism();
        $ir = $mech->initialResponse();

        $this->assertSame(
            "user=someuser@example.com\x01auth=Bearer ya29.token\x01\x01",
            $ir->octets(),
        );
        $this->assertTrue($mech->isComplete());
    }

    public function testStepThrowsWithServerErrorChallenge(): void
    {
        $mech = $this->mechanism();
        $mech->initialResponse();

        $this->expectException(AuthenticationFailedException::class);
        $mech->step(Challenge::bytes('{"status":"400","schemes":"bearer"}'));
    }

    public function testConsumeAdditionalDataIsNoop(): void
    {
        $mech = $this->mechanism();
        $mech->consumeAdditionalData(AdditionalData::none());
        $this->assertTrue(true);
    }

    private function mechanism(): Xoauth2ClientMechanism
    {
        return new Xoauth2ClientMechanism(
            new TokenCredentials('someuser@example.com', new PlainSecret('ya29.token')),
        );
    }
}
