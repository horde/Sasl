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
use Horde\Sasl\Mechanism\OAuthBearerClientMechanism;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * @author  Ralf Lang <ralf.lang@ralf-lang.de>
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */
#[CoversClass(OAuthBearerClientMechanism::class)]
class OAuthBearerClientMechanismTest extends TestCase
{
    public function testIdentity(): void
    {
        $mech = $this->mechanism();
        $this->assertSame(MechanismName::OAuthBearer, $mech->name());
        $this->assertSame(Role::Client, $mech->role());
        $this->assertFalse($mech->usesChannelBinding());
    }

    public function testInitialResponseWireFormat(): void
    {
        // RFC 7628 §3.2.1 example shape (without channel-binding, which this
        // mechanism does not support).
        $mech = new OAuthBearerClientMechanism(
            new TokenCredentials('user@example.com', new PlainSecret('vF9dft4qmT')),
            'server.example.com',
            143,
        );
        $ir = $mech->initialResponse();

        $this->assertSame(
            "n,a=user@example.com,\x01host=server.example.com\x01port=143\x01auth=Bearer vF9dft4qmT\x01\x01",
            $ir->octets(),
        );
        $this->assertTrue($mech->isComplete());
    }

    public function testInitialResponseWithoutHostAndPort(): void
    {
        $mech = $this->mechanism();
        $ir = $mech->initialResponse();

        $this->assertSame("n,a=user,\x01auth=Bearer token123\x01\x01", $ir->octets());
    }

    public function testStepThrowsWithServerErrorChallenge(): void
    {
        $mech = $this->mechanism();
        $mech->initialResponse();

        $this->expectException(AuthenticationFailedException::class);
        $mech->step(Challenge::bytes('{"status":"invalid_token"}'));
    }

    public function testConsumeAdditionalDataIsNoop(): void
    {
        $mech = $this->mechanism();
        $mech->consumeAdditionalData(AdditionalData::none());
        $this->assertTrue(true);
    }

    private function mechanism(): OAuthBearerClientMechanism
    {
        return new OAuthBearerClientMechanism(
            new TokenCredentials('user', new PlainSecret('token123')),
        );
    }
}
