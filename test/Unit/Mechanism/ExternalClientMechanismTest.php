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

use Horde\Sasl\Credentials\ExternalCredentials;
use Horde\Sasl\Data\AdditionalData;
use Horde\Sasl\Data\Challenge;
use Horde\Sasl\Exception\MechanismException;
use Horde\Sasl\Mechanism\ExternalClientMechanism;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * @author  Ralf Lang <ralf.lang@ralf-lang.de>
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */
#[CoversClass(ExternalClientMechanism::class)]
class ExternalClientMechanismTest extends TestCase
{
    public function testIdentity(): void
    {
        $mech = new ExternalClientMechanism(new ExternalCredentials());
        $this->assertSame(MechanismName::External, $mech->name());
        $this->assertSame(Role::Client, $mech->role());
        $this->assertFalse($mech->usesChannelBinding());
    }

    public function testInitialResponseIsEmptyWithoutAuthzid(): void
    {
        $mech = new ExternalClientMechanism(new ExternalCredentials());
        $ir = $mech->initialResponse();

        $this->assertTrue($ir->hasData());
        $this->assertSame('', $ir->octets());
        $this->assertTrue($mech->isComplete());
    }

    public function testInitialResponseCarriesAuthzid(): void
    {
        $mech = new ExternalClientMechanism(new ExternalCredentials('kurt'));
        $ir = $mech->initialResponse();

        $this->assertSame('kurt', $ir->octets());
    }

    public function testStepThrowsBecauseSingleShot(): void
    {
        $mech = new ExternalClientMechanism(new ExternalCredentials());
        $this->expectException(MechanismException::class);
        $mech->step(Challenge::empty());
    }

    public function testConsumeAdditionalDataIsNoop(): void
    {
        $mech = new ExternalClientMechanism(new ExternalCredentials());
        $mech->consumeAdditionalData(AdditionalData::none());
        $this->assertTrue(true);
    }
}
