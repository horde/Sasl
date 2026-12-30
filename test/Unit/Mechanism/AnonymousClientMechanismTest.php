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

use Horde\Sasl\Credentials\AnonymousCredentials;
use Horde\Sasl\Data\AdditionalData;
use Horde\Sasl\Data\Challenge;
use Horde\Sasl\Exception\MechanismException;
use Horde\Sasl\Mechanism\AnonymousClientMechanism;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * RFC 4505 ANONYMOUS, client side.
 *
 * @author  Ralf Lang <ralf.lang@ralf-lang.de>
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */
#[CoversClass(AnonymousClientMechanism::class)]
class AnonymousClientMechanismTest extends TestCase
{
    public function testIdentity(): void
    {
        $mech = new AnonymousClientMechanism(new AnonymousCredentials());
        $this->assertSame(MechanismName::Anonymous, $mech->name());
        $this->assertSame(Role::Client, $mech->role());
        $this->assertFalse($mech->usesChannelBinding());
        $this->assertFalse($mech->isComplete());
    }

    public function testInitialResponseCarriesTraceInformation(): void
    {
        $mech = new AnonymousClientMechanism(new AnonymousCredentials('someone@example.com'));

        $ir = $mech->initialResponse();
        $this->assertTrue($ir->hasData());
        $this->assertSame('someone@example.com', $ir->octets());
        $this->assertTrue($mech->isComplete());
    }

    public function testInitialResponseIsEmptyButPresentWithoutTrace(): void
    {
        $mech = new AnonymousClientMechanism(new AnonymousCredentials());

        $ir = $mech->initialResponse();
        $this->assertTrue($ir->hasData());
        $this->assertSame('', $ir->octets());
    }

    public function testStepThrowsBecauseMechanismIsSingleShot(): void
    {
        $mech = new AnonymousClientMechanism(new AnonymousCredentials());
        $mech->initialResponse();

        $this->expectException(MechanismException::class);
        $mech->step(Challenge::none());
    }

    public function testConsumeAdditionalDataIsANoOp(): void
    {
        $mech = new AnonymousClientMechanism(new AnonymousCredentials());
        $mech->initialResponse();

        $mech->consumeAdditionalData(AdditionalData::none());
        $this->assertTrue($mech->isComplete());
    }
}
