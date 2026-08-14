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

namespace Horde\Sasl\Test\Unit;

use Horde\Sasl\Base64;
use Horde\Sasl\Exception\MechanismException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * @author  Ralf Lang <ralf.lang@ralf-lang.de>
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */
#[CoversClass(Base64::class)]
class Base64Test extends TestCase
{
    public function testEncodeOctets(): void
    {
        $this->assertSame('dGltAA==', Base64::encode("tim\0"));
    }

    public function testEncodeEmptyYieldsEqualsToken(): void
    {
        $this->assertSame('=', Base64::encode(''));
    }

    public function testDecodeToken(): void
    {
        $this->assertSame("tim\0", Base64::decode('dGltAA=='));
    }

    public function testDecodeEqualsTokenYieldsEmpty(): void
    {
        $this->assertSame('', Base64::decode('='));
    }

    public function testDecodeEmptyStringYieldsEmpty(): void
    {
        $this->assertSame('', Base64::decode(''));
    }

    public function testDecodeRejectsMalformedBase64(): void
    {
        $this->expectException(MechanismException::class);
        Base64::decode('not valid base64 !!!');
    }

    public function testRoundTrip(): void
    {
        $octets = random_bytes(64);
        $this->assertSame($octets, Base64::decode(Base64::encode($octets)));
    }
}
