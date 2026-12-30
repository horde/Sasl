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

use Horde\Sasl\ChannelBinding\ChannelBindingProvider;
use Horde\Sasl\ChannelBinding\ChannelBindingType;
use Horde\Sasl\Data\Response;
use Horde\Sasl\Exception\AuthenticationFailedException;
use Horde\Sasl\Exception\MechanismException;
use Horde\Sasl\Mechanism\ScramServerMechanism;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;
use Horde\Sasl\Test\Stub\InMemoryScramCredentialLookup;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * RFC 5802 §5 worked SHA-1 example, driven from the server side.
 *
 * @author  Ralf Lang <ralf.lang@ralf-lang.de>
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */
#[CoversClass(ScramServerMechanism::class)]
class ScramServerMechanismTest extends TestCase
{
    private const CLIENT_FIRST = 'n,,n=user,r=fyko+d2lbbFgONRv9qkxdawL';
    private const SERVER_FIRST = 'r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92,i=4096';
    private const CLIENT_FINAL = 'c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,'
        . 'p=v0X8v3Bz2T0CJGbJQyF0X+HI4Ts=';
    private const SERVER_FINAL = 'v=rmF9pqV8S7suAoZWja4dJRkFsKQ=';
    private const SERVER_NONCE = '3rfcNHYJY1ZVvWVs7j';

    public function testIdentity(): void
    {
        $mech = $this->mechanism();
        $this->assertSame(MechanismName::ScramSha1, $mech->name());
        $this->assertSame(Role::Server, $mech->role());
        $this->assertFalse($mech->usesChannelBinding());
    }

    public function testFullExchangeReproducesRfcVector(): void
    {
        $mech = $this->mechanism();

        $serverFirst = $mech->step(Response::bytes(self::CLIENT_FIRST));
        $this->assertSame(self::SERVER_FIRST, $serverFirst->octets());
        $this->assertFalse($mech->isComplete());

        $serverFinal = $mech->step(Response::bytes(self::CLIENT_FINAL));
        $this->assertFalse($serverFinal->hasData());
        $this->assertTrue($mech->isComplete());
        $this->assertSame('user', $mech->authorizationId());
        $this->assertSame(self::SERVER_FINAL, $mech->additionalData()->octets());
    }

    public function testWrongProofFails(): void
    {
        $mech = $this->mechanism();
        $mech->step(Response::bytes(self::CLIENT_FIRST));

        $this->expectException(AuthenticationFailedException::class);
        $mech->step(Response::bytes(
            'c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,'
            . 'p=' . base64_encode(str_repeat("\0", 20))
        ));
    }

    public function testNonceMismatchFails(): void
    {
        $mech = $this->mechanism();
        $mech->step(Response::bytes(self::CLIENT_FIRST));

        $this->expectException(AuthenticationFailedException::class);
        $mech->step(Response::bytes(
            'c=biws,r=wrong-nonce,'
            . 'p=v0X8v3Bz2T0CJGbJQyF0X+HI4Ts='
        ));
    }

    public function testUnknownUserFailsAtFirstStep(): void
    {
        $mech = $this->mechanism();

        $this->expectException(AuthenticationFailedException::class);
        $mech->step(Response::bytes('n,,n=nobody,r=fyko+d2lbbFgONRv9qkxdawL'));
    }

    public function testMalformedClientFirstThrows(): void
    {
        $mech = $this->mechanism();

        $this->expectException(MechanismException::class);
        $mech->step(Response::bytes('garbage'));
    }

    public function testChannelBindingMismatchFails(): void
    {
        $binding = new class implements ChannelBindingProvider {
            public function available(): array
            {
                return [ChannelBindingType::TlsServerEndPoint];
            }

            public function bindingData(ChannelBindingType $type): string
            {
                return 'expected-tls-binding-bytes';
            }
        };

        $mech = new ScramServerMechanism(
            MechanismName::ScramSha1Plus,
            new InMemoryScramCredentialLookup([
                'user' => [
                    'password' => 'pencil',
                    'salt' => base64_decode('QSXCR+Q6sek8bf92'),
                    'iterations' => 4096,
                ],
            ]),
            $binding,
            self::SERVER_NONCE,
        );

        $mech->step(Response::bytes('p=tls-server-end-point,,n=user,r=fyko+d2lbbFgONRv9qkxdawL'));

        $this->expectException(AuthenticationFailedException::class);
        // Client echoes a *different* binding than what the server's own
        // ChannelBindingProvider reports — simulating a stripped/downgraded
        // GS2 header.
        $mech->step(Response::bytes(
            'c=' . base64_encode('p=tls-server-end-point,,' . 'tampered-binding-bytes')
            . ',r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,'
            . 'p=v0X8v3Bz2T0CJGbJQyF0X+HI4Ts='
        ));
    }

    private function mechanism(): ScramServerMechanism
    {
        return new ScramServerMechanism(
            MechanismName::ScramSha1,
            new InMemoryScramCredentialLookup([
                'user' => [
                    'password' => 'pencil',
                    'salt' => base64_decode('QSXCR+Q6sek8bf92'),
                    'iterations' => 4096,
                ],
            ]),
            null,
            self::SERVER_NONCE,
        );
    }
}
