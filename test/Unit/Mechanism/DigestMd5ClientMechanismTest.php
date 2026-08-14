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
use Horde\Sasl\Exception\AuthenticationFailedException;
use Horde\Sasl\Exception\MechanismException;
use Horde\Sasl\Mechanism\DigestMd5ClientMechanism;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * @author  Ralf Lang <ralf.lang@ralf-lang.de>
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */
#[CoversClass(DigestMd5ClientMechanism::class)]
class DigestMd5ClientMechanismTest extends TestCase
{
    // RFC 2831 §4 IMAP example.
    private const CHALLENGE = 'realm="elwood.innosoft.com",nonce="OA6MG9tEQGm2hh",qop="auth",'
        . 'algorithm=md5-sess,charset=utf-8';
    private const CNONCE = 'OA6MHXh6VqTrRk';
    private const EXPECTED_RESPONSE = 'd388dad90d4bbd760a152321f2143af7';

    public function testIdentity(): void
    {
        $mech = $this->mechanism();
        $this->assertSame(MechanismName::DigestMd5, $mech->name());
        $this->assertSame(Role::Client, $mech->role());
        $this->assertFalse($mech->usesChannelBinding());
    }

    public function testInitialResponseIsNoneBecauseServerFirst(): void
    {
        $mech = $this->mechanism();
        $ir = $mech->initialResponse();

        $this->assertFalse($ir->hasData());
        $this->assertFalse($mech->isComplete());
    }

    public function testFirstStepMatchesRfc2831Vector(): void
    {
        $mech = $this->mechanism();
        $response = $mech->step(Challenge::bytes(self::CHALLENGE));

        $this->assertStringContainsString('response=' . self::EXPECTED_RESPONSE, $response->octets());
        $this->assertStringContainsString('username="chris"', $response->octets());
        $this->assertStringContainsString('realm="elwood.innosoft.com"', $response->octets());
        $this->assertStringContainsString('cnonce="' . self::CNONCE . '"', $response->octets());
        $this->assertFalse($mech->isComplete());
    }

    public function testSecondStepVerifiesRspAuthAndCompletes(): void
    {
        $mech = $this->mechanism();
        $mech->step(Challenge::bytes(self::CHALLENGE));

        // rspauth uses A2 without "AUTHENTICATE:"; computed independently here.
        $rspauth = $this->computeRspAuth();
        $final = $mech->step(Challenge::bytes('rspauth=' . $rspauth));

        // empty() is a *present* zero-length payload — distinct from none().
        $this->assertTrue($final->hasData());
        $this->assertSame('', $final->octets());
        $this->assertTrue($mech->isComplete());
    }

    public function testSecondStepRejectsWrongRspAuth(): void
    {
        $mech = $this->mechanism();
        $mech->step(Challenge::bytes(self::CHALLENGE));

        $this->expectException(AuthenticationFailedException::class);
        $mech->step(Challenge::bytes('rspauth=0000000000000000000000000000000'));
    }

    public function testSecondStepRequiresRspAuthDirective(): void
    {
        $mech = $this->mechanism();
        $mech->step(Challenge::bytes(self::CHALLENGE));

        $this->expectException(MechanismException::class);
        $mech->step(Challenge::bytes('qop=auth'));
    }

    public function testFirstChallengeRequiresNonce(): void
    {
        $mech = $this->mechanism();

        $this->expectException(MechanismException::class);
        $mech->step(Challenge::bytes('realm="example.com",qop="auth"'));
    }

    public function testThirdStepThrowsAfterCompletion(): void
    {
        $mech = $this->mechanism();
        $mech->step(Challenge::bytes(self::CHALLENGE));
        $mech->step(Challenge::bytes('rspauth=' . $this->computeRspAuth()));

        $this->expectException(MechanismException::class);
        $mech->step(Challenge::empty());
    }

    public function testConsumeAdditionalDataIsNoop(): void
    {
        $mech = $this->mechanism();
        $mech->consumeAdditionalData(AdditionalData::none());
        $this->assertTrue(true);
    }

    private function mechanism(): DigestMd5ClientMechanism
    {
        return new DigestMd5ClientMechanism(
            new PasswordCredentials('chris', new PlainSecret('secret')),
            'imap',
            'elwood.innosoft.com',
            self::CNONCE,
        );
    }

    private function computeRspAuth(): string
    {
        $a1 = pack('H32', md5('chris:elwood.innosoft.com:secret'))
            . ':OA6MG9tEQGm2hh:' . self::CNONCE;
        $a2 = ':imap/elwood.innosoft.com';

        return md5(
            md5($a1) . ':OA6MG9tEQGm2hh:00000001:' . self::CNONCE . ':auth:' . md5($a2),
        );
    }
}
