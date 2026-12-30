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
use Horde\Sasl\Exception\AuthenticationFailedException;
use Horde\Sasl\Exception\MechanismException;
use Horde\Sasl\Mechanism\DigestMd5ServerMechanism;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;
use Horde\Sasl\Test\Stub\InMemoryPasswordLookup;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * RFC 2831 §4 IMAP example, driven from the server side.
 *
 * @author  Ralf Lang <ralf.lang@ralf-lang.de>
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */
#[CoversClass(DigestMd5ServerMechanism::class)]
class DigestMd5ServerMechanismTest extends TestCase
{
    private const NONCE = 'OA6MG9tEQGm2hh';
    private const CNONCE = 'OA6MHXh6VqTrRk';
    private const DIGEST_RESPONSE = 'd388dad90d4bbd760a152321f2143af7';
    private const CLIENT_RESPONSE = 'username="chris",realm="elwood.innosoft.com",nonce="' . self::NONCE . '",'
        . 'cnonce="' . self::CNONCE . '",nc=00000001,qop=auth,'
        . 'digest-uri="imap/elwood.innosoft.com",response=' . self::DIGEST_RESPONSE . ',charset=utf-8';

    public function testIdentity(): void
    {
        $mech = $this->mechanism();
        $this->assertSame(MechanismName::DigestMd5, $mech->name());
        $this->assertSame(Role::Server, $mech->role());
        $this->assertFalse($mech->usesChannelBinding());
    }

    public function testInitialChallengeCarriesRealmNonceAndQop(): void
    {
        $mech = $this->mechanism();
        $challenge = $mech->initialChallenge();

        $this->assertStringContainsString('realm="elwood.innosoft.com"', $challenge->octets());
        $this->assertStringContainsString('nonce="' . self::NONCE . '"', $challenge->octets());
        $this->assertStringContainsString('qop="auth"', $challenge->octets());
        $this->assertStringContainsString('algorithm=md5-sess', $challenge->octets());
    }

    public function testFirstStepAcceptsRfcVectorAndReturnsRspAuth(): void
    {
        $mech = $this->mechanism();
        $mech->initialChallenge();

        $challenge = $mech->step(Response::bytes(self::CLIENT_RESPONSE));

        $this->assertStringStartsWith('rspauth=', $challenge->octets());
        $this->assertSame('rspauth=' . $this->computeRspAuth(), $challenge->octets());
        $this->assertFalse($mech->isComplete());
    }

    public function testSecondStepWithEmptyResponseCompletes(): void
    {
        $mech = $this->mechanism();
        $mech->step(Response::bytes(self::CLIENT_RESPONSE));

        $final = $mech->step(Response::empty());

        $this->assertFalse($final->hasData());
        $this->assertTrue($mech->isComplete());
        $this->assertSame('chris', $mech->authorizationId());
    }

    public function testSecondStepRejectsNonEmptyResponse(): void
    {
        $mech = $this->mechanism();
        $mech->step(Response::bytes(self::CLIENT_RESPONSE));

        $this->expectException(MechanismException::class);
        $mech->step(Response::bytes('unexpected'));
    }

    public function testStepRejectsWrongDigest(): void
    {
        $mech = $this->mechanism();
        $tampered = str_replace(self::DIGEST_RESPONSE, str_repeat('0', 32), self::CLIENT_RESPONSE);

        $this->expectException(AuthenticationFailedException::class);
        $mech->step(Response::bytes($tampered));
    }

    public function testStepRejectsWrongNonce(): void
    {
        $mech = $this->mechanism();
        $tampered = str_replace(self::NONCE, 'wrong-nonce', self::CLIENT_RESPONSE);

        $this->expectException(AuthenticationFailedException::class);
        $mech->step(Response::bytes($tampered));
    }

    public function testStepRejectsMismatchedDigestUri(): void
    {
        $mech = $this->mechanism();
        $tampered = str_replace(
            'digest-uri="imap/elwood.innosoft.com"',
            'digest-uri="smtp/evil.example.com"',
            self::CLIENT_RESPONSE,
        );

        $this->expectException(MechanismException::class);
        $mech->step(Response::bytes($tampered));
    }

    public function testStepRejectsMissingDirective(): void
    {
        $mech = $this->mechanism();

        $this->expectException(MechanismException::class);
        $mech->step(Response::bytes('username="chris"'));
    }

    public function testThirdStepThrowsAfterCompletion(): void
    {
        $mech = $this->mechanism();
        $mech->step(Response::bytes(self::CLIENT_RESPONSE));
        $mech->step(Response::empty());

        $this->expectException(MechanismException::class);
        $mech->step(Response::empty());
    }

    public function testAuthorizationIdThrowsBeforeCompletion(): void
    {
        $mech = $this->mechanism();
        $this->expectException(MechanismException::class);
        $mech->authorizationId();
    }

    private function mechanism(): DigestMd5ServerMechanism
    {
        return new DigestMd5ServerMechanism(
            new InMemoryPasswordLookup(['chris' => 'secret']),
            'imap',
            'elwood.innosoft.com',
            'elwood.innosoft.com',
            self::NONCE,
        );
    }

    private function computeRspAuth(): string
    {
        $a1 = pack('H32', md5('chris:elwood.innosoft.com:secret'))
            . ':' . self::NONCE . ':' . self::CNONCE;
        $a2 = ':imap/elwood.innosoft.com';

        return md5(
            md5($a1) . ':' . self::NONCE . ':00000001:' . self::CNONCE . ':auth:' . md5($a2),
        );
    }
}
