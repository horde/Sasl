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

use Horde\Sasl\Credentials\PasswordCredentials;
use Horde\Sasl\Credentials\PlainSecret;
use Horde\Sasl\Data\AdditionalData;
use Horde\Sasl\Data\Challenge;
use Horde\Sasl\Exception\AuthenticationFailedException;
use Horde\Sasl\Exception\MechanismException;
use Horde\Sasl\Mechanism\ScramClientMechanism;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Role;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * SCRAM-SHA-256 exercised against the RFC 7677 §5 test vector.
 *
 * @author  Ralf Lang <ralf.lang@ralf-lang.de>
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */
#[CoversClass(ScramClientMechanism::class)]
class ScramClientMechanismTest extends TestCase
{
    /** RFC 7677 §5 client nonce. */
    private const CLIENT_NONCE = 'rOprNGfwEbeRWgbNEkqO';

    /** RFC 7677 §5 server-first-message. */
    private const SERVER_FIRST
        = 'r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,'
        . 's=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096';

    /** RFC 7677 §5 client-final-message. */
    private const CLIENT_FINAL
        = 'c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,'
        . 'p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=';

    /** RFC 7677 §5 server-final-message. */
    private const SERVER_FINAL = 'v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=';

    public function testIdentity(): void
    {
        $mech = $this->mechanism();
        $this->assertSame(MechanismName::ScramSha256, $mech->name());
        $this->assertSame(Role::Client, $mech->role());
        $this->assertFalse($mech->usesChannelBinding());
    }

    public function testClientFirstMessageMatchesRfcVector(): void
    {
        $ir = $this->mechanism()->initialResponse();
        $this->assertSame('n,,n=user,r=' . self::CLIENT_NONCE, $ir->octets());
    }

    public function testClientFinalMessageMatchesRfcVector(): void
    {
        $mech = $this->mechanism();
        $mech->initialResponse();
        $response = $mech->step(Challenge::bytes(self::SERVER_FIRST));
        $this->assertSame(self::CLIENT_FINAL, $response->octets());
    }

    public function testServerSignatureVerifies(): void
    {
        $mech = $this->mechanism();
        $mech->initialResponse();
        $mech->step(Challenge::bytes(self::SERVER_FIRST));
        $mech->consumeAdditionalData(AdditionalData::bytes(self::SERVER_FINAL));
        $this->assertTrue($mech->isComplete());
    }

    public function testWrongServerSignatureIsRejected(): void
    {
        $mech = $this->mechanism();
        $mech->initialResponse();
        $mech->step(Challenge::bytes(self::SERVER_FIRST));

        $this->expectException(AuthenticationFailedException::class);
        $mech->consumeAdditionalData(
            AdditionalData::bytes('v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='),
        );
    }

    public function testServerErrorIsRejected(): void
    {
        $mech = $this->mechanism();
        $mech->initialResponse();
        $mech->step(Challenge::bytes(self::SERVER_FIRST));

        $this->expectException(AuthenticationFailedException::class);
        $mech->consumeAdditionalData(AdditionalData::bytes('e=invalid-proof'));
    }

    public function testServerNonceMustExtendClientNonce(): void
    {
        $mech = $this->mechanism();
        $mech->initialResponse();

        $this->expectException(AuthenticationFailedException::class);
        $mech->step(Challenge::bytes('r=differentNonce,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096'));
    }

    public function testTooHighIterationCountIsRejected(): void
    {
        $mech = $this->mechanism();
        $mech->initialResponse();
        $tooHigh = 'i=' . (ScramClientMechanism::MAX_ITERATIONS + 1);

        $this->expectException(MechanismException::class);
        $this->expectExceptionMessage('iteration count');
        $mech->step(Challenge::bytes(str_replace('i=4096', $tooHigh, self::SERVER_FIRST)));
    }

    private function mechanism(): ScramClientMechanism
    {
        return new ScramClientMechanism(
            MechanismName::ScramSha256,
            new PasswordCredentials('user', new PlainSecret('pencil')),
            null,
            self::CLIENT_NONCE,
        );
    }
}
