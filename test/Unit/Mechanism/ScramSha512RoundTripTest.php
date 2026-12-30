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
use Horde\Sasl\Data\Response;
use Horde\Sasl\Mechanism\ScramClientMechanism;
use Horde\Sasl\Mechanism\ScramServerMechanism;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Test\Stub\InMemoryScramCredentialLookup;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * SCRAM-SHA-512 has no IANA/RFC-published test vector, so this test verifies
 * the mechanism against an expected value computed independently in this
 * test (directly from PHP's `hash_pbkdf2()`/`hash_hmac()`/`hash()` following
 * the RFC 5802 §3 algorithm), not merely by round-tripping the library
 * against itself.
 *
 * @author  Ralf Lang <ralf.lang@ralf-lang.de>
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */
#[CoversClass(ScramClientMechanism::class)]
#[CoversClass(ScramServerMechanism::class)]
class ScramSha512RoundTripTest extends TestCase
{
    private const USER = 'user';
    private const PASSWORD = 'pencil';
    private const SALT = 'a-fixed-test-salt';
    private const ITERATIONS = 4096;
    private const CLIENT_NONCE = 'clientNonceFixedForTest01';
    private const SERVER_NONCE_SUFFIX = 'serverNonceFixedForTest02';

    /**
     * Independently computes the expected ClientProof/ServerSignature per
     * RFC 5802 §3, using raw hash primitives (not the library under test).
     *
     * @return array{clientFinal: string, serverFinal: string}
     */
    private function expectedVector(string $clientFirstBare, string $serverFirst): array
    {
        $saltedPassword = hash_pbkdf2('sha512', self::PASSWORD, self::SALT, self::ITERATIONS, 0, true);
        $clientKey = hash_hmac('sha512', 'Client Key', $saltedPassword, true);
        $storedKey = hash('sha512', $clientKey, true);
        $serverKey = hash_hmac('sha512', 'Server Key', $saltedPassword, true);

        $channelBinding = base64_encode('n,,');
        $clientFinalWithoutProof = 'c=' . $channelBinding . ',r=' . self::CLIENT_NONCE . self::SERVER_NONCE_SUFFIX;
        $authMessage = $clientFirstBare . ',' . $serverFirst . ',' . $clientFinalWithoutProof;

        $clientSignature = hash_hmac('sha512', $authMessage, $storedKey, true);
        $clientProof = $clientKey ^ $clientSignature;
        $serverSignature = hash_hmac('sha512', $authMessage, $serverKey, true);

        return [
            'clientFinal' => $clientFinalWithoutProof . ',p=' . base64_encode($clientProof),
            'serverFinal' => 'v=' . base64_encode($serverSignature),
        ];
    }

    public function testClientAndServerAgreeWithIndependentlyComputedVector(): void
    {
        $client = new ScramClientMechanism(
            MechanismName::ScramSha512,
            new PasswordCredentials(self::USER, new PlainSecret(self::PASSWORD)),
            null,
            self::CLIENT_NONCE,
        );
        $server = new ScramServerMechanism(
            MechanismName::ScramSha512,
            new InMemoryScramCredentialLookup([
                self::USER => [
                    'password' => self::PASSWORD,
                    'salt' => self::SALT,
                    'iterations' => self::ITERATIONS,
                ],
            ]),
            null,
            self::SERVER_NONCE_SUFFIX,
        );

        $clientFirst = $client->initialResponse()->octets();
        $this->assertSame('n,,n=' . self::USER . ',r=' . self::CLIENT_NONCE, $clientFirst);
        $clientFirstBare = 'n=' . self::USER . ',r=' . self::CLIENT_NONCE;

        $serverFirst = $server->step(Response::bytes($clientFirst))->octets();
        $this->assertSame(
            'r=' . self::CLIENT_NONCE . self::SERVER_NONCE_SUFFIX
            . ',s=' . base64_encode(self::SALT) . ',i=' . self::ITERATIONS,
            $serverFirst,
        );

        $expected = $this->expectedVector($clientFirstBare, $serverFirst);

        $clientFinal = $client->step(\Horde\Sasl\Data\Challenge::bytes($serverFirst))->octets();
        $this->assertSame($expected['clientFinal'], $clientFinal);

        $serverFinalResponse = $server->step(Response::bytes($clientFinal));
        $this->assertFalse($serverFinalResponse->hasData());
        $this->assertTrue($server->isComplete());
        $this->assertSame(self::USER, $server->authorizationId());
        $this->assertSame($expected['serverFinal'], $server->additionalData()->octets());

        $client->consumeAdditionalData(\Horde\Sasl\Data\AdditionalData::bytes($expected['serverFinal']));
        $this->assertTrue($client->isComplete());
    }

    public function testAdditionalHashVariantsRoundTrip(): void
    {
        foreach ([
            MechanismName::ScramSha224,
            MechanismName::ScramSha384,
            MechanismName::ScramSha3_512,
        ] as $mechanismName) {
            $client = new ScramClientMechanism(
                $mechanismName,
                new PasswordCredentials(self::USER, new PlainSecret(self::PASSWORD)),
                null,
                self::CLIENT_NONCE,
            );
            $server = new ScramServerMechanism(
                $mechanismName,
                new InMemoryScramCredentialLookup([
                    self::USER => [
                        'password' => self::PASSWORD,
                        'salt' => self::SALT,
                        'iterations' => self::ITERATIONS,
                    ],
                ]),
                null,
                self::SERVER_NONCE_SUFFIX,
            );

            $serverFirst = $server->step(
                Response::bytes($client->initialResponse()->octets()),
            );
            $clientFinal = $client->step(
                \Horde\Sasl\Data\Challenge::bytes($serverFirst->octets()),
            );
            $server->step(Response::bytes($clientFinal->octets()));
            $client->consumeAdditionalData($server->additionalData());

            $this->assertTrue($client->isComplete(), $mechanismName->value);
            $this->assertTrue($server->isComplete(), $mechanismName->value);
        }
    }
}
