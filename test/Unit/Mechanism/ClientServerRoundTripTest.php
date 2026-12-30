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
use Horde\Sasl\Credentials\PasswordCredentials;
use Horde\Sasl\Credentials\PlainSecret;
use Horde\Sasl\Data\AdditionalData;
use Horde\Sasl\Data\Challenge;
use Horde\Sasl\Data\Response;
use Horde\Sasl\Exception\AuthenticationFailedException;
use Horde\Sasl\Mechanism\DigestMd5ClientMechanism;
use Horde\Sasl\Mechanism\DigestMd5ServerMechanism;
use Horde\Sasl\Mechanism\ScramClientMechanism;
use Horde\Sasl\Mechanism\ScramServerMechanism;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Test\Stub\InMemoryPasswordLookup;
use Horde\Sasl\Test\Stub\InMemoryScramCredentialLookup;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * Drives the real client mechanism against the real server mechanism, with no
 * hand-computed expected octets — this is the strongest evidence the two
 * sides genuinely interoperate, not just that each matches a fixed RFC vector
 * in isolation.
 *
 * @author  Ralf Lang <ralf.lang@ralf-lang.de>
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */
#[CoversClass(DigestMd5ClientMechanism::class)]
#[CoversClass(DigestMd5ServerMechanism::class)]
#[CoversClass(ScramClientMechanism::class)]
#[CoversClass(ScramServerMechanism::class)]
class ClientServerRoundTripTest extends TestCase
{
    public function testDigestMd5RoundTripSucceeds(): void
    {
        $client = new DigestMd5ClientMechanism(
            new PasswordCredentials('chris', new PlainSecret('secret')),
            'imap',
            'elwood.innosoft.com',
        );
        $server = new DigestMd5ServerMechanism(
            new InMemoryPasswordLookup(['chris' => 'secret']),
            'imap',
            'elwood.innosoft.com',
            'elwood.innosoft.com',
        );

        $challenge1 = $server->initialChallenge();
        $response1 = $client->step(Challenge::bytes($challenge1->octets()));

        $challenge2 = $server->step(Response::bytes($response1->octets()));
        $this->assertFalse($server->isComplete());

        $response2 = $client->step(Challenge::bytes($challenge2->octets()));
        $this->assertTrue($client->isComplete());

        $challenge3 = $server->step(Response::bytes($response2->octets()));
        $this->assertFalse($challenge3->hasData());
        $this->assertTrue($server->isComplete());
        $this->assertSame('chris', $server->authorizationId());
    }

    public function testDigestMd5RoundTripFailsOnWrongPassword(): void
    {
        $client = new DigestMd5ClientMechanism(
            new PasswordCredentials('chris', new PlainSecret('wrong-password')),
            'imap',
            'elwood.innosoft.com',
        );
        $server = new DigestMd5ServerMechanism(
            new InMemoryPasswordLookup(['chris' => 'secret']),
            'imap',
            'elwood.innosoft.com',
            'elwood.innosoft.com',
        );

        $challenge1 = $server->initialChallenge();
        $response1 = $client->step(Challenge::bytes($challenge1->octets()));

        $this->expectException(AuthenticationFailedException::class);
        $server->step(Response::bytes($response1->octets()));
    }

    public function testScramSha256RoundTripSucceeds(): void
    {
        $client = new ScramClientMechanism(
            MechanismName::ScramSha256,
            new PasswordCredentials('user', new PlainSecret('pencil')),
        );
        $server = new ScramServerMechanism(
            MechanismName::ScramSha256,
            new InMemoryScramCredentialLookup([
                'user' => [
                    'password' => 'pencil',
                    'salt' => random_bytes(16),
                    'iterations' => 4096,
                ],
            ]),
        );

        $clientFirst = $client->initialResponse();
        $serverFirst = $server->step(Response::bytes($clientFirst->octets()));

        $clientFinal = $client->step(Challenge::bytes($serverFirst->octets()));
        $serverFinal = $server->step(Response::bytes($clientFinal->octets()));

        $this->assertTrue($server->isComplete());
        $this->assertFalse($serverFinal->hasData());
        $this->assertSame('user', $server->authorizationId());

        $client->consumeAdditionalData(AdditionalData::bytes($server->additionalData()->octets()));
        $this->assertTrue($client->isComplete());
    }

    public function testScramSha256PlusRoundTripDetectsChannelBindingMismatch(): void
    {
        $clientBinding = $this->bindingProvider('client-observed-tls-binding');
        $serverBinding = $this->bindingProvider('server-observed-tls-binding');

        $client = new ScramClientMechanism(
            MechanismName::ScramSha256Plus,
            new PasswordCredentials('user', new PlainSecret('pencil')),
            $clientBinding,
        );
        $server = new ScramServerMechanism(
            MechanismName::ScramSha256Plus,
            new InMemoryScramCredentialLookup([
                'user' => [
                    'password' => 'pencil',
                    'salt' => random_bytes(16),
                    'iterations' => 4096,
                ],
            ]),
            $serverBinding,
        );

        $clientFirst = $client->initialResponse();
        $serverFirst = $server->step(Response::bytes($clientFirst->octets()));
        $clientFinal = $client->step(Challenge::bytes($serverFirst->octets()));

        // The client and server disagree on the observed TLS channel binding
        // (as they would under a MITM/downgrade) — the server must reject.
        $this->expectException(AuthenticationFailedException::class);
        $server->step(Response::bytes($clientFinal->octets()));
    }

    public function testAdditionalScramPlusVariantsRoundTrip(): void
    {
        foreach ([
            MechanismName::ScramSha224Plus,
            MechanismName::ScramSha384Plus,
            MechanismName::ScramSha3_512Plus,
        ] as $mechanismName) {
            $binding = $this->bindingProvider('same-tls-binding');
            $client = new ScramClientMechanism(
                $mechanismName,
                new PasswordCredentials('user', new PlainSecret('pencil')),
                $binding,
            );
            $server = new ScramServerMechanism(
                $mechanismName,
                new InMemoryScramCredentialLookup([
                    'user' => [
                        'password' => 'pencil',
                        'salt' => random_bytes(16),
                        'iterations' => 4096,
                    ],
                ]),
                $binding,
            );

            $serverFirst = $server->step(
                Response::bytes($client->initialResponse()->octets()),
            );
            $clientFinal = $client->step(
                Challenge::bytes($serverFirst->octets()),
            );
            $server->step(Response::bytes($clientFinal->octets()));
            $client->consumeAdditionalData($server->additionalData());

            $this->assertTrue($client->isComplete(), $mechanismName->value);
            $this->assertTrue($server->isComplete(), $mechanismName->value);
        }
    }

    private function bindingProvider(string $data): ChannelBindingProvider
    {
        return new class ($data) implements ChannelBindingProvider {
            public function __construct(private readonly string $data) {}

            public function available(): array
            {
                return [ChannelBindingType::TlsExporter];
            }

            public function bindingData(ChannelBindingType $type): string
            {
                return $this->data;
            }
        };
    }
}
