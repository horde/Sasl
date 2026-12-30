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

namespace Horde\Sasl\Test\Unit\Negotiation;

use Horde\Sasl\ChannelBinding\ChannelBindingProvider;
use Horde\Sasl\ChannelBinding\ChannelBindingType;
use Horde\Sasl\Credentials\AnonymousCredentials;
use Horde\Sasl\Credentials\ExternalCredentials;
use Horde\Sasl\Credentials\PasswordCredentials;
use Horde\Sasl\Credentials\PlainSecret;
use Horde\Sasl\Credentials\TokenCredentials;
use Horde\Sasl\Exception\UnsupportedMechanismException;
use Horde\Sasl\Mechanism\AnonymousClientMechanism;
use Horde\Sasl\Mechanism\CramMd5ClientMechanism;
use Horde\Sasl\Mechanism\ExternalClientMechanism;
use Horde\Sasl\Mechanism\LoginClientMechanism;
use Horde\Sasl\Mechanism\OAuthBearerClientMechanism;
use Horde\Sasl\Mechanism\PlainClientMechanism;
use Horde\Sasl\Mechanism\ScramClientMechanism;
use Horde\Sasl\Mechanism\Xoauth2ClientMechanism;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Negotiation\DefaultClientMechanismFactory;
use Horde\Sasl\Negotiation\Negotiator;
use Horde\Sasl\Negotiation\SaslPolicy;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * End-to-end negotiate -> create path against the stock client factory.
 *
 * @author  Ralf Lang <ralf.lang@ralf-lang.de>
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */
#[CoversClass(DefaultClientMechanismFactory::class)]
#[CoversClass(Negotiator::class)]
class DefaultClientMechanismFactoryTest extends TestCase
{
    public function testAvailableListsImplementedMechanisms(): void
    {
        $factory = new DefaultClientMechanismFactory();

        $this->assertSame(
            [
                MechanismName::Anonymous,
                MechanismName::Plain,
                MechanismName::Login,
                MechanismName::CramMd5,
                MechanismName::ScramSha1,
                MechanismName::ScramSha256,
                MechanismName::OAuthBearer,
                MechanismName::Xoauth2,
                MechanismName::External,
            ],
            $factory->available(),
        );
    }

    public function testSupportsRejectsNonPasswordCredentials(): void
    {
        $factory = new DefaultClientMechanismFactory();
        $credentials = new TokenCredentials('user', new PlainSecret('token'));

        $this->assertFalse($factory->supports(MechanismName::Plain, $credentials));
        $this->assertFalse($factory->supports(MechanismName::ScramSha256, $credentials));
    }

    public function testNegotiateThenCreatePicksStrongestScram(): void
    {
        $factory = new DefaultClientMechanismFactory();
        $credentials = new PasswordCredentials('user', new PlainSecret('pencil'));
        $policy = SaslPolicy::secureDefaults();
        $negotiator = new Negotiator();

        // Server advertises weaker and stronger mechanisms; the negotiator must
        // prefer a SCRAM variant over PLAIN under secureDefaults(). SCRAM-SHA-1
        // and SCRAM-SHA-256 share the same MechanismStrength::Scram tier, so on
        // a tie the server's advertised order decides (RFC-faithful; SHA-1 is
        // offered first here).
        $offered = ['PLAIN', 'SCRAM-SHA-1', 'SCRAM-SHA-256'];

        $selected = $negotiator->select($offered, $factory, $credentials, $policy, true);
        $this->assertSame(MechanismName::ScramSha1, $selected);

        $mechanism = $factory->create($selected, $credentials);
        $this->assertInstanceOf(ScramClientMechanism::class, $mechanism);
        $this->assertSame(MechanismName::ScramSha1, $mechanism->name());
    }

    public function testNegotiateThenCreatePrefersChannelBindingWhenOffered(): void
    {
        $binding = $this->channelBindingProvider();
        $factory = new DefaultClientMechanismFactory($binding);
        $credentials = new PasswordCredentials('user', new PlainSecret('pencil'));
        $policy = SaslPolicy::secureDefaults();
        $negotiator = new Negotiator();

        $offered = ['SCRAM-SHA-256', 'SCRAM-SHA-256-PLUS'];

        $selected = $negotiator->select($offered, $factory, $credentials, $policy, true);
        $this->assertSame(MechanismName::ScramSha256Plus, $selected);

        $mechanism = $factory->create($selected, $credentials);
        $this->assertInstanceOf(ScramClientMechanism::class, $mechanism);
        $this->assertTrue($mechanism->usesChannelBinding());
    }

    public function testNegotiateThenCreateFallsBackToPlainOverTls(): void
    {
        $factory = new DefaultClientMechanismFactory();
        $credentials = new PasswordCredentials('user', new PlainSecret('pencil'));
        $policy = SaslPolicy::legacyCompatible();
        $negotiator = new Negotiator();

        $offered = ['PLAIN'];

        $selected = $negotiator->select($offered, $factory, $credentials, $policy, true);
        $this->assertSame(MechanismName::Plain, $selected);

        $mechanism = $factory->create($selected, $credentials);
        $this->assertInstanceOf(PlainClientMechanism::class, $mechanism);
    }

    public function testCreateThrowsForUnsupportedCredentialShape(): void
    {
        $factory = new DefaultClientMechanismFactory();
        $credentials = new TokenCredentials('user', new PlainSecret('token'));

        $this->expectException(UnsupportedMechanismException::class);
        $factory->create(MechanismName::Plain, $credentials);
    }

    public function testCreatesLoginAndCramMd5FromPasswordCredentials(): void
    {
        $factory = new DefaultClientMechanismFactory();
        $credentials = new PasswordCredentials('user', new PlainSecret('pencil'));

        $this->assertInstanceOf(
            LoginClientMechanism::class,
            $factory->create(MechanismName::Login, $credentials),
        );
        $this->assertInstanceOf(
            CramMd5ClientMechanism::class,
            $factory->create(MechanismName::CramMd5, $credentials),
        );
    }

    public function testCreatesTokenMechanismsFromTokenCredentials(): void
    {
        $factory = new DefaultClientMechanismFactory();
        $credentials = new TokenCredentials('user', new PlainSecret('token'));

        $this->assertTrue($factory->supports(MechanismName::OAuthBearer, $credentials));
        $this->assertTrue($factory->supports(MechanismName::Xoauth2, $credentials));

        $this->assertInstanceOf(
            OAuthBearerClientMechanism::class,
            $factory->create(MechanismName::OAuthBearer, $credentials),
        );
        $this->assertInstanceOf(
            Xoauth2ClientMechanism::class,
            $factory->create(MechanismName::Xoauth2, $credentials),
        );
    }

    public function testCreatesExternalFromExternalCredentials(): void
    {
        $factory = new DefaultClientMechanismFactory();
        $credentials = new ExternalCredentials('kurt');

        $this->assertTrue($factory->supports(MechanismName::External, $credentials));
        $this->assertInstanceOf(
            ExternalClientMechanism::class,
            $factory->create(MechanismName::External, $credentials),
        );
    }

    public function testCreatesScramSha512FromPasswordCredentials(): void
    {
        $factory = new DefaultClientMechanismFactory(null, true);
        $credentials = new PasswordCredentials('user', new PlainSecret('pencil'));

        $mechanism = $factory->create(MechanismName::ScramSha512, $credentials);
        $this->assertInstanceOf(ScramClientMechanism::class, $mechanism);
        $this->assertSame(MechanismName::ScramSha512, $mechanism->name());
    }

    public function testDraftScramVariantsAreOptIn(): void
    {
        $factory = new DefaultClientMechanismFactory(null, true);

        $this->assertContains(MechanismName::ScramSha224, $factory->available());
        $this->assertContains(MechanismName::ScramSha384, $factory->available());
        $this->assertContains(MechanismName::ScramSha3_512, $factory->available());
        $this->assertTrue(
            $factory->supports(
                MechanismName::ScramSha3_512,
                new PasswordCredentials('user', new PlainSecret('pencil')),
            ),
        );
    }

    public function testCreatesAnonymousFromAnonymousCredentials(): void
    {
        $factory = new DefaultClientMechanismFactory();
        $credentials = new AnonymousCredentials('trace@example.com');

        $this->assertTrue($factory->supports(MechanismName::Anonymous, $credentials));
        $this->assertInstanceOf(
            AnonymousClientMechanism::class,
            $factory->create(MechanismName::Anonymous, $credentials),
        );
        $this->assertFalse($factory->supports(MechanismName::Anonymous, new ExternalCredentials()));
    }

    public function testCredentialShapesAreNotCrossCompatible(): void
    {
        $factory = new DefaultClientMechanismFactory();
        $password = new PasswordCredentials('user', new PlainSecret('pencil'));
        $token = new TokenCredentials('user', new PlainSecret('token'));
        $external = new ExternalCredentials();

        // A password credential cannot drive a token or EXTERNAL mechanism...
        $this->assertFalse($factory->supports(MechanismName::OAuthBearer, $password));
        $this->assertFalse($factory->supports(MechanismName::External, $password));
        // ...and a bearer token cannot drive EXTERNAL, nor vice versa.
        $this->assertFalse($factory->supports(MechanismName::External, $token));
        $this->assertFalse($factory->supports(MechanismName::OAuthBearer, $external));
    }

    public function testDigestMd5IsNotAvailableBecauseItNeedsConnectionContext(): void
    {
        $factory = new DefaultClientMechanismFactory();

        $this->assertNotContains(MechanismName::DigestMd5, $factory->available());
        $this->assertFalse(
            $factory->supports(
                MechanismName::DigestMd5,
                new PasswordCredentials('user', new PlainSecret('pencil')),
            ),
        );
    }

    private function channelBindingProvider(): ChannelBindingProvider
    {
        return new class implements ChannelBindingProvider {
            public function available(): array
            {
                return [ChannelBindingType::TlsExporter];
            }

            public function bindingData(ChannelBindingType $type): string
            {
                return 'fake-binding-data';
            }
        };
    }
}
