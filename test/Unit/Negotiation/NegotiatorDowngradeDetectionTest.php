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

namespace Horde\Sasl\Test\Unit\Negotiation;

use Horde\Sasl\Credentials\PasswordCredentials;
use Horde\Sasl\Credentials\PlainSecret;
use Horde\Sasl\Exception\DowngradeDetectedException;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Negotiation\DefaultClientMechanismFactory;
use Horde\Sasl\Negotiation\Negotiator;
use Horde\Sasl\Negotiation\SaslPolicy;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * Trust-on-first-use downgrade-attack detection in Negotiator::select().
 *
 * @author  Ralf Lang <ralf.lang@ralf-lang.de>
 * @license http://www.horde.org/licenses/lgpl21 LGPL 2.1
 */
#[CoversClass(Negotiator::class)]
class NegotiatorDowngradeDetectionTest extends TestCase
{
    public function testNullPinnedMechanismsDisablesDetection(): void
    {
        $negotiator = new Negotiator();
        $factory = new DefaultClientMechanismFactory();
        $credentials = new PasswordCredentials('user', new PlainSecret('pencil'));
        $policy = SaslPolicy::legacyCompatible();

        // No pinned set given: PLAIN is selected without any downgrade check.
        $selected = $negotiator->select(['PLAIN'], $factory, $credentials, $policy, true);
        $this->assertSame(MechanismName::Plain, $selected);
    }

    public function testEmptyPinnedMechanismsDoesNotThrow(): void
    {
        $negotiator = new Negotiator();
        $factory = new DefaultClientMechanismFactory();
        $credentials = new PasswordCredentials('user', new PlainSecret('pencil'));
        $policy = SaslPolicy::legacyCompatible();

        $selected = $negotiator->select(['PLAIN'], $factory, $credentials, $policy, true, []);
        $this->assertSame(MechanismName::Plain, $selected);
    }

    public function testMatchingPinnedMechanismDoesNotThrow(): void
    {
        $negotiator = new Negotiator();
        $factory = new DefaultClientMechanismFactory();
        $credentials = new PasswordCredentials('user', new PlainSecret('pencil'));
        $policy = SaslPolicy::secureDefaults();

        $selected = $negotiator->select(
            ['SCRAM-SHA-256'],
            $factory,
            $credentials,
            $policy,
            true,
            ['SCRAM-SHA-256'],
        );
        $this->assertSame(MechanismName::ScramSha256, $selected);
    }

    public function testStrippedStrongMechanismIsDetectedAsDowngrade(): void
    {
        $negotiator = new Negotiator();
        $factory = new DefaultClientMechanismFactory();
        $credentials = new PasswordCredentials('user', new PlainSecret('pencil'));
        $policy = SaslPolicy::legacyCompatible();

        // This server previously offered SCRAM-SHA-256, but the live
        // advertisement only has PLAIN — as if a MITM stripped the capability
        // response pre-TLS.
        $this->expectException(DowngradeDetectedException::class);
        $negotiator->select(
            ['PLAIN'],
            $factory,
            $credentials,
            $policy,
            true,
            ['PLAIN', 'SCRAM-SHA-256'],
        );
    }

    public function testStrippedChannelBindingIsDetectedAsDowngrade(): void
    {
        $negotiator = new Negotiator();
        $factory = new DefaultClientMechanismFactory();
        $credentials = new PasswordCredentials('user', new PlainSecret('pencil'));
        $policy = SaslPolicy::secureDefaults();

        // Previously offered the -PLUS variant; the live list only has the
        // non-channel-bound SCRAM — same strength tier, weaker guarantee.
        $this->expectException(DowngradeDetectedException::class);
        $negotiator->select(
            ['SCRAM-SHA-256'],
            $factory,
            $credentials,
            $policy,
            true,
            ['SCRAM-SHA-256-PLUS'],
        );
    }

    public function testPinnedMechanismUnknownToThisBuildIsIgnored(): void
    {
        $negotiator = new Negotiator();
        $factory = new DefaultClientMechanismFactory();
        $credentials = new PasswordCredentials('user', new PlainSecret('pencil'));
        $policy = SaslPolicy::legacyCompatible();

        // 'BOGUS-MECHANISM' does not decode to a MechanismName at all, so it
        // is silently ignored rather than tripping the downgrade check.
        $selected = $negotiator->select(
            ['PLAIN'],
            $factory,
            $credentials,
            $policy,
            true,
            ['BOGUS-MECHANISM'],
        );
        $this->assertSame(MechanismName::Plain, $selected);
    }

    public function testPinnedMechanismNotSupportedByThisBuildIsIgnored(): void
    {
        $negotiator = new Negotiator();
        $factory = new DefaultClientMechanismFactory();
        $credentials = new PasswordCredentials('user', new PlainSecret('pencil'));
        $policy = SaslPolicy::legacyCompatible();

        // DIGEST-MD5 decodes fine but is never in DefaultClientMechanismFactory's
        // available() list (needs connection context), so it must not count
        // as a pinned mechanism this build could have selected.
        $selected = $negotiator->select(
            ['PLAIN'],
            $factory,
            $credentials,
            $policy,
            true,
            ['DIGEST-MD5'],
        );
        $this->assertSame(MechanismName::Plain, $selected);
    }
}
