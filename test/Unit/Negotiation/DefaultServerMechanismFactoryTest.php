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

use Horde\Sasl\Exception\UnsupportedMechanismException;
use Horde\Sasl\Mechanism\AnonymousServerMechanism;
use Horde\Sasl\Mechanism\CramMd5ServerMechanism;
use Horde\Sasl\Mechanism\LoginServerMechanism;
use Horde\Sasl\Mechanism\PlainServerMechanism;
use Horde\Sasl\Mechanism\ScramServerMechanism;
use Horde\Sasl\MechanismName;
use Horde\Sasl\Negotiation\DefaultServerMechanismFactory;
use Horde\Sasl\Test\Stub\InMemoryPasswordLookup;
use Horde\Sasl\Test\Stub\InMemoryScramCredentialLookup;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(DefaultServerMechanismFactory::class)]
class DefaultServerMechanismFactoryTest extends TestCase
{
    public function testAvailableListsImplementedMechanisms(): void
    {
        $factory = $this->factory();

        $this->assertSame(
            [
                MechanismName::Anonymous,
                MechanismName::Plain,
                MechanismName::Login,
                MechanismName::CramMd5,
                MechanismName::ScramSha1,
                MechanismName::ScramSha256,
            ],
            $factory->available(),
        );
    }

    public function testCreatesPasswordBackedMechanisms(): void
    {
        $factory = $this->factory();

        $this->assertInstanceOf(PlainServerMechanism::class, $factory->create(MechanismName::Plain));
        $this->assertInstanceOf(LoginServerMechanism::class, $factory->create(MechanismName::Login));
        $this->assertInstanceOf(CramMd5ServerMechanism::class, $factory->create(MechanismName::CramMd5));
    }

    public function testCreatesScramFamilyFromCredentialLookup(): void
    {
        $factory = $this->factory();

        $mechanism = $factory->create(MechanismName::ScramSha256);
        $this->assertInstanceOf(ScramServerMechanism::class, $mechanism);
        $this->assertSame(MechanismName::ScramSha256, $mechanism->name());
    }

    public function testCreatesScramSha512(): void
    {
        $factory = $this->factory(true);

        $mechanism = $factory->create(MechanismName::ScramSha512);
        $this->assertInstanceOf(ScramServerMechanism::class, $mechanism);
        $this->assertSame(MechanismName::ScramSha512, $mechanism->name());
    }

    public function testDraftScramVariantsAreOptIn(): void
    {
        $factory = $this->factory(true);

        $this->assertContains(MechanismName::ScramSha224, $factory->available());
        $this->assertContains(MechanismName::ScramSha384, $factory->available());
        $this->assertContains(MechanismName::ScramSha3_512, $factory->available());
    }

    public function testCreatesAnonymous(): void
    {
        $factory = $this->factory();

        $mechanism = $factory->create(MechanismName::Anonymous);
        $this->assertInstanceOf(AnonymousServerMechanism::class, $mechanism);
    }

    public function testCreateThrowsForUnimplementedMechanism(): void
    {
        $factory = $this->factory();

        $this->expectException(UnsupportedMechanismException::class);
        $factory->create(MechanismName::DigestMd5);
    }

    public function testScramPlusRequiresBindingProvider(): void
    {
        $factory = $this->factory();

        $this->expectException(UnsupportedMechanismException::class);
        $factory->create(MechanismName::ScramSha256Plus);
    }

    private function factory(bool $includeDraftMechanisms = false): DefaultServerMechanismFactory
    {
        return new DefaultServerMechanismFactory(
            new InMemoryPasswordLookup(['tim' => 'tanstaaftanstaaf']),
            new InMemoryScramCredentialLookup([
                'user' => [
                    'password' => 'pencil',
                    'salt' => base64_decode('QSXCR+Q6sek8bf92'),
                    'iterations' => 4096,
                ],
            ]),
            null,
            $includeDraftMechanisms,
        );
    }
}
