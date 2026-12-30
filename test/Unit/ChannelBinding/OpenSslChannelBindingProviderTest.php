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

namespace Horde\Sasl\Test\Unit\ChannelBinding;

use Horde\Sasl\ChannelBinding\OpenSslChannelBindingProvider;
use Horde\Sasl\Exception\ChannelBindingException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(OpenSslChannelBindingProvider::class)]
class OpenSslChannelBindingProviderTest extends TestCase
{
    public function testUnavailablePhpApiDoesNotExposeBindingTypes(): void
    {
        $stream = fopen('php://temp', 'r');
        self::assertIsResource($stream);

        $provider = new OpenSslChannelBindingProvider($stream);

        if (function_exists('openssl_get_channel_binding')) {
            self::markTestSkipped('The native channel-binding API is available.');
        }

        self::assertSame([], $provider->available());
    }

    public function testInvalidStreamIsRejected(): void
    {
        $this->expectException(ChannelBindingException::class);
        new OpenSslChannelBindingProvider('not-a-stream');
    }
}
