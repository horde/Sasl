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

namespace Horde\Sasl\ChannelBinding;

use Horde\Sasl\Exception\ChannelBindingException;

/**
 * Reads channel binding data from a connected OpenSSL stream if the PHP
 * runtime advertises openssl_get_channel_binding() capability.
 */
final class OpenSslChannelBindingProvider implements ChannelBindingProvider
{
    /** @var resource */
    private $stream;

    /**
     * @param resource $stream A connected TLS stream.
     *
     * @throws ChannelBindingException If the value is not a stream resource.
     */
    public function __construct($stream)
    {
        if (!is_resource($stream)) {
            throw new ChannelBindingException(
                'OpenSSL channel binding requires a stream resource.'
            );
        }

        $this->stream = $stream;
    }

    public function available(): array
    {
        if (!$this->isSupported()) {
            return [];
        }

        return [
            ChannelBindingType::TlsExporter,
            ChannelBindingType::TlsServerEndPoint,
            ChannelBindingType::TlsUnique,
        ];
    }

    public function bindingData(ChannelBindingType $type): string
    {
        if (!$this->isSupported()) {
            throw new ChannelBindingException(
                'This PHP runtime does not provide OpenSSL channel binding.'
            );
        }
        $className = 'Openssl\\ChannelBindingType';
        $methodName = 'from';
        $nativeType = $className::$methodName($type->value);

        $functionName = 'openssl_get_channel_binding';
        // @phpstan-ignore callable.nonCallable (availability is checked by isSupported())
        $data = $functionName($this->stream, $nativeType);

        if (!is_string($data)) {
            throw new ChannelBindingException(
                $type->value . ' is not available on this TLS connection.'
            );
        }

        return $data;
    }

    private function isSupported(): bool
    {
        return function_exists('openssl_get_channel_binding')
            && enum_exists('Openssl\\ChannelBindingType', false);
    }
}
