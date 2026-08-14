<?php

declare(strict_types=1);

/**
 * Copyright 2026 Horde LLC (http://www.horde.org/)
 *
 * See the enclosed file LICENSE for license information (LGPL). If you
 * did not receive this file, see http://www.horde.org/licenses/lgpl21.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */

namespace Horde\Sasl\Data;

/**
 * Shared tri-state implementation for the RFC 4422 §3 octet payloads.
 *
 * A SASL data unit is one of three states:
 *   - none()  : absent. The mechanism produces no data at this step. Per
 *               RFC 4422 §5, a server-first mechanism's client MUST NOT send an
 *               initial response; a completed server exchange sends no further
 *               challenge.
 *   - empty() : present but zero-length. Distinct from none(): the wire must
 *               carry a placeholder (the "=" convention in the text profiles).
 *   - bytes() : present with octet content.
 *
 * The distinction between none() and empty() is the one base IMAP4rev1 (without
 * SASL-IR, RFC 4959) depends on: a mechanism may produce a real empty initial
 * response the adapter must still withhold when the wire cannot carry it.
 * Callers read presence with hasData() and content with octets().
 *
 * All octets are raw. Base64/BER/XML framing is the adapter's concern.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
trait OctetPayloadTrait
{
    private function __construct(
        private readonly bool $present,
        private readonly string $octets,
    ) {}

    /**
     * An absent payload — nothing to send at this step.
     */
    public static function none(): static
    {
        return new static(false, '');
    }

    /**
     * A present but zero-length payload.
     */
    public static function empty(): static
    {
        return new static(true, '');
    }

    /**
     * A present payload carrying octet content.
     *
     * @param string $octets Raw octets. Not base64-encoded.
     */
    public static function bytes(string $octets): static
    {
        return new static(true, $octets);
    }

    /**
     * Whether any payload is present.
     *
     * True for both empty() and bytes(); false only for none(). This is the
     * discriminator callers use to tell "send a zero-length placeholder" from
     * "send nothing at all".
     */
    public function hasData(): bool
    {
        return $this->present;
    }

    /**
     * The raw octets. Empty string for both empty() and none().
     */
    public function octets(): string
    {
        return $this->octets;
    }
}
