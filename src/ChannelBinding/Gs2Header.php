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

namespace Horde\Sasl\ChannelBinding;

/**
 * A GS2 header (RFC 5801 §4), as prepended by the SCRAM family.
 *
 * The header is `<gs2-cb-flag> "," [ "a=" saslname ] ","`, where the channel
 * binding flag is one of:
 *   - "n" : client does not support channel binding.
 *   - "y" : client supports channel binding but believes the server does not
 *           (downgrade-detection flag — the server verifies this against its own
 *           advertised -PLUS support).
 *   - "p=<type>" : channel binding in use, of the named type.
 *
 * The authzid, if present, is escaped per RFC 5801: "," -> "=2C", "=" -> "=3D".
 *
 * This value object builds the header text. The SCRAM mechanism combines it with
 * the channel-binding data to form the client-final `c=` attribute; it never
 * touches a socket.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class Gs2Header
{
    private function __construct(
        private readonly string $cbFlag,
        private readonly ?string $authzid,
    ) {}

    /**
     * Client does not support channel binding ("n" flag).
     */
    public static function noBinding(?string $authzid = null): self
    {
        return new self('n', $authzid);
    }

    /**
     * Client supports channel binding but the server did not advertise it ("y").
     */
    public static function bindingCapable(?string $authzid = null): self
    {
        return new self('y', $authzid);
    }

    /**
     * Channel binding in use of the given type ("p=<type>").
     */
    public static function binding(ChannelBindingType $type, ?string $authzid = null): self
    {
        return new self('p=' . $type->value, $authzid);
    }

    /**
     * The header as it appears on the wire, before base64 encoding.
     */
    public function __toString(): string
    {
        return $this->cbFlag . ',' . $this->encodedAuthzid() . ',';
    }

    /**
     * The `a=` authzid attribute body, escaped per RFC 5801, or empty.
     */
    private function encodedAuthzid(): string
    {
        if ($this->authzid === null || $this->authzid === '') {
            return '';
        }

        return 'a=' . strtr($this->authzid, [',' => '=2C', '=' => '=3D']);
    }
}
