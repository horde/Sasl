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

use Horde\Sasl\Exception\ChannelBindingException;

/**
 * Supplies TLS channel-binding data to the SCRAM-*-PLUS mechanisms.
 *
 * The mechanism computes the GS2 header and the SCRAM `c=` value but never
 * touches a socket. The transport that owns the TLS connection implements this
 * interface and is injected into the mechanism. horde/socket_client does not
 * ship an implementation today, so the concrete provider lives in the adapter.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
interface ChannelBindingProvider
{
    /**
     * The binding types the live TLS connection can supply.
     *
     * @return list<ChannelBindingType>
     */
    public function available(): array;

    /**
     * The channel-binding data for the given type (RFC 5929 / RFC 9266).
     *
     * @param ChannelBindingType $type The binding to produce.
     *
     * @return string Raw binding data.
     *
     * @throws ChannelBindingException If the type is unavailable on this
     *                                 connection.
     */
    public function bindingData(ChannelBindingType $type): string;
}
