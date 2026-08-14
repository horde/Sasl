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
 * TLS channel-binding types (RFC 5929, RFC 9266).
 *
 * The backing value is the binding name as it appears in the SCRAM GS2 header
 * (`p=<type>`). The channel-binding provider supplied by the transport reports
 * which of these the live TLS connection can produce.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
enum ChannelBindingType: string
{
    /**
     * RFC 5929. Hash of the server's TLS certificate. Widely available and safe
     * across TLS versions — the recommended default where -PLUS is offered.
     */
    case TlsServerEndPoint = 'tls-server-end-point';

    /**
     * RFC 9266. TLS 1.3 exporter-derived binding. Preferred on TLS 1.3, where
     * tls-unique is not available.
     */
    case TlsExporter = 'tls-exporter';

    /**
     * RFC 5929. Bound to the TLS Finished message. Broken under TLS 1.3 and
     * unsafe before RFC 7627 (extended master secret) — avoid for new work.
     */
    case TlsUnique = 'tls-unique';
}
