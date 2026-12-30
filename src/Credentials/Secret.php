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

namespace Horde\Sasl\Credentials;

/**
 * A secret revealed at the point of use.
 *
 * Wraps a password or token so the caller controls when the plaintext is
 * materialized and so the value is not exposed by a default var_dump or stack
 * trace. This is not storage — the caller decrypts from wherever it keeps the
 * secret and constructs a Secret at authentication time.
 *
 * Implementations should keep reveal() side-effect free and repeatable within a
 * single authentication (a mechanism may read it more than once).
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
interface Secret
{
    /**
     * The plaintext secret. Never log the return value.
     */
    public function reveal(): string;
}
