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

namespace Horde\Sasl\Exception;

use Horde\Exception\DetailsTrait;
use Horde\Exception\HordeThrowable;
use RuntimeException;

/**
 * Base exception for all SASL errors.
 *
 * Extends the SPL RuntimeException and implements HordeThrowable so consumers can
 * catch broadly across Horde (getDetails()/setDetails() via DetailsTrait) without
 * inheriting from the discouraged Horde\Exception\HordeException base.
 *
 * Consumers catch this for any SASL failure, or a subclass for a specific mode.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
class SaslException extends RuntimeException implements HordeThrowable
{
    use DetailsTrait;
}
