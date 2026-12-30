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

namespace Horde\Sasl\Exception;

/**
 * String preparation (SASLprep / PRECIS) failed.
 *
 * A username or password contained a codepoint the applicable profile
 * (RFC 4013 SASLprep, RFC 8265 UsernameCaseMapped) prohibits — for example an
 * unassigned or control character. Wraps the underlying horde/stringprep failure.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
class StringPrepException extends SaslException {}
