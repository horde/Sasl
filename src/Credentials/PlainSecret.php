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

use SensitiveParameter;

/**
 * A Secret backed by an in-memory plaintext string.
 *
 * The simplest Secret: the caller already holds the plaintext (e.g. just decrypted
 * it from a session) and hands it over. The constructor argument is marked
 * #[SensitiveParameter] so it is redacted from stack traces.
 *
 * Callers with a secret still at rest should implement Secret directly so the
 * plaintext is only materialized inside reveal().
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class PlainSecret implements Secret
{
    public function __construct(
        #[SensitiveParameter]
        private readonly string $secret,
    ) {}

    public function reveal(): string
    {
        return $this->secret;
    }

    /**
     * Redact the secret from debug output.
     *
     * @return array<string, string>
     */
    public function __debugInfo(): array
    {
        return ['secret' => '********'];
    }
}
