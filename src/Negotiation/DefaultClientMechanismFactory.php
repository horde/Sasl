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

namespace Horde\Sasl\Negotiation;

use Horde\Sasl\ChannelBinding\ChannelBindingProvider;
use Horde\Sasl\ClientMechanism;
use Horde\Sasl\Credentials\AnonymousCredentials;
use Horde\Sasl\Credentials\Credentials;
use Horde\Sasl\Credentials\ExternalCredentials;
use Horde\Sasl\Credentials\PasswordCredentials;
use Horde\Sasl\Credentials\TokenCredentials;
use Horde\Sasl\Exception\UnsupportedMechanismException;
use Horde\Sasl\Mechanism\AnonymousClientMechanism;
use Horde\Sasl\Mechanism\CramMd5ClientMechanism;
use Horde\Sasl\Mechanism\ExternalClientMechanism;
use Horde\Sasl\Mechanism\LoginClientMechanism;
use Horde\Sasl\Mechanism\OAuthBearerClientMechanism;
use Horde\Sasl\Mechanism\PlainClientMechanism;
use Horde\Sasl\Mechanism\ScramClientMechanism;
use Horde\Sasl\Mechanism\Xoauth2ClientMechanism;
use Horde\Sasl\MechanismName;

/**
 * The stock {@see ClientMechanismFactory} built from the mechanisms this
 * library currently implements.
 *
 * PLAIN, LOGIN, CRAM-MD5, and the SCRAM-SHA-1/256 (and -PLUS) variants are all
 * driven by {@see PasswordCredentials}; OAUTHBEARER and XOAUTH2 are driven by
 * {@see TokenCredentials}; EXTERNAL is driven by {@see ExternalCredentials}.
 *
 * DIGEST-MD5 is deliberately not wired in here: it needs the protocol service
 * name and target hostname to build its `digest-uri`, and neither
 * {@see Credentials} nor this factory's `create()` signature has room for that
 * connection context (see {@see \Horde\Sasl\Mechanism\DigestMd5ClientMechanism}).
 * Callers needing DIGEST-MD5 construct it directly instead of going through
 * this factory.
 *
 * @author   Ralf Lang <ralf.lang@ralf-lang.de>
 * @category Horde
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 * @package  Sasl
 */
final class DefaultClientMechanismFactory implements ClientMechanismFactory
{
    public function __construct(
        private readonly ?ChannelBindingProvider $binding = null,
        private readonly bool $includeDraftMechanisms = false,
    ) {}

    public function available(): array
    {
        $mechanisms = [
            MechanismName::Anonymous,
            MechanismName::Plain,
            MechanismName::Login,
            MechanismName::CramMd5,
            MechanismName::ScramSha1,
        ];

        if ($this->hasChannelBinding()) {
            $mechanisms[] = MechanismName::ScramSha1Plus;
        }
        $mechanisms[] = MechanismName::ScramSha256;
        if ($this->hasChannelBinding()) {
            $mechanisms[] = MechanismName::ScramSha256Plus;
        }

        if ($this->includeDraftMechanisms) {
            $draft = [
                MechanismName::ScramSha512,
                MechanismName::ScramSha224,
                MechanismName::ScramSha384,
                MechanismName::ScramSha3_512,
            ];
            if ($this->hasChannelBinding()) {
                array_push(
                    $draft,
                    MechanismName::ScramSha512Plus,
                    MechanismName::ScramSha224Plus,
                    MechanismName::ScramSha384Plus,
                    MechanismName::ScramSha3_512Plus,
                );
            }
            array_push($mechanisms, ...$draft);
        }

        return array_merge(
            $mechanisms,
            [
                MechanismName::OAuthBearer,
                MechanismName::Xoauth2,
                MechanismName::External,
            ],
        );
    }

    public function supports(MechanismName $mechanism, Credentials $credentials): bool
    {
        return match ($mechanism) {
            MechanismName::Plain,
            MechanismName::Login,
            MechanismName::CramMd5,
            MechanismName::ScramSha1,
            MechanismName::ScramSha256 => $credentials instanceof PasswordCredentials,
            MechanismName::ScramSha1Plus,
            MechanismName::ScramSha256Plus => $this->hasChannelBinding()
                && $credentials instanceof PasswordCredentials,
            MechanismName::ScramSha512 => $this->includeDraftMechanisms
                && in_array($mechanism, $this->available(), true)
                && $credentials instanceof PasswordCredentials,
            MechanismName::ScramSha224,
            MechanismName::ScramSha384,
            MechanismName::ScramSha3_512 => $this->includeDraftMechanisms
                && in_array($mechanism, $this->available(), true)
                && $credentials instanceof PasswordCredentials,
            MechanismName::ScramSha512Plus,
            MechanismName::ScramSha224Plus,
            MechanismName::ScramSha384Plus,
            MechanismName::ScramSha3_512Plus => $this->includeDraftMechanisms
                && $this->hasChannelBinding()
                && in_array($mechanism, $this->available(), true)
                && $credentials instanceof PasswordCredentials,
            MechanismName::OAuthBearer,
            MechanismName::Xoauth2 => $credentials instanceof TokenCredentials,
            MechanismName::External => $credentials instanceof ExternalCredentials,
            MechanismName::Anonymous => $credentials instanceof AnonymousCredentials,
            default => false,
        };
    }

    public function create(
        MechanismName $mechanism,
        Credentials $credentials,
        ?ChannelBindingProvider $binding = null,
    ): ClientMechanism {
        if (
            !$this->supports($mechanism, $credentials)
            || !in_array($mechanism, $this->available(), true)
        ) {
            throw new UnsupportedMechanismException(
                $mechanism->value . ' cannot be constructed by this factory with the given credentials.'
            );
        }

        return match ($mechanism) {
            MechanismName::Anonymous => new AnonymousClientMechanism($this->asAnonymous($credentials)),
            MechanismName::Plain => new PlainClientMechanism($this->asPassword($credentials)),
            MechanismName::Login => new LoginClientMechanism($this->asPassword($credentials)),
            MechanismName::CramMd5 => new CramMd5ClientMechanism($this->asPassword($credentials)),
            MechanismName::ScramSha1,
            MechanismName::ScramSha1Plus,
            MechanismName::ScramSha256,
            MechanismName::ScramSha256Plus,
            MechanismName::ScramSha512,
            MechanismName::ScramSha512Plus,
            MechanismName::ScramSha224,
            MechanismName::ScramSha224Plus,
            MechanismName::ScramSha384,
            MechanismName::ScramSha384Plus,
            MechanismName::ScramSha3_512,
            MechanismName::ScramSha3_512Plus => new ScramClientMechanism(
                $mechanism,
                $this->asPassword($credentials),
                $binding ?? $this->binding,
            ),
            MechanismName::OAuthBearer => new OAuthBearerClientMechanism($this->asToken($credentials)),
            MechanismName::Xoauth2 => new Xoauth2ClientMechanism($this->asToken($credentials)),
            MechanismName::External => new ExternalClientMechanism($this->asExternal($credentials)),
            // DIGEST-MD5 needs connection context (realm/host/service) this
            // factory does not have; supports() already returns false for it,
            // so this arm is unreachable at runtime but keeps the match
            // exhaustive for static analysis.
            MechanismName::DigestMd5 => throw new UnsupportedMechanismException(
                $mechanism->value . ' requires connection context; construct DigestMd5ClientMechanism directly.'
            ),
        };
    }

    /** Narrow to PasswordCredentials; supports() has already verified the shape. */
    private function asPassword(Credentials $credentials): PasswordCredentials
    {
        assert($credentials instanceof PasswordCredentials);

        return $credentials;
    }

    /** Narrow to TokenCredentials; supports() has already verified the shape. */
    private function asToken(Credentials $credentials): TokenCredentials
    {
        assert($credentials instanceof TokenCredentials);

        return $credentials;
    }

    /** Narrow to ExternalCredentials; supports() has already verified the shape. */
    private function asExternal(Credentials $credentials): ExternalCredentials
    {
        assert($credentials instanceof ExternalCredentials);

        return $credentials;
    }

    /** Narrow to AnonymousCredentials; supports() has already verified the shape. */
    private function asAnonymous(Credentials $credentials): AnonymousCredentials
    {
        assert($credentials instanceof AnonymousCredentials);

        return $credentials;
    }

    private function hasChannelBinding(): bool
    {
        return $this->binding !== null && $this->binding->available() !== [];
    }
}
