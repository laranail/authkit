<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Tests\Support;

use RuntimeException;
use OpenSSLAsymmetricKey;

/**
 * A WebAuthn authenticator in PHP, so the passkey ceremonies run end to end in a test.
 *
 * It answers as a platform authenticator that verified its user: `none` attestation, an ES256
 * key pair generated for each instance, and the UP and UV flags set. Nothing here is a fixture --
 * the key, the credential id and every signature are produced when the test runs.
 */
final class SoftwareAuthenticator
{
    private const int FLAG_USER_PRESENT = 0x01;

    private const int FLAG_USER_VERIFIED = 0x04;

    private const int FLAG_ATTESTED_CREDENTIAL = 0x40;

    private OpenSSLAsymmetricKey $key;

    private string $credentialId;

    private ?string $userHandle = null;

    private int $signCount = 0;

    /** @param string $origin the origin a browser would report: one of `passkeys.allowed_origins` */
    public function __construct(private string $origin, private bool $userVerified = true)
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);

        if ($key === false) {
            throw new RuntimeException('OpenSSL could not generate a P-256 key.');
        }

        $this->key = $key;
        $this->credentialId = random_bytes(32);
    }

    /** A different key of the same shape, to sign an assertion this authenticator could not have made. */
    public static function strangerKey(): OpenSSLAsymmetricKey
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);

        return $key !== false ? $key : throw new RuntimeException('OpenSSL could not generate a P-256 key.');
    }

    /**
     * Answer `navigator.credentials.create()` for options the server issued.
     *
     * @param array<string, mixed> $options the `publicKey` options, as the server sent them
     *
     * @return array<string, mixed>
     */
    public function register(array $options): array
    {
        $rpId = (string) $options['rp']['id'];
        $this->userHandle = self::fromBase64Url((string) $options['user']['id']);

        $authData = $this->authenticatorData($rpId, self::FLAG_ATTESTED_CREDENTIAL)
            . str_repeat("\0", 16)                       // AAGUID: none
            . pack('n', strlen($this->credentialId))
            . $this->credentialId
            . $this->coseKey();

        $attestation = self::cborMap(['fmt' => 'none', 'attStmt' => self::cborMap([]), 'authData' => self::cborBytes($authData)]);

        return [
            'id'       => self::toBase64Url($this->credentialId),
            'rawId'    => self::toBase64Url($this->credentialId),
            'type'     => 'public-key',
            'response' => [
                'clientDataJSON'    => self::toBase64Url($this->clientData('webauthn.create', (string) $options['challenge'])),
                'attestationObject' => self::toBase64Url($attestation),
                'transports'        => ['internal'],
            ],
        ];
    }

    /**
     * Answer `navigator.credentials.get()` for options the server issued.
     *
     * @param array<string, mixed> $options
     *
     * @return array<string, mixed>
     */
    public function assert(array $options, ?OpenSSLAsymmetricKey $signWith = null): array
    {
        $authData = $this->authenticatorData((string) $options['rpId'], 0, ++$this->signCount);
        $clientData = $this->clientData('webauthn.get', (string) $options['challenge']);

        if (! openssl_sign($authData . hash('sha256', $clientData, true), $signature, $signWith ?? $this->key, OPENSSL_ALGO_SHA256)) {
            throw new RuntimeException('OpenSSL could not sign the assertion.');
        }

        return [
            'id'       => self::toBase64Url($this->credentialId),
            'rawId'    => self::toBase64Url($this->credentialId),
            'type'     => 'public-key',
            'response' => [
                'clientDataJSON'    => self::toBase64Url($clientData),
                'authenticatorData' => self::toBase64Url($authData),
                'signature'         => self::toBase64Url($signature),
                'userHandle'        => self::toBase64Url((string) $this->userHandle),
            ],
        ];
    }

    /** @param array<int|string, int|string|CborRaw> $entries */
    private static function cborMap(array $entries): CborRaw
    {
        $encoded = self::cborHead(5, count($entries));

        foreach ($entries as $key => $value) {
            $encoded .= self::cbor($key) . self::cbor($value);
        }

        return new CborRaw($encoded);
    }

    private static function cborBytes(string $bytes): CborRaw
    {
        return new CborRaw(self::cborHead(2, strlen($bytes)) . $bytes);
    }

    private static function cbor(int|string|CborRaw $value): string
    {
        return match (true) {
            $value instanceof CborRaw     => $value->bytes,
            is_int($value) && $value >= 0 => self::cborHead(0, $value),
            is_int($value)                => self::cborHead(1, -1 - $value),
            default                       => self::cborHead(3, strlen($value)) . $value,
        };
    }

    private static function cborHead(int $major, int $length): string
    {
        return match (true) {
            $length < 24      => chr(($major << 5) | $length),
            $length < 0x100   => chr(($major << 5) | 24) . chr($length),
            $length < 0x10000 => chr(($major << 5) | 25) . pack('n', $length),
            default           => chr(($major << 5) | 26) . pack('N', $length),
        };
    }

    private static function toBase64Url(string|CborRaw $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes instanceof CborRaw ? $bytes->bytes : $bytes), '+/', '-_'), '=');
    }

    private static function fromBase64Url(string $value): string
    {
        return (string) base64_decode(strtr($value, '-_', '+/'), true);
    }

    private function authenticatorData(string $rpId, int $extraFlags, int $signCount = 0): string
    {
        $flags = self::FLAG_USER_PRESENT | ($this->userVerified ? self::FLAG_USER_VERIFIED : 0) | $extraFlags;

        return hash('sha256', $rpId, true) . chr($flags) . pack('N', $signCount);
    }

    private function clientData(string $type, string $challenge): string
    {
        return json_encode(['type' => $type, 'challenge' => $challenge, 'origin' => $this->origin, 'crossOrigin' => false], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    }

    /** The public key as a COSE_Key: EC2, ES256, P-256. */
    private function coseKey(): string
    {
        $details = openssl_pkey_get_details($this->key);
        $x = str_pad((string) ($details['ec']['x'] ?? ''), 32, "\0", STR_PAD_LEFT);
        $y = str_pad((string) ($details['ec']['y'] ?? ''), 32, "\0", STR_PAD_LEFT);

        return self::cborMap([1 => 2, 3 => -7, -1 => 1, -2 => self::cborBytes($x), -3 => self::cborBytes($y)])->bytes;
    }
}
