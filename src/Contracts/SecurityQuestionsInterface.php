<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Contracts;

use SensitiveParameter;
use Illuminate\Contracts\Auth\Authenticatable;

/**
 * An account's security questions, while `security_questions.enabled` is on.
 *
 * Answers can be guessed or looked up. Use them on top of another proof, never as the only way
 * into or back into an account.
 */
interface SecurityQuestionsInterface
{
    /** @return array<string, string> the offered questions, key to text */
    public function questions(): array;

    /** @return list<string> the keys of the questions this account has answered */
    public function answered(Authenticatable $user): array;

    /**
     * Replace the account's answers.
     *
     * @param array<string, string> $answers question key to answer
     */
    public function set(Authenticatable $user, #[SensitiveParameter] array $answers): void;

    /**
     * Whether every question the account answered is answered correctly again. Wrong tries are
     * counted per account, and a spent budget is a 429.
     *
     * @param array<string, string> $answers question key to answer
     */
    public function verify(Authenticatable $user, #[SensitiveParameter] array $answers): bool;

    public function forget(Authenticatable $user): void;
}
