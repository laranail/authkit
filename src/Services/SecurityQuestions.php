<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Services;

use Throwable;
use RuntimeException;
use SensitiveParameter;
use Illuminate\Support\Str;
use Illuminate\Cache\RateLimiter;
use Illuminate\Database\Connection;
use Illuminate\Database\Query\Builder;
use Illuminate\Contracts\Hashing\Hasher;
use Illuminate\Database\DatabaseManager;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Validation\ValidationException;
use Illuminate\Contracts\Translation\Translator;
use Simtabi\Laranail\AuthKit\Support\AccountKey;
use Illuminate\Http\Exceptions\ThrottleRequestsException;
use Simtabi\Laranail\AuthKit\Events\SecurityAnswersUpdated;
use Simtabi\Laranail\AuthKit\Contracts\SecurityQuestionsInterface;

final readonly class SecurityQuestions implements SecurityQuestionsInterface
{
    public function __construct(
        private Repository $config,
        private DatabaseManager $db,
        private Hasher $hasher,
        private RateLimiter $limiter,
        private Translator $translator,
        private Dispatcher $events,
        private AccountKey $accountKey,
    ) {}

    public function questions(): array
    {
        $questions = [];

        // A listed key takes its text from the translations; `key => text` is the application's own.
        foreach ((array) $this->config->get('laranail.authkit.security_questions.questions', []) as $key => $value) {
            if (is_int($key)) {
                $questions[(string) $value] = (string) $this->translator->get('laranail/authkit::messages.security_question.' . $value);
            } else {
                $questions[$key] = (string) $value;
            }
        }

        return $questions;
    }

    public function answered(Authenticatable $user): array
    {
        if (! $this->enabled()) {
            return [];
        }

        $keys = $this->query()->where('account_key', $this->keyFor($user))->whereNull('deleted_at')->orderBy('id')->pluck('question')->all();

        return array_values(array_map(strval(...), $keys));
    }

    public function set(Authenticatable $user, #[SensitiveParameter] array $answers): void
    {
        if (! $this->enabled()) {
            throw new RuntimeException('laranail/authkit: security questions are off. Set laranail.authkit.security_questions.enabled.');
        }

        $normalised = array_map(fn (mixed $answer): string => is_string($answer) ? $this->normalise($answer) : '', $answers);
        $required = max(1, (int) $this->config->get('laranail.authkit.security_questions.required', 3));
        $minimum = max(1, (int) $this->config->get('laranail.authkit.security_questions.min_length', 3));

        if (count($normalised) < $required || array_diff_key($normalised, $this->questions()) !== []) {
            $this->refuse('security_questions_choose', ['count' => $required]);
        }

        foreach ($normalised as $answer) {
            // 72 bytes is all bcrypt reads.
            if (Str::length($answer) < $minimum || strlen($answer) > 72) {
                $this->refuse('security_questions_length', ['min' => $minimum]);
            }
        }

        if (count(array_unique($normalised)) !== count($normalised)) {
            $this->refuse('security_questions_repeated');
        }

        $account = $this->keyFor($user);
        $rows = [];

        foreach ($normalised as $question => $answer) {
            $rows[$question] = [...$this->accountKey->morph($user), 'answer' => $this->hasher->make($answer), 'set_at' => time(), 'deleted_at' => null];
        }

        $this->connection()->transaction(function () use ($account, $rows): void {
            $this->query()->where('account_key', $account)->whereNull('deleted_at')
                ->whereNotIn('question', array_keys($rows))->update(['deleted_at' => now()]);

            // A question answered before keeps its row, which the unique key requires.
            foreach ($rows as $question => $row) {
                $this->query()->updateOrInsert(['account_key' => $account, 'question' => $question], $row);
            }
        });

        $this->events->dispatch(new SecurityAnswersUpdated($user::class, (string) $user->getAuthIdentifier()));
    }

    public function verify(Authenticatable $user, #[SensitiveParameter] array $answers): bool
    {
        if (! $this->enabled()) {
            return false;
        }

        $account = $this->keyFor($user);
        $attempts = 'laranail-authkit-security-questions:' . $account;

        $stored = $this->query()->where('account_key', $account)->whereNull('deleted_at')->pluck('answer', 'question')->all();

        if ($stored === []) {
            return false;
        }

        // Counted first, and judged by the count returned, so parallel guesses cannot all get through.
        $tries = $this->limiter->hit($attempts, max(1, (int) $this->config->get('laranail.authkit.security_questions.decay_minutes', 15)) * 60);

        if ($tries > max(1, (int) $this->config->get('laranail.authkit.security_questions.max_attempts', 5))) {
            throw new ThrottleRequestsException('Too Many Attempts.', headers: ['Retry-After' => $this->limiter->availableIn($attempts)]);
        }

        $right = true;

        // Every answer is checked, so the time taken does not say which one was wrong.
        foreach ($stored as $question => $hash) {
            $given = $answers[$question] ?? '';
            $right = $this->hasher->check(is_string($given) ? $this->normalise($given) : '', (string) $hash) && $right;
        }

        if ($right) {
            $this->limiter->clear($attempts);
        }

        return $right;
    }

    public function forget(Authenticatable $user): void
    {
        // Not gated on `enabled()`: turning the feature off must not strand what it wrote.
        try {
            if (! $this->connection()->getSchemaBuilder()->hasTable($this->table())) {
                return;
            }
        } catch (Throwable) {
            return;
        }

        $this->query()->where('account_key', $this->keyFor($user))->delete();
    }

    private function enabled(): bool
    {
        return (bool) $this->config->get('laranail.authkit.security_questions.enabled', false);
    }

    private function normalise(#[SensitiveParameter] string $answer): string
    {
        return Str::lower(Str::squish($answer));
    }

    /** @param array<string, int> $replace */
    private function refuse(string $message, array $replace = []): never
    {
        throw ValidationException::withMessages([
            'security_answers' => [(string) $this->translator->get('laranail/authkit::messages.' . $message, $replace)],
        ]);
    }

    private function keyFor(Authenticatable $user): string
    {
        return $this->accountKey->for($user, (string) $this->config->get('laranail.authkit.guard', 'web'));
    }

    private function query(): Builder
    {
        return $this->connection()->table($this->table());
    }

    private function connection(): Connection
    {
        return $this->db->connection($this->config->get('laranail.authkit.security_questions.connection'));
    }

    private function table(): string
    {
        return (string) $this->config->get('laranail.authkit.security_questions.table', 'authkit_security_answers');
    }
}
