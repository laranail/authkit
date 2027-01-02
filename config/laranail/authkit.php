<?php

declare(strict_types=1);

return [
    'guard' => env(key: 'AUTHKIT_GUARD', default: 'web'),

    'user_model' => env(key: 'AUTHKIT_USER_MODEL'),

    // Every table this package uses is created by a plain `php artisan migrate`, with nothing to
    // publish first: lockout, one-time codes, passkeys, suspicious login, the two-factor columns,
    // and Sanctum's token table when the application has none. Set false to publish the
    // migrations and run your own copies instead (see docs/installation.md).
    'run_migrations' => (bool) env(key: 'AUTHKIT_RUN_MIGRATIONS', default: true),

    // What `php artisan laranail::authkit.install-base` does with the application's own migrations
    // that create only the users, cache and jobs tables, which authkit's base migrations replace:
    // 'move' puts them in database/migrations/_replaced-by-authkit, 'delete' removes them, and
    // 'keep' leaves them where they are. The command's --existing option overrides this for one run.
    // Whichever you pick, it lists the files and asks first, and no table or row is touched.
    // Whether `php artisan migrate:rollback` may run authkit's own `down()` methods, which drop the
    // columns holding every enrolled two-factor secret and recovery code, the tables holding issued
    // tokens and passkeys, and -- for the base migrations -- the users table itself. The schema comes
    // back on the next migrate; the rows do not. Rollback is allowed without this in the local,
    // development, dev and testing environments, where rebuilding the schema is the normal workflow.
    //
    // `environments` is that list, and it is deliberately the narrow four rather than laranail/package-tools'
    // own wider default (`ci`, `e2e`, `sandbox`, `scratch`, `ephemeral` and more): this package's rows are
    // accounts, credentials and enrolled factors, and a shared sandbox is not where they are disposable.
    // Add a name to widen it. Not env-backed: a list in an environment file is parsed by nobody.
    'rollback' => [
        'allowed'      => (bool) env(key: 'AUTHKIT_ROLLBACK_ALLOWED', default: false),
        'environments' => ['local', 'development', 'dev', 'testing'],
    ],

    'base_migrations' => [
        'existing' => env(key: 'AUTHKIT_BASE_MIGRATIONS_EXISTING', default: 'move'),
    ],

    'login' => [
        /*
         * The request input the identifier arrives in.
         *
         * Existing forms and API clients post `email`, so that stays the default and nothing about
         * them changes. Set it to something neutral -- `login` -- when the form accepts either an
         * address or a username, so the field name stops claiming to be an address.
         */
        'field' => env(key: 'AUTHKIT_LOGIN_FIELD', default: 'email'),

        /*
         * The user columns an identifier is looked up against, tried in this order.
         *
         * Email only by default, which is the behaviour this package has always had. Add
         * 'username' to accept either. The application owns that column, its uniqueness
         * constraint and its registration validation -- this package does not own the users
         * table, so it ships no migration for it. See docs/login.md.
         */
        'identifiers' => ['email'],

        /*
         * Refuse to sign in until the account's address is proven.
         *
         * Off by default: every application that has installed this package until now could sign in
         * with an unproven address, and a setting that changes who can get in must be asked for.
         *
         * On, a correct password whose account has not verified its address is answered `403
         * email_unconfirmed` rather than a token or a session -- not `401`, which a client reads as
         * "those credentials were wrong", and not a pass. The refused attempt sends the verification
         * mail itself, because the resend endpoint sits behind an API token a refused client does
         * not have; `verification_resend_cooldown_seconds` bounds how often that happens.
         *
         * It needs the user model to implement `MustVerifyEmail`, which is what the framework's own
         * `verified` middleware reads. A model without the contract has no unproven addresses, so
         * this setting cannot refuse anybody -- see docs/login.md.
         */
        'require_verified_email' => (bool) env(key: 'AUTHKIT_LOGIN_REQUIRE_VERIFIED_EMAIL', default: false),

        /*
         * How long before a refused sign-in sends another verification mail, in seconds.
         *
         * Keyed on the account, so somebody holding a correct password cannot make a mailbox ring by
         * signing in repeatedly. Zero sends one on every refused attempt, which is the value to
         * choose only where the mailbox is yours to flood.
         */
        'verification_resend_cooldown_seconds' => (int) env(key: 'AUTHKIT_LOGIN_VERIFICATION_RESEND_COOLDOWN_SECONDS', default: 120),
    ],

    'registration' => [
        /*
         * Whether a new account may be created with a password: the registration form and
         * `POST /register`. On by default, as before. The browser form is also Fortify's
         * `registration` feature, which decides whether the form is mounted at all; this decides
         * whether a submission may create the account. See docs/account-access.md.
         */
        'enabled' => (bool) env(key: 'AUTHKIT_REGISTRATION_ENABLED', default: true),

        /*
         * Whether a first sign-in with an identity provider may create an account. Null follows
         * `enabled`, so one switch closes every way in; `true` with `enabled` false is "sign up
         * with a provider only", and `false` lets a provider sign existing accounts in but create
         * none. Read by authkit-social-login through `RegistrationPolicyInterface`.
         */
        'providers' => env(key: 'AUTHKIT_REGISTRATION_PROVIDERS'),

        /*
         * Whether the registration form asks for a name, and whether it asks for the password
         * twice. Both on by default, as before. Without a name the account is stored with an empty
         * one, as a provider sign-up without a name is. Without a confirmation a mistyped password
         * is recovered with a password reset.
         */
        'require_name'     => (bool) env(key: 'AUTHKIT_REGISTRATION_REQUIRE_NAME', default: true),
        'confirm_password' => (bool) env(key: 'AUTHKIT_REGISTRATION_CONFIRM_PASSWORD', default: true),
    ],

    'onboarding' => [
        // Where a step with no page of its own is answered. `{step}` is the step's name.
        'path' => env(key: 'AUTHKIT_ONBOARDING_PATH', default: '/auth/onboarding/{step}'),
    ],

    'accounts' => [
        /*
         * A user attribute that holds a value only while the account is disabled, such as a
         * `disabled_at` timestamp or a boolean `is_disabled`. A disabled account cannot sign in by
         * any first factor, and its existing tokens and sessions are refused, not revoked, so
         * enabling it again restores them. Null, the default, disables nothing. The application
         * owns the column; bind `AccountStatusInterface` for anything richer.
         */
        'disabled_attribute' => env(key: 'AUTHKIT_ACCOUNTS_DISABLED_ATTRIBUTE'),
    ],

    /*
    |--------------------------------------------------------------------------
    | Email verification
    |--------------------------------------------------------------------------
    |
    | **Whether** an address must be proven is not configured here: an application declares that by
    | implementing `MustVerifyEmail` on its user model, which is what the framework's own `verified`
    | middleware and `Support\EmailVerification` read. What this block sets is the wording of the
    | mail that asks for the proof.
    |
    */
    'verification' => [
        /*
         * The notification the framework's verification mail is rendered through.
         *
         * Auth Kit's own `Notifications\ConfirmEmail` by default, applied with
         * `VerifyEmail::toMailUsing()`, so the **signed URL still comes from the framework** and
         * nothing here assembles a path or needs a confirmation column of its own.
         *
         * `null` leaves Laravel's own wording in place. A class of your own must implement
         * `Contracts\VerificationMailInterface`, which declares exactly what this package does to
         * it -- construct it with the signed URL, ask it for `toMail($notifiable)` -- and one that
         * does not is refused at boot rather than at the moment somebody is waiting for mail. It
         * need not be a notification: nothing here sends it through the notification channel.
         *
         * This key replaces one named `notification` that pointed at a notification from
         * beyondcode/laravel-email-confirmation, read by nothing in this package.
         */
        'notification' => Simtabi\Laranail\AuthKit\Notifications\ConfirmEmail::class,
    ],

    // Browser clients may supply a verification page URL containing {token}.
    'email_change' => [
        'expires_after_minutes' => 60,
        'verification_url'      => null,
    ],

    /*
     * Single-use credentials: two-factor confirmation/challenges, recovery codes and identity-link
     * intents are read, verified and then marked spent. That sequence needs an atomic lock from the
     * cache store, otherwise two concurrent requests can both succeed with the same code or token.
     *
     * True (the default) fails closed when the configured cache store is not a LockProvider --
     * Laravel's `apc`, `session` and `storage` stores cannot lock -- instead of silently running
     * unlocked. `array`, `database`, `file`, `redis` and `memcached` can lock. Set false only to
     * explicitly accept the concurrent-reuse risk on a store that cannot lock. Run
     * `php artisan laranail::authkit.doctor` to check the configured store.
     */
    'single_use' => [
        'require_lock' => (bool) env('AUTHKIT_SINGLE_USE_REQUIRE_LOCK', default: true),
    ],

    'identity_linking' => [
        /*
         * How long a link attempt stays valid.
         *
         * It spans one redirect to an external provider and back, so minutes rather than hours.
         * The attempt is single-use regardless; this bounds how long an unused one lingers.
         */
        'intent_ttl_minutes' => (int) env(key: 'AUTHKIT_LINK_INTENT_TTL_MINUTES', default: 10),
    ],

    // On by default, at NIST SP 800-63B-4's ceiling of 100 consecutive failed attempts on one
    // account; a lower number is allowed. At the limit the password is disabled until it is reset
    // or changed, as NIST requires. Setting `duration_minutes` makes the lock lift after that many
    // minutes and restart the count instead, a departure from NIST that limits how long someone
    // who knows an address can keep its holder out. It needs its own table, so publish
    // `laranail::authkit-lockout-migrations` and migrate before upgrading, or set
    // AUTHKIT_LOCKOUT_ENABLED=false until you have. With the policy on and the table missing,
    // sign-in fails closed with an error that names this fix.
    //
    // An identifier that resolves no account is counted under a keyed decoy row with the same
    // threshold, duration and storage, so locked responses do not reveal whether an account
    // exists. The decoy digest is keyed with `app.key`; it emits no account events.
    'lockout' => [
        'enabled'          => (bool) env('AUTHKIT_LOCKOUT_ENABLED', true),
        'max_attempts'     => (int) env('AUTHKIT_LOCKOUT_MAX_ATTEMPTS', 100),
        'duration_minutes' => is_numeric(env('AUTHKIT_LOCKOUT_DURATION_MINUTES')) ? (int) env('AUTHKIT_LOCKOUT_DURATION_MINUTES') : null,
        'connection'       => null,
        'table'            => 'authkit_account_lockouts',
    ],

    // Scores each successful sign-in against the account's own history. Off by default: it
    // needs its own table, and an application that has not published the migration must not
    // have its login path start writing to a table that is not there.
    'suspicious_login' => [
        'enabled' => (bool) env('AUTHKIT_SUSPICIOUS_LOGIN_ENABLED', false),
        'notify'  => (bool) env('AUTHKIT_SUSPICIOUS_LOGIN_NOTIFY', true),

        // Points at which a sign-in is reported. The shipped checks score 10 (new address),
        // 25 (new client) and 30 (a run of failures right before success), so the default of
        // 25 reports a new client or a guessed password but not a bare address change.
        'threshold' => (int) env('AUTHKIT_SUSPICIOUS_LOGIN_THRESHOLD', 25),

        'failure_burst'          => (int) env('AUTHKIT_SUSPICIOUS_LOGIN_FAILURE_BURST', 3),
        'failure_window_minutes' => (int) env('AUTHKIT_SUSPICIOUS_LOGIN_FAILURE_WINDOW', 60),
        'retain_days'            => (int) env('AUTHKIT_SUSPICIOUS_LOGIN_RETAIN_DAYS', 90),
        'connection'             => null,
        'table'                  => 'authkit_login_attempts',

        // Each entry implements LoginRiskCheckInterface and is resolved from the container.
        // There is deliberately no geolocation or address-reputation check: both would send a
        // user's address to a third party on every sign-in.
        'checks' => [
            Simtabi\Laranail\AuthKit\Services\LoginRiskChecks\NewIpCheck::class,
            Simtabi\Laranail\AuthKit\Services\LoginRiskChecks\NewDeviceCheck::class,
            Simtabi\Laranail\AuthKit\Services\LoginRiskChecks\RecentFailureBurstCheck::class,
        ],
    ],

    // Emails an account's holder when a way of signing in changes: the password (changed or
    // reset), the email address (sent to the previous one), a second factor enabled or disabled,
    // recovery codes regenerated or spent, a passkey added or removed. NIST SP 800-63B-4 asks for
    // these, so a hijacked account's holder hears about it from the change itself. On by default;
    // an application that sends its own sets this to false.
    'security_notices' => [
        'enabled' => (bool) env('AUTHKIT_SECURITY_NOTICES_ENABLED', true),
    ],

    'rate_limit' => [
        'max_attempts'  => (int) env(key: 'AUTHKIT_RATE_LIMIT_MAX_ATTEMPTS', default: 5),
        'decay_minutes' => (int) env(key: 'AUTHKIT_RATE_LIMIT_DECAY_MINUTES', default: 1),
    ],

    // Requests per window for each throttled API endpoint, counted per signed-in account or, for a
    // guest, per client address. Every endpoint has its own counter, apart from the api group's own
    // `throttle:60,1` and from `rate_limit` above. `email_change` covers the profile update too,
    // since it can change the address. An application can also replace any limiter by registering
    // its name (`laranail-authkit-<endpoint>`) from its own provider.
    'throttles' => [
        'register'              => ['max_attempts' => 10, 'decay_minutes' => 1],
        'login'                 => ['max_attempts' => 10, 'decay_minutes' => 1],
        'password_email'        => ['max_attempts' => 10, 'decay_minutes' => 1],
        'password_reset'        => ['max_attempts' => 10, 'decay_minutes' => 1],
        'verification_send'     => ['max_attempts' => 6, 'decay_minutes' => 1],
        'verification_verify'   => ['max_attempts' => 6, 'decay_minutes' => 1],
        'two_factor_management' => ['max_attempts' => 10, 'decay_minutes' => 1],
        'account_deletion'      => ['max_attempts' => 6, 'decay_minutes' => 1],
        'email_change'          => ['max_attempts' => 6, 'decay_minutes' => 1],
        'password_confirmation' => ['max_attempts' => 6, 'decay_minutes' => 1],
        'token_management'      => ['max_attempts' => 10, 'decay_minutes' => 1],
        'session_management'    => ['max_attempts' => 6, 'decay_minutes' => 1],
        'passkey_login'         => ['max_attempts' => 10, 'decay_minutes' => 1],
        'passkey_management'    => ['max_attempts' => 10, 'decay_minutes' => 1],
        'session_lock'          => ['max_attempts' => 6, 'decay_minutes' => 1],
    ],

    // What happens to a signed-in token or browser session after sign-in. Every value is off (`null`)
    // until set. NIST SP 800-63B-4 asks AAL2 to reauthenticate after at most an hour without use and
    // at least once every 24 hours: `idle_lock_minutes` 60 and `absolute_lifetime_minutes` 1440.
    //
    // A lock does not sign out: routes behind `laranail-authkit-unlocked` answer 423 until
    // `POST /user/unlock` is sent the password. `max_per_account` caps the tokens an account holds,
    // and with the `database` session driver its browsers too, by revoking the least recently used.
    // State lives in its own table, created by `migrate`, so clearing the cache unlocks nothing.
    'sessions' => [
        'idle_lock_minutes'         => is_numeric(env('AUTHKIT_SESSIONS_IDLE_LOCK_MINUTES')) ? (int) env('AUTHKIT_SESSIONS_IDLE_LOCK_MINUTES') : null,
        'absolute_lifetime_minutes' => is_numeric(env('AUTHKIT_SESSIONS_ABSOLUTE_LIFETIME_MINUTES')) ? (int) env('AUTHKIT_SESSIONS_ABSOLUTE_LIFETIME_MINUTES') : null,
        'max_per_account'           => is_numeric(env('AUTHKIT_SESSIONS_MAX_PER_ACCOUNT')) ? (int) env('AUTHKIT_SESSIONS_MAX_PER_ACCOUNT') : null,
        // A user attribute holding the account's own idle lock, in minutes. Only ever shorter than
        // `idle_lock_minutes`, and ignored while that is off unless `idle_lock_by_account_alone` is
        // true; then an account's own value (a day at most) locks it and no value never does.
        // The application owns the column.
        'idle_lock_attribute'        => null,
        'idle_lock_by_account_alone' => false,
        'connection'                 => null,
        'table'                      => 'authkit_session_states',
    ],

    // Where an administrator's policy values come from. `config` uses this file alone.
    // `laranail-settings` reads overrides from laranail/settings under `<prefix>.<key>`, such as
    // `authkit.lockout.max_attempts`. Only the keys docs/policy-settings.md lists can be changed
    // there, and each stored value is clamped to its bounds. An application with its own table
    // binds `SettingsStoreInterface` instead.
    'settings' => [
        'store'  => env('AUTHKIT_SETTINGS_STORE', 'config'),
        'prefix' => 'authkit',
    ],

    // How long `POST /user/confirm-password` stays fresh for the token (or browser session) that
    // made it. Routes behind the `laranail-authkit-password-confirmed` middleware answer 423 once it
    // has lapsed. Laravel's own `auth.password_timeout` defaults to the same three hours.
    'password_confirmation' => [
        'timeout_seconds' => (int) env(key: 'AUTHKIT_PASSWORD_CONFIRMATION_TIMEOUT_SECONDS', default: 10800),
        // Only an account with no password of its own confirms (or unlocks) with an emailed code.
        // `false` lets every account do so, including one with a second factor.
        'restrict_email_code' => (bool) env(key: 'AUTHKIT_PASSWORD_CONFIRMATION_RESTRICT_EMAIL_CODE', default: true),
    ],

    'turnstile' => [
        'enabled'    => (bool) env(key: 'AUTHKIT_TURNSTILE_ENABLED', default: false),
        'site_key'   => env(key: 'TURNSTILE_SITE_KEY'),
        'secret_key' => env(key: 'TURNSTILE_SECRET_KEY'),
        'url'        => env(key: 'TURNSTILE_URL', default: 'https://challenges.cloudflare.com/turnstile/v0/siteverify'),
        'input'      => 'cf-turnstile-response',
    ],

    // Fortify supplies actions and features, not the core's web surface: the provider calls
    // `Fortify::ignoreRoutes()` so a core-only install mounts no root /login, /logout or /user/*
    // routes. The preset mounts its own browser routes under its configured prefix.
    'fortify' => [
        'views' => false,

        'features' => [
            'reset-passwords',
            'update-profile-information',
            'delete-account',
            'update-passwords',
            'email-verification',
            'passkeys',
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Passwords
    |--------------------------------------------------------------------------
    |
    | `nist` applies NIST SP 800-63B-4 section 3.1.1.2: at least 15 characters while a password can
    | be an account's only factor, 8 once `two_factor.required` makes it always one of two; at
    | least 64 accepted; no composition rules; the bundled common-password list, repetition and the
    | account's own details refused; and, by default, a Have I Been Pwned range check. `application`
    | hands every rule to the application's own `Password::defaults()` instead -- the one-line way
    | out for an application that already sets a policy of its own. docs/passwords.md has the why.
    |
    | `end_sessions_on_reset` signs every other browser out when a password is reset. A reset is
    | how someone takes an account back, so a session that survives it is the intruder's.
    |
    | `normalize_unicode` hashes and checks every password authkit handles in Unicode NFKC form, so
    | the same password typed on two keyboards is one password (NIST SP 800-63B-4 3.1.1.2). Off by
    | default: a hash written before it was on still verifies, and is rewritten from the normalised
    | form at that account's next sign-in. It needs the intl extension and fails loudly without it.
    |
    | `require_change_when_breached` flags an account for a forced password change when a password
    | that just signed in is found in Have I Been Pwned, while `check_breached` is on. The flag needs
    | laranail/password's state row; docs/passwords.md has the why.
    |
    | `history` refuses a password the account has used before, its current one included, and
    | remembers each one it replaces. It needs laranail/password, which keeps the hashes and
    | decides how many (its own `keep`). Off by default: NIST SP 800-63B-4 asks for no history, and
    | a regime that does, such as PCI DSS 4.0 requirement 8.3.7, turns it on.
    |
    | `strength` adds laranail/password's zxcvbn score to the rules, against the form's email,
    | name and login fields, with that package's own `min_score` as the floor. Off by default.
    |
    */

    'passwords' => [
        'policy'                        => env(key: 'AUTHKIT_PASSWORD_POLICY', default: 'nist'),
        'min_length'                    => (int) env(key: 'AUTHKIT_PASSWORD_MIN_LENGTH', default: 15),
        'min_length_with_second_factor' => (int) env(key: 'AUTHKIT_PASSWORD_MIN_LENGTH_WITH_SECOND_FACTOR', default: 8),
        'max_length'                    => (int) env(key: 'AUTHKIT_PASSWORD_MAX_LENGTH', default: 64),
        'check_breached'                => (bool) env(key: 'AUTHKIT_PASSWORD_CHECK_BREACHED', default: true),
        // Log a warning and dispatch BreachCheckUnavailable when the breach lookup does not answer.
        'report_breach_outage'         => (bool) env(key: 'AUTHKIT_PASSWORD_REPORT_BREACH_OUTAGE', default: true),
        'end_sessions_on_reset'        => (bool) env(key: 'AUTHKIT_PASSWORD_RESET_ENDS_SESSIONS', default: true),
        'normalize_unicode'            => (bool) env(key: 'AUTHKIT_PASSWORD_NORMALIZE_UNICODE', default: false),
        'require_change_when_breached' => (bool) env(key: 'AUTHKIT_PASSWORD_REQUIRE_CHANGE_WHEN_BREACHED', default: false),
        'history'                      => (bool) env(key: 'AUTHKIT_PASSWORD_HISTORY', default: false),
        'strength'                     => (bool) env(key: 'AUTHKIT_PASSWORD_STRENGTH', default: false),
    ],

    'two_factor' => [
        'enabled' => (bool) env('AUTHKIT_TWO_FACTOR_ENABLED', false),

        /*
         * Every account must hold a second factor (NIST AAL2). Turns two-factor on, puts the
         * package's own account routes behind the two-factor middleware -- so a password-only
         * session can enrol and do nothing else -- and lowers the password minimum to
         * `passwords.min_length_with_second_factor`. Which level an application needs is its own
         * risk decision; docs/standards.md maps each setting to AAL1 and AAL2.
         */
        'required'                     => (bool) env('AUTHKIT_TWO_FACTOR_REQUIRED', false),
        'table'                        => env('AUTHKIT_TWO_FACTOR_TABLE', 'users'),
        'challenge_expiration_minutes' => (int) env('AUTHKIT_TWO_FACTOR_CHALLENGE_EXPIRATION_MINUTES', 5),
        // Failed codes a single challenge accepts before its token is invalidated. Counted on the
        // challenge itself, so guesses spread across addresses share one allowance; separate from
        // the account verification budget below and from account lockout, both of which also count
        // these failures.
        'challenge_max_attempts'        => (int) env('AUTHKIT_TWO_FACTOR_CHALLENGE_MAX_ATTEMPTS', 5),
        'challenge_attempts_per_minute' => (int) env('AUTHKIT_TWO_FACTOR_CHALLENGE_ATTEMPTS_PER_MINUTE', 10),

        /*
         * Which methods a user may newly enrol in. Read in exactly one place -- the enrolment path
         * -- and nowhere else.
         *
         * `TwoFactorAuthentication::enabled()` must never consult these. A flag that can waive a
         * factor an account has already confirmed turns the second factor off for everyone holding
         * it, and switching a method off is meant to stop new enrolments, not to strand existing
         * ones. That asymmetry is one typo away from being lost by someone tidying, so it is stated
         * here, in `enabled()`'s own docblock, and pinned by a test.
         *
         * Email and SMS are off by default: email is the weakest of the three factors and SMS adds
         * SIM-swap exposure plus a per-message cost. `docs/security.md` sets out both.
         */
        'methods' => [
            'totp'  => (bool) env('AUTHKIT_TWO_FACTOR_METHODS_TOTP', true),
            'email' => (bool) env('AUTHKIT_TWO_FACTOR_METHODS_EMAIL', false),
            'sms'   => (bool) env('AUTHKIT_TWO_FACTOR_METHODS_SMS', false),
        ],

        /*
         * Where a delivered code goes: the attribute on the user model holding the destination.
         *
         * The application owns those columns, their validation and their uniqueness, the way it
         * owns the login identifiers above -- this package does not own the users table, so it
         * ships no migration for either. An account with no destination cannot enrol that method.
         */
        'destinations' => [
            'email' => env('AUTHKIT_TWO_FACTOR_DESTINATION_EMAIL', 'email'),
            'sms'   => env('AUTHKIT_TWO_FACTOR_DESTINATION_SMS', 'phone'),
        ],

        /*
         * Which registered channel delivers each method's code. `mail` ships with the package;
         * `sms` is registered only when a driver is installed, and an unregistered channel refuses
         * the send rather than letting a login proceed as if a code had gone out.
         */
        'channels' => [
            'email' => env('AUTHKIT_TWO_FACTOR_CHANNEL_EMAIL', 'mail'),
            'sms'   => env('AUTHKIT_TWO_FACTOR_CHANNEL_SMS', 'sms'),
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | One-time codes
    |--------------------------------------------------------------------------
    |
    | A code the application delivers and the user types back, stored as an HMAC keyed with
    | app.key. Not TOTP: `two_factor` above is the time-based code an authenticator app derives
    | from a shared secret. Nothing issues one of these until a feature asks for it, so these
    | values are inert in a core-only install.
    |
    | `max_attempts` bounds guesses against one code -- without it a six-digit code is found by
    | guessing -- and the application still owns how often a code may be requested.
    |
    | These four are deliberately NOT cast, which is the one departure from this file's style.
    | The service validates them and must be able to reject `AUTHKIT_ONE_TIME_CODES_LENGTH=8abc`;
    | `(int) env(...)` would coerce that to 8 here and make the check decorative.
    |
    | `connection` and `table` are not env-backed, matching `lockout` and `suspicious_login`.
    | `table` is overridable so an application coming off laranail/otp can keep its populated
    | table with `'table' => 'otps'` instead of migrating the rows.
    |
    */

    /*
     * How often a code may be asked for, and how many guesses an account gets across codes.
     *
     * Two budgets, because they stop different things. The store's own `max_attempts` bounds
     * guesses against one code -- but issuing a new code starts a fresh count, so five wrong
     * guesses, a resend, and five more is an unbounded bypass of it. `verify_max_attempts` is
     * keyed on the account rather than the code row, so a resend does not reset it. The cooldown
     * and the daily cap exist for a different harm: making a victim's phone ring on the
     * application's bill.
     */
    'one_time_code' => [
        'resend_cooldown_seconds' => (int) env(key: 'AUTHKIT_ONE_TIME_CODE_RESEND_COOLDOWN_SECONDS', default: 60),
        'resend_daily_max'        => (int) env(key: 'AUTHKIT_ONE_TIME_CODE_RESEND_DAILY_MAX', default: 10),
        'verify_max_attempts'     => (int) env(key: 'AUTHKIT_ONE_TIME_CODE_VERIFY_MAX_ATTEMPTS', default: 10),
        // The route limiter's own budget. A bare `throttle:n,1` on a route shares the group's
        // counter and does not limit the route, so these are named limiters with explicit keys --
        // see `AuthKitServiceProvider::registerRateLimiters()`.
        'sends_per_minute'      => (int) env(key: 'AUTHKIT_ONE_TIME_CODE_SENDS_PER_MINUTE', default: 5),
        'verify_window_minutes' => (int) env(key: 'AUTHKIT_ONE_TIME_CODE_VERIFY_WINDOW_MINUTES', default: 10),
    ],

    /*
     * Sign-in by one-time code: a password alternative, not a second factor.
     *
     * Off by default. A code sent to a registered address proves possession of that mailbox, which
     * is exactly what the password-reset flow already proves -- so as a *login* it is at the
     * assurance this package already trusts, and as a *second* factor it would be worthless. An
     * account with an enrolled factor still completes its 2FA challenge afterwards, and that is
     * enforced structurally rather than by this flag.
     *
     * `channels.sms` ships off separately from `enabled`. Email costs nothing to abuse; SMS adds
     * SIM-swap exposure and lets an unauthenticated caller make an arbitrary phone ring on the
     * application's bill, with no account check, because the response is deliberately uniform.
     */
    'passwordless' => [
        'enabled'  => (bool) env(key: 'AUTHKIT_PASSWORDLESS_ENABLED', default: false),
        'channels' => [
            'email' => (bool) env(key: 'AUTHKIT_PASSWORDLESS_CHANNELS_EMAIL', default: true),
            'sms'   => (bool) env(key: 'AUTHKIT_PASSWORDLESS_CHANNELS_SMS', default: false),
        ],
        // Send a registered address its code from the queue, as an encrypted job, so the response
        // takes the same time as for an unregistered one. It needs a running queue worker (the
        // `sync` connection sends inside the request again). `false` sends inside the request.
        'queue_delivery'               => (bool) env(key: 'AUTHKIT_PASSWORDLESS_QUEUE_DELIVERY', default: true),
        'challenge_expiration_minutes' => (int) env(key: 'AUTHKIT_PASSWORDLESS_CHALLENGE_EXPIRATION_MINUTES', default: 10),
        'attempts_per_minute'          => (int) env(key: 'AUTHKIT_PASSWORDLESS_ATTEMPTS_PER_MINUTE', default: 5),
    ],

    'one_time_codes' => [
        'length'           => env(key: 'AUTHKIT_ONE_TIME_CODES_LENGTH', default: 6),
        'validity_minutes' => env(key: 'AUTHKIT_ONE_TIME_CODES_VALIDITY_MINUTES', default: 10),
        'characters'       => env(key: 'AUTHKIT_ONE_TIME_CODES_CHARACTERS', default: '0123456789'),
        'max_attempts'     => env(key: 'AUTHKIT_ONE_TIME_CODES_MAX_ATTEMPTS', default: 5),
        'connection'       => null,
        'table'            => 'authkit_one_time_codes',
    ],

    /*
    |--------------------------------------------------------------------------
    | Usernames
    |--------------------------------------------------------------------------
    |
    | Tracking for the handle `login.identifiers` can authenticate against, built the way password
    | history is: a reserve window on handles somebody has given up, a cooldown on how often one
    | account may change its own, and a timeline an account page can show.
    |
    */
    'usernames' => [
        /*
         * Keep a row per released handle, in authkit's own table.
         *
         * Off by default: it is a new record about people, kept in clear, and that is a choice an
         * application makes rather than inherits. On, `php artisan migrate` must have created
         * `authkit_username_history` -- a missing table is reported with the command to run, never
         * swallowed.
         */
        'history' => (bool) env(key: 'AUTHKIT_USERNAMES_HISTORY', default: false),

        /*
         * How long a released handle is refused to any other account, in days. 0 reserves nothing.
         *
         * A handle somebody gave up last week still points at them in other people's links and
         * screenshots, so handing it straight to a stranger is an impersonation surface that a
         * uniqueness constraint cannot see. The account's own earlier handles are never refused.
         */
        'reserve_days' => (int) env(key: 'AUTHKIT_USERNAMES_RESERVE_DAYS', default: 30),

        /*
         * How long an account must wait between its own username changes, in days. 0 is no wait.
         *
         * Read from `username_set_at`, which the publish-only
         * `laranail::authkit-username-migrations` adds. Without that column every change is
         * permitted: the column cannot tell an account that has never changed its handle from one
         * whose change nobody recorded, and the permissive answer is the honest one.
         */
        'change_every_days' => (int) env(key: 'AUTHKIT_USERNAMES_CHANGE_EVERY_DAYS', default: 0),

        'connection' => null,
        'table'      => 'authkit_username_history',
    ],

    /*
    | Security questions
    |--------------------------------------------------------------------------
    |
    | Off by default. Answers are hashed and never shown again. They can be guessed or looked up,
    | so use them on top of another proof, never as the only way back into an account.
    |
    */
    'security_questions' => [
        'enabled' => (bool) env(key: 'AUTHKIT_SECURITY_QUESTIONS', default: false),

        // How many an account answers, the shortest answer, and the wrong tries allowed.
        'required'      => 3,
        'min_length'    => 3,
        'max_attempts'  => 5,
        'decay_minutes' => 15,

        // A listed key takes its text from the translations; add your own as 'key' => 'Question?'.
        'questions' => [
            'first_concert',
            'first_vehicle',
            'influential_teacher',
            'first_dish',
            'first_trip',
            'first_manager',
            'reread_book',
            'family_nickname',
        ],

        'connection' => null,
        'table'      => 'authkit_security_answers',
    ],

    /*
    |--------------------------------------------------------------------------
    | API tokens
    |--------------------------------------------------------------------------
    |
    | Abilities are the scope an issued token carries. The default is deliberately not ['*']:
    | a wildcard token can do anything its owner can, so a leaked one is a full account
    | compromise rather than a bounded one. Pass explicit abilities to IssueTokenForUser to
    | narrow a token further -- a mobile client that only reads a profile has no business
    | holding a token that can change the password.
    |
    | `expires_after_minutes` gives a token a lifetime of its own. Sanctum's own
    | sanctum.expiration is null by default, which means issued tokens never expire; a token
    | leaked from a log or a backup then stays valid forever. Set null here to defer to
    | Sanctum's setting, which is the only way to genuinely opt out.
    |
    | `two-factor:verified` is reserved and is stripped from this list and from explicit
    | abilities unless issuance explicitly marks the flow two-factor verified.
    |
    */

    'tokens' => [
        'driver' => env(key: 'AUTHKIT_TOKEN_DRIVER', default: 'sanctum'),

        'abilities' => [
            'user:read',
            'user:update-profile',
            'user:update-password',
        ],

        'expires_after_minutes' => (int) env(key: 'AUTHKIT_TOKEN_EXPIRES_AFTER_MINUTES', default: 60 * 24 * 30),
    ],

    /*
    |--------------------------------------------------------------------------
    | REST API
    |--------------------------------------------------------------------------
    |
    | This package is the headless core, so the REST API ships here rather than in the frontend
    | preset: an API-only or Filament consumer that installs the core alone gets the API with it,
    | and never has to pull in Blade scaffolding to obtain a login endpoint.
    |
    | A frontend package that mounts its own API can turn this off and register its own.
    |
    */

    'api' => [
        'enabled' => (bool) env(key: 'AUTHKIT_API_ENABLED', default: true),
        'prefix'  => env(key: 'AUTHKIT_API_PREFIX', default: 'api/auth'),

        /*
         * Route names are a flat, global registry: a second package -- or the host application
         * itself -- claiming `api.login` silently replaces whichever registered first, and the
         * damage surfaces far away as the wrong controller answering. Names are therefore
         * vendor-scoped by default.
         *
         * Set this to '' to fall back to bare names, if an application already depends on them.
         */
        'name_prefix'  => env(key: 'AUTHKIT_API_ROUTE_NAME_PREFIX', default: 'laranail-auth-api.'),
        'middleware'   => ['api', 'throttle:60,1'],
        'token_guards' => ['sanctum'],
    ],

];
