# Security questions

Optional questions an account answers, checked again later as an extra step. Off by default.

## Use them on top of another proof

Answers can be guessed or looked up, and NIST SP 800-63B does not accept knowledge questions as an
authenticator. Ask them after another proof, such as an emailed code. Do not sign anyone in, or
reset a password, on the answers alone. This package adds no route that does.

## Turn them on

```dotenv
AUTHKIT_SECURITY_QUESTIONS=true
```

Then run `php artisan migrate`, which adds `authkit_security_answers`.

## Use them

```php
use Simtabi\Laranail\AuthKit\Contracts\SecurityQuestionsInterface;

$questions = app(SecurityQuestionsInterface::class);

$questions->questions();                 // key => text, to offer
$questions->set($user, $answers);        // ['first_dish' => 'Pilau', ...]
$questions->answered($user);             // the keys to ask again
$questions->verify($user, $given);       // true only when every answer matches
```

`set()` replaces what was there. Ask for the password before calling it. Case and extra spaces are
ignored, answers are hashed, and they are left out of the account data export.

## Configure

`laranail.authkit.security_questions` holds the question list, how many to answer (`required`, 3),
the shortest answer (`min_length`, 3), and the wrong tries allowed (`max_attempts`, 5 in
`decay_minutes`, 15). A listed key takes its text from the translations; add your own as
`'key' => 'Question?'`.

---

[← Docs index](../README.md#documentation)
