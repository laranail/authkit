<?php

declare(strict_types=1);

// The clause that follows "refuses to roll back <migration> during a rollback in the "production"
// environment:" when authkit's guard refuses. Each is named by the `#[Destructive]` on its migration, so
// the message says what is at stake rather than only that something is.
return [
    'consequences' => [
        'default'         => 'this destroys authentication data',
        'base_users'      => 'this drops the users, password-reset and sessions tables',
        'base_cache'      => 'this drops the cache tables',
        'base_jobs'       => 'this drops the queue tables',
        'two_factor'      => 'this drops the two-factor columns, which hold every enrolled secret and recovery code',
        'password_change' => 'this drops the password-change columns, which record when each password was set and which accounts must change it',
        'username_change' => 'this drops the column recording when each username was set',
        'tokens'          => 'this drops the personal access token table, which holds every issued API token',
        'tables'          => 'this drops the tables authkit owns, which hold lockouts, login records, session records, passkeys, one-time codes and username history',
    ],
];
