<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;
use Simtabi\Laranail\Package\Tools\Attributes\Destructive;

/** The hashed answers to an account's security questions. A new table: nothing existing changes. */
return new #[Destructive(consequence: 'laranail/authkit::guard.consequences.tables')] class extends Migration
{
    public function up(): void
    {
        $schema = Schema::connection(config('laranail.authkit.security_questions.connection'));
        $name = config('laranail.authkit.security_questions.table', 'authkit_security_answers');

        if ($schema->hasTable($name)) {
            return;
        }

        $schema->create($name, function (Blueprint $table): void {
            $table->bigIncrements('id');
            $table->string('account_key', 64);
            $table->string('question', 64);
            $table->string('answer');
            $table->unsignedBigInteger('set_at');

            $table->unique(['account_key', 'question']);
        });
    }

    public function down(): void
    {
        Schema::connection(config('laranail.authkit.security_questions.connection'))
            ->dropIfExists(config('laranail.authkit.security_questions.table', 'authkit_security_answers'));
    }
};
