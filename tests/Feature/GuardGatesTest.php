<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Tests\Feature;

use LogicException;
use InvalidArgumentException;
use Illuminate\Contracts\Auth\Access\Gate;
use Simtabi\Laranail\AuthKit\Tests\TestCase;
use Simtabi\Laranail\AuthKit\Support\GuardSetup;
use Simtabi\Laranail\AuthKit\Tests\Fixtures\Staff;
use Simtabi\Laranail\AuthKit\Support\AuthKitBuilder;
use Simtabi\Laranail\AuthKit\Tests\Fixtures\Partner;
use Simtabi\Laranail\AuthKit\Tests\Fixtures\Customer;
use Simtabi\Laranail\AuthKit\Tests\Fixtures\StaffRole;

/** A guard declares which of its own users' roles hold each ability. */
final class GuardGatesTest extends TestCase
{
    public function test_only_the_listed_roles_of_that_guards_model_pass(): void
    {
        $this->declareStaff();
        $gate = $this->app->make(Gate::class);

        $this->assertTrue($gate->forUser($this->person(Staff::class, StaffRole::Owner))->allows('manage-billing'));
        $this->assertTrue($gate->forUser($this->person(Staff::class, 'owner'))->allows('manage-billing'));
        $this->assertFalse($gate->forUser($this->person(Staff::class, StaffRole::Support))->allows('manage-billing'));
        $this->assertTrue($gate->forUser($this->person(Staff::class, StaffRole::Support))->allows('work'));
    }

    public function test_it_denies_everyone_else(): void
    {
        $this->declareStaff();
        $gate = $this->app->make(Gate::class);

        // Another kind of user carrying the same role, a missing role, a look-alike and a guest.
        $this->assertFalse($gate->forUser($this->person(Customer::class, StaffRole::Owner))->allows('manage-billing'));
        $this->assertFalse($gate->forUser($this->person(Staff::class, null))->allows('work'));
        $this->assertFalse($gate->forUser($this->person(Staff::class, 'Owner'))->allows('manage-billing'));
        $this->assertFalse($gate->forUser(null)->allows('work'));
    }

    public function test_it_refuses_to_replace_an_ability(): void
    {
        $this->app->make(Gate::class)->define('manage-billing', static fn (): bool => false);

        $this->expectException(LogicException::class);
        $this->declareStaff();
    }

    public function test_two_guards_cannot_claim_one_ability_and_nothing_is_written(): void
    {
        $this->declareStaff();

        try {
            (new AuthKitBuilder($this->app))->registerGuard('partner', static fn (GuardSetup $partner) => $partner
                ->model(Partner::class)
                ->gates(['work' => [StaffRole::Owner]]));
            $this->fail('Two guards claimed one ability.');
        } catch (InvalidArgumentException) {
            $this->assertNull($this->app['config']->get('auth.guards.partner'));
        }
    }

    public function test_the_former_name_still_registers(): void
    {
        (new AuthKitBuilder($this->app))->registersImplementation('partner', static fn (GuardSetup $partner) => $partner->model(Partner::class));

        $this->assertSame('partners', $this->app['config']->get('auth.guards.partner.provider'));
    }

    public function test_it_refuses_mistakes(): void
    {
        foreach ([
            static fn (GuardSetup $g) => $g->model(Partner::class)->gates(['work' => []]),
            static fn (GuardSetup $g) => $g->model(Partner::class)->gates(['work' => [null]]),
            static fn (GuardSetup $g) => $g->model(Partner::class)->gates([[StaffRole::Owner]]),
        ] as $mistake) {
            try {
                (new AuthKitBuilder($this->app))->registerGuard('partner', $mistake);
                $this->fail('A mistake was accepted.');
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }

        foreach (['sta:ff', 'staff,web', '', 'st aff'] as $name) {
            try {
                (new AuthKitBuilder($this->app))->registerGuard($name, static fn (GuardSetup $g) => $g->model(Partner::class));
                $this->fail("The guard name [{$name}] was accepted.");
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    private function declareStaff(): void
    {
        (new AuthKitBuilder($this->app))->registerGuard('staff', static fn (GuardSetup $staff) => $staff
            ->model(Staff::class)
            ->gates(['manage-billing' => [StaffRole::Owner], 'work' => StaffRole::cases()]));
    }

    /** @param class-string<\Illuminate\Database\Eloquent\Model> $model */
    private function person(string $model, mixed $role): object
    {
        return (new $model)->forceFill(['id' => 1, 'role' => $role]);
    }
}
