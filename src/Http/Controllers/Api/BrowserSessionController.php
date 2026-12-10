<?php

declare(strict_types=1);

namespace Simtabi\Laranail\AuthKit\Http\Controllers\Api;

use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Http\JsonResponse;
use Illuminate\Contracts\Hashing\Hasher;
use Simtabi\Laranail\AuthKit\Contracts\BrowserSessionsInterface;
use Simtabi\Laranail\AuthKit\Contracts\PasswordNormalizerInterface;
use Simtabi\Laranail\AuthKit\Contracts\ListBrowserSessionsInterface;
use Simtabi\Laranail\AuthKit\Contracts\PasswordConfirmationsInterface;
use Simtabi\Laranail\AuthKit\Contracts\LogoutOtherBrowserSessionsInterface;
use Simtabi\Laranail\AuthKit\Http\Controllers\Concerns\ResolvesAuthenticatedUser;

/**
 * The account's browser sessions, for a token client such as a mobile app's security screen.
 *
 * Sessions are only listed when the session driver is `database`; otherwise both endpoints say so
 * with `supported: false` rather than answering with an empty list that reads as "none".
 */
final class BrowserSessionController
{
    use ResolvesAuthenticatedUser;

    public function __construct(private BrowserSessionsInterface $sessions) {}

    public function index(Request $request, ListBrowserSessionsInterface $list): JsonResponse
    {
        $current = $request->hasSession() ? $request->session()->getId() : null;

        // The raw session id is left out: it is the value a session cookie carries, and a client
        // has no use for it.
        $sessions = $list->execute($this->authenticatedUser($request), $current)->map(static fn (object $session): array => [
            'ip_address'        => $session->ip_address,
            'user_agent'        => $session->user_agent,
            'last_active_at'    => Carbon::createFromTimestamp($session->last_activity)->toIso8601String(),
            'is_current_device' => $session->is_current_device,
        ])->values()->all();

        return response()->json([
            'status' => 'success',
            'data'   => ['supported' => $this->sessions->isSupported(), 'sessions' => $sessions],
        ])->header('Cache-Control', 'no-store');
    }

    /** Sign out every browser but this request's own, after checking the current password. */
    public function destroyOthers(
        Request $request,
        LogoutOtherBrowserSessionsInterface $logout,
        PasswordConfirmationsInterface $confirmations,
        Hasher $hasher,
        PasswordNormalizerInterface $passwords,
    ): JsonResponse {
        $validated = $request->validate(['password' => ['required', 'string']]);
        $user = $this->authenticatedUserModel($request);

        $confirmations->check($user, $validated['password']);

        if (! $request->hasSession()) {
            // What `SessionGuard::logoutOtherDevices()` does for a browser: a remember-me cookie
            // carries the password hash, so a fresh hash of the same password stops every other
            // browser at its next request. A token request has no session guard to ask, so it is
            // done here; with a session, the action asks the guard itself.
            // Hashed in the form authkit hashes every password it sets; the check above accepted
            // either form, so the password keeps working.
            $user->forceFill([$user->getAuthPasswordName() => $hasher->make($passwords->normalize($validated['password']))])->save();
        }

        $signedOut = $logout->execute($user, $request->hasSession() ? $request->session()->getId() : null);

        return response()->json([
            'status' => 'success',
            'data'   => ['supported' => $this->sessions->isSupported(), 'signed_out' => $signedOut],
        ]);
    }
}
