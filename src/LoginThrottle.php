<?php

namespace VoltCMS\UserAccess;

use Exception;

// Shared-storage brute-force lockout keyed by identifier + client IP.
//
// A counter in the session would start over for every client that drops the
// session cookie, and HTTP Basic has no session at all. LoginThrottle persists
// failure counts to the filesystem, so one lockout covers both paths.
//
// Records are small JSON files named by a hash of the key (see key()). After
// $maxAttempts failures within $window seconds the key is locked until the
// window elapses since the last failure; a successful login clears the record.
class LoginThrottle
{
    private string $directory;
    private int $maxAttempts;
    private int $window;

    // $directory must not be shared with other applications: whoever can write
    // to it can lift a lockout.
    public function __construct(string $directory, int $maxAttempts = 10, int $window = 900)
    {
        $this->directory = rtrim($directory, '/');
        $this->maxAttempts = max(1, $maxAttempts);
        $this->window = max(1, $window);
        if (!is_dir($this->directory)) {
            @mkdir($this->directory, 0700, true);
        }
        Utils::protectDirectory($this->directory);
    }

    // The throttle used unless the host passes its own: in the directory of the
    // user store, which is private to this installation.
    public static function forUserProvider(UserProviderInterface $userProvider, int $maxAttempts = 10): self
    {
        if (!$userProvider instanceof UserProvider) {
            throw new Exception('A user provider without a data directory needs a LoginThrottle with one');
        }
        return new self($userProvider->getDirectory() . '/.throttle', $maxAttempts);
    }

    // Builds the throttle key. A known account is counted by its id, so that
    // its name, its e-mail address and every spelling of them share one
    // counter; only an unknown identifier counts as typed. REMOTE_ADDR is used
    // deliberately (not the spoofable X-Forwarded-For) so the lockout cannot be
    // sidestepped by forging a header.
    public function key(string $identifier, ?User $user = null): string
    {
        $ip = $_SERVER['REMOTE_ADDR'] ?? 'cli';
        if ($user !== null && $user->getId() !== '') {
            return 'user|' . $user->getId() . '|' . $ip;
        }
        return 'name|' . trim(strtolower($identifier)) . '|' . $ip;
    }

    private function path(string $key): string
    {
        return $this->directory . '/' . hash('sha256', $key) . '.json';
    }

    private function read(string $key): array
    {
        $path = $this->path($key);
        if (!is_file($path)) {
            return ['count' => 0, 'first' => 0, 'last' => 0];
        }
        $record = json_decode((string) @file_get_contents($path), true);
        if (!is_array($record) || !isset($record['count'], $record['last'])) {
            return ['count' => 0, 'first' => 0, 'last' => 0];
        }
        // A record whose window has fully elapsed is treated as empty.
        if (time() - (int) $record['last'] >= $this->window) {
            return ['count' => 0, 'first' => 0, 'last' => 0];
        }
        return $record;
    }

    public function isLocked(string $key): bool
    {
        $record = $this->read($key);
        return (int) $record['count'] >= $this->maxAttempts;
    }

    public function registerFailure(string $key): void
    {
        $record = $this->read($key);
        $now = time();
        if ((int) $record['count'] === 0) {
            $record['first'] = $now;
        }
        $record['count'] = (int) $record['count'] + 1;
        $record['last'] = $now;
        @file_put_contents($this->path($key), json_encode($record), LOCK_EX);
    }

    public function reset(string $key): void
    {
        $path = $this->path($key);
        if (is_file($path)) {
            @unlink($path);
        }
    }
}
