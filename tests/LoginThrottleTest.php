<?php

use PHPUnit\Framework\TestCase;
use VoltCMS\UserAccess\GroupProvider;
use VoltCMS\UserAccess\LoginThrottle;
use VoltCMS\UserAccess\SCIM;
use VoltCMS\UserAccess\SessionAuth;
use VoltCMS\UserAccess\User;
use VoltCMS\UserAccess\UserProvider;
use VoltCMS\UserAccess\UserProviderInterface;

class LoginThrottleTest extends TestCase
{
    private const DIRECTORY = 'tests/data/throttle';

    private array $serverBackup;
    private UserProvider $userProvider;
    private GroupProvider $groupProvider;

    protected function setUp(): void
    {
        $this->serverBackup = $_SERVER;
        $_SESSION = [];
        $_SERVER['REMOTE_ADDR'] = 'test-' . uniqid();
        $this->userProvider = UserProvider::getInstance(['directory' => 'tests/data/users']);
        $this->groupProvider = GroupProvider::getInstance(['directory' => 'tests/data/groups']);
        $this->userProvider->deleteAll();
        $this->groupProvider->deleteAll();
        self::resetSessionAuth();
        self::emptyDirectory();
    }

    protected function tearDown(): void
    {
        $this->groupProvider->deleteAll();
        $this->userProvider->deleteAll();
        self::resetSessionAuth();
        self::emptyDirectory();
        $_SERVER = $this->serverBackup;
        $_SESSION = [];
        http_response_code(200);
    }

    private static function resetSessionAuth(): void
    {
        (new ReflectionProperty(SessionAuth::class, 'instance'))->setValue(null, null);
    }

    private static function records(string $directory = self::DIRECTORY): array
    {
        return glob($directory . '/*.json');
    }

    private static function emptyDirectory(): void
    {
        array_map(unlink(...), self::records());
    }

    // The answer to an administrator's request with HTTP Basic.
    private function basicStatus(string $password): int
    {
        $_SERVER['HTTP_AUTHORIZATION'] = 'Basic ' . base64_encode('throttled:' . $password);
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['REQUEST_URI'] = '/scim/users';
        $_SERVER['SCRIPT_NAME'] = '/index.php';
        $_SERVER['HTTP_HOST'] = 'example.test';
        ob_start();
        (new SCIM($this->userProvider, $this->groupProvider))->runRouter();
        $body = json_decode((string) ob_get_clean(), true);
        return (int) ($body['status'] ?? 200);
    }

    public function testRecordsAreKeptBesideTheUsersByDefault(): void
    {
        $sessionAuth = SessionAuth::getInstance($this->userProvider, $this->groupProvider);
        $before = count(self::records('tests/data/users/.throttle'));
        $sessionAuth->login('nobody', 'wrong-password', $sessionAuth->getCsrfToken());

        $this->assertCount($before + 1, self::records('tests/data/users/.throttle'));
        $this->assertSame([], $this->userProvider->readAll());
    }

    public function testTheThrottleCanBeConfigured(): void
    {
        $sessionAuth = SessionAuth::getInstance($this->userProvider, $this->groupProvider, throttle: new LoginThrottle(self::DIRECTORY, 1));
        $sessionAuth->login('nobody', 'wrong-password', $sessionAuth->getCsrfToken());
        $this->assertCount(1, self::records());
        $sessionAuth->login('nobody', 'wrong-password', $sessionAuth->getCsrfToken());

        $this->assertSame(429, http_response_code());
    }

    public function testBasicHonorsTheConfiguredLimit(): void
    {
        $user = new User();
        $user->setUserName('throttled');
        $user->setPassword('password');
        $user = $this->userProvider->create($user);
        $administrators = $this->groupProvider->read('displayName', GroupProvider::ADMINISTRATORS);
        $administrators->addMember($user->getId());
        $this->groupProvider->update($administrators);
        SessionAuth::getInstance($this->userProvider, $this->groupProvider, 2);

        $this->assertSame(200, $this->basicStatus('password'));
        $this->assertSame(401, $this->basicStatus('wrong-password'));
        $this->assertSame(401, $this->basicStatus('wrong-password'));
        $this->assertSame(401, $this->basicStatus('password'));
    }

    public function testAProviderWithoutADirectoryNeedsAThrottle(): void
    {
        $this->expectExceptionMessage('needs a LoginThrottle');
        LoginThrottle::forUserProvider($this->createStub(UserProviderInterface::class));
    }

}
