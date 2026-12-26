<?php

use PHPUnit\Framework\TestCase;
use VoltCMS\UserAccess\Group;
use VoltCMS\UserAccess\GroupProviderInterface;
use VoltCMS\UserAccess\SCIM;
use VoltCMS\UserAccess\SCIMException;
use VoltCMS\UserAccess\SessionAuth;
use VoltCMS\UserAccess\User;
use VoltCMS\UserAccess\UserProviderInterface;

// What a POST or PUT body may contain: known schemas and attributes only, each
// of the right type. Nothing in it reaches the managed fields of an entity.
class SCIMPayloadTest extends TestCase
{
    private const ID = '11111111-1111-1111-1111-111111111111';
    private const OTHER_ID = '22222222-2222-2222-2222-222222222222';
    private const HASH = '$2y$12$KicAYtxg.xPBfMWVd9T/Je38Cmw1QcI70kW91CMD9L0zkpaR3YRpy';

    private array $serverBackup;

    protected function setUp(): void
    {
        $this->serverBackup = $_SERVER;
        $_SERVER['HTTP_HOST'] = 'example.test';
        $_SERVER['SCRIPT_NAME'] = '/index.php';
    }

    protected function tearDown(): void
    {
        $_SERVER = $this->serverBackup;
        $instance = new ReflectionProperty(SessionAuth::class, 'instance');
        $instance->setValue(null, null);
    }

    // A provider holding one user, that records what would be written.
    private function userProvider(?User &$written): UserProviderInterface
    {
        $stored = new User();
        $stored->setAttributes(['_id' => self::ID, '_created' => 1700000000, '_modified' => 1700000000, 'userName' => 'someone', 'passwordHash' => self::HASH]);
        $userProvider = $this->createStub(UserProviderInterface::class);
        $userProvider->method('exists')->willReturnCallback(fn(string $attribute, string $value): bool => $attribute === 'id' && $value === self::ID);
        $userProvider->method('read')->willReturn($stored);
        $write = function (User $user) use (&$written): User {
            $written = clone $user;
            $user->setAttributes(['_created' => 1700000000, '_modified' => 1700000000]);
            return $user;
        };
        $userProvider->method('create')->willReturnCallback($write);
        $userProvider->method('update')->willReturnCallback($write);
        return $userProvider;
    }

    private function scim(UserProviderInterface $userProvider, ?GroupProviderInterface $groupProvider = null): SCIM
    {
        return new SCIM($userProvider, $groupProvider ?? $this->createStub(GroupProviderInterface::class), false);
    }

    private static function user(array $attributes): string
    {
        return json_encode($attributes + ['schemas' => [User::SCHEMA], 'userName' => 'someone']);
    }

    private function assertBadRequest(callable $call): void
    {
        ob_start();
        try {
            $call();
        } catch (SCIMException $e) {
            $this->assertSame(400, $e->getStatus(), $e->getMessage());
            return;
        } finally {
            ob_end_clean();
        }
        $this->fail('Expected the request to be refused');
    }

    public function testAnAttributeCannotBeSmuggledInAsASchema(): void
    {
        $written = null;
        $scim = $this->scim($this->userProvider($written));
        foreach (['passwordHash' => self::HASH, '_id' => self::OTHER_ID, 'loginAttempts' => 5, 'customAttributes' => ['a' => 1]] as $name => $value) {
            $body = self::user(['schemas' => [User::SCHEMA, $name], $name => $value]);
            $this->assertBadRequest(fn() => $scim->createUser($body));
            $this->assertBadRequest(fn() => $scim->putUser($body, self::ID));
        }
        $this->assertNull($written);
    }

    public function testAnUnknownSchemaIsRefused(): void
    {
        $written = null;
        $body = self::user(['schemas' => [User::SCHEMA, 'urn:example:unknown'], 'urn:example:unknown' => ['a' => 1]]);

        $this->assertBadRequest(fn() => $this->scim($this->userProvider($written))->createUser($body));
    }

    public function testTheEnterpriseExtensionIsAcceptedButNotStored(): void
    {
        // Identity providers send it with every user.
        $enterprise = 'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User';
        $written = null;
        $this->expectOutputRegex('/"userName":"someone"/');
        $this->scim($this->userProvider($written))->createUser(self::user(['schemas' => [User::SCHEMA, $enterprise], $enterprise => ['department' => 'x']]));

        $this->assertSame([], $written->getCustomAttributes());
    }

    public function testManagedFieldsAreIgnoredByTheUserEntity(): void
    {
        $user = new User();
        $user->setAttributes(['_id' => self::ID, 'passwordHash' => self::HASH]);
        $user->fromSCIM(['_id' => self::OTHER_ID, '_created' => 1, '_modified' => 1, 'passwordHash' => 'x', 'loginAttempts' => 5, 'schemas' => ['x'], 'displayName' => 'New']);

        $attributes = $user->getAttributes();
        $this->assertSame('New', $attributes['displayName']);
        $this->assertSame(self::ID, $attributes['_id']);
        $this->assertSame(self::HASH, $attributes['passwordHash']);
        $this->assertSame(0, $attributes['loginAttempts']);
        $this->assertSame([User::SCHEMA], $attributes['schemas']);
    }

    public function testManagedFieldsOfAGroupCannotBeSet(): void
    {
        $stored = new Group();
        $stored->setAttributes(['_id' => self::ID, '_created' => 1700000000, '_modified' => 1700000000, 'displayName' => 'Team']);
        $groupProvider = $this->createStub(GroupProviderInterface::class);
        $groupProvider->method('exists')->willReturnCallback(fn(string $attribute, string $value): bool => $attribute === 'id' && $value === self::ID);
        $groupProvider->method('read')->willReturn($stored);
        $written = null;
        $groupProvider->method('update')->willReturnCallback(function (Group $group) use (&$written): Group {
            $written = $group;
            return $group;
        });
        $unused = null;

        $this->expectOutputRegex('/"id":"' . self::ID . '"/');
        $this->scim($this->userProvider($unused), $groupProvider)->putGroup(json_encode([
            'schemas' => [Group::SCHEMA], 'displayName' => 'Team', '_id' => self::OTHER_ID, '_created' => 1,
        ]), self::ID);
        $this->assertSame(self::ID, $written->getId());
    }

}
