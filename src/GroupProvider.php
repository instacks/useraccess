<?php

namespace VoltCMS\UserAccess;

use Exception;

class GroupProvider implements GroupProviderInterface
{
    private static ?self $instance = null;
    private DocumentStore $store;

    public static function getInstance(?array $config = null): self
    {
        if (self::$instance === null) {
            if (empty($config) || empty($config['directory'])) {
                $directory = 'data';
            } else {
                $directory = $config['directory'];
            }
            self::$instance = new self();
            self::$instance->store = new DocumentStore($directory);
            self::$instance->createAdminGroup();
        }
        return self::$instance;
    }

    private function __construct()
    {}

    private function __clone(): void
    {}

    public function __wakeup(): void
    {
        throw new Exception('Cannot unserialize Object');
    }

    public function exists(string $attribute, string $value): bool
    {
        return !empty($this->find($attribute, $value));
    }

    public function read(string $attribute, string $value): Group
    {
        $result = $this->find($attribute, $value);
        if (count($result) !== 1) {
            throw new Exception('EXCEPTION_ENTRY_NOT_EXIST');
        }
        return $result[0];
    }

    public function create(Group $group): Group
    {
        return Lock::exclusive(function () use ($group) {
            $this->assertUnique($group, null);
            return $this->documentToEntry($this->store->create($group->getAttributes()));
        });
    }

    public function readAll(): array
    {
        return $this->documentsToEntries($this->store->readAll());
    }

    // Exact matches only, but regardless of case; 'id' is looked up like any
    // other attribute.
    public function find(string $attribute, string $value): array
    {
        return $this->documentsToEntries($this->store->find($attribute, $value));
    }

    public function update(Group $group): Group
    {
        return Lock::exclusive(function () use ($group) {
            $this->assertUnique($group, $this->read('id', $group->getId()));
            $this->store->update($group->getId(), $group->getAttributes());
            return $group;
        });
    }

    // Refuses a display name another group has. See UserProvider::assertUnique().
    private function assertUnique(Group $group, ?Group $stored): void
    {
        if ($stored !== null && strcasecmp($group->getDisplayName(), $stored->getDisplayName()) === 0) {
            return;
        }
        foreach ($this->find('displayName', $group->getDisplayName()) as $other) {
            if ($other->getId() !== $group->getId()) {
                throw new Exception('EXCEPTION_GROUP_ALREADY_EXIST');
            }
        }
    }

    public function delete(string $id): void
    {
        $id = trim(strtolower($id));
        Lock::exclusive(function () use ($id) {
            if ($this->exists('id', $id)) {
                $this->store->delete($id);
            } else {
                throw new Exception('EXCEPTION_ENTRY_NOT_EXIST');
            }
        });
    }

    public function deleteAll(): void
    {
        Lock::exclusive(function () {
            $this->store->deleteAll();
            $this->createAdminGroup();
        });
    }

    private function createAdminGroup(): void
    {
        if (!$this->exists('displayName', 'Administrators')) {
            $administrators = new Group();
            $administrators->setDisplayName('Administrators');
            $this->create($administrators);
        }
    }

    private function documentsToEntries(array $items): array
    {
        $result = [];
        foreach ($items as $item) {
            $result[] = $this->documentToEntry($item);
        }
        return $result;
    }

    private function documentToEntry(array $attributes): Group
    {
        $group = new Group();
        $group->setAttributes($attributes);
        return $group;
    }

}
