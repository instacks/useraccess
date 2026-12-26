<?php

namespace VoltCMS\UserAccess;

use Exception;

class Group
{
    public const RESOURCE_TYPE = 'Group';
    public const SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:Group';
    private string $_id = '';
    // Unix timestamps; 0 until the entity is stored.
    private int $_created = 0;
    private int $_modified = 0;
    private array $schemas = [self::SCHEMA];
    private string $displayName = '';
    private array $members = [];

    public function getId(): string
    {
        return $this->_id;
    }

    public function getModified(): int
    {
        return $this->_modified;
    }

    // An entity tag for the current state. Weak, because the response also
    // depends on the address it is requested under.
    public function getVersion(): string
    {
        return 'W/"' . md5((string) json_encode($this->getAttributes(), JSON_INVALID_UTF8_SUBSTITUTE)) . '"';
    }

    public function getDisplayName(): string
    {
        return $this->displayName;
    }

    public function setDisplayName(string $displayName): void
    {
        $this->displayName = trim($displayName);
    }

    public function getMembers(): array
    {
        return $this->members;
    }

    public function addMembers(array $members): void
    {
        foreach ($members as $member) {
            $this->addMember($member);
        }
    }

    public function setMembers(array $members): void
    {
        $this->members = [];
        $this->addMembers($members);
    }

    public function hasMember(string $member): bool
    {
        return in_array(self::normalizeId($member), $this->members, true);
    }

    // Ignores an id no user has, so that a group never refers to nobody.
    public function addMember(string $member): void
    {
        $member = self::normalizeId($member);
        if ($member === '') {
            throw new Exception('EXCEPTION_EMPTY_ID');
        }
        if (!$this->hasMember($member) && UserProvider::getInstance()->exists('id', $member)) {
            $this->members[] = $member;
        }
    }

    public function removeMember(string $member): void
    {
        $this->members = array_values(array_diff($this->members, [self::normalizeId($member)]));
    }

    // User ids are looked up regardless of case but stored in lower case.
    private static function normalizeId(string $id): string
    {
        return strtolower(trim($id));
    }

    public function getAttributes(): array
    {
        $attributes = [];
        $attributes['_id'] = $this->_id;
        $attributes['_created'] = $this->_created;
        $attributes['_modified'] = $this->_modified;
        $attributes['schemas'] = $this->schemas;
        $attributes['displayName'] = $this->displayName;
        $attributes['members'] = $this->members;
        return $attributes;
    }

    public function getLocation(): string
    {
        return Utils::getBaseUrl() . 'scim/groups/' . $this->_id;
    }

    public function toSCIM(): array
    {
        $userProvider = UserProvider::getInstance();
        $members = [];
        foreach ($this->members as $member) {
            if ($userProvider->exists('id', $member)) {
                $user = $userProvider->read('id', $member);
                $members[] = [
                    'value' => $member,
                    'display' => $user->getDisplayName(),
                    '$ref' => $user->getLocation(),
                ];
            }
        }
        return [
            'schemas' => [self::SCHEMA],
            'id' => $this->_id,
            'displayName' => $this->displayName,
            'members' => $members,
            'meta' => [
                'resourceType' => self::RESOURCE_TYPE,
                'created' => date(DATE_ATOM, $this->_created),
                'lastModified' => date(DATE_ATOM, $this->_modified),
                'version' => $this->getVersion(),
                'location' => $this->getLocation(),
            ],
        ];
    }

    // Restores a stored document, whose keys are those of getAttributes().
    // Members are taken as they are: looking them up here would drop one whose
    // file is unreadable at the moment. Input from anywhere else goes through
    // the setters or fromSCIM().
    public function setAttributes(array $attributes): void
    {
        if (array_key_exists('schemas', $attributes)) {
            $this->schemas = $attributes['schemas'];
        }
        if (array_key_exists('_id', $attributes)) {
            $this->_id = $attributes['_id'];
        }
        if (array_key_exists('displayName', $attributes)) {
            $this->displayName = $attributes['displayName'];
        }
        if (array_key_exists('members', $attributes)) {
            $this->members = $attributes['members'];
        }
        if (array_key_exists('_created', $attributes)) {
            $this->_created = (int) $attributes['_created'];
        }
        if (array_key_exists('_modified', $attributes)) {
            $this->_modified = (int) $attributes['_modified'];
        }
    }

    // Takes over what a client sent. Only the attributes named here are read;
    // one the client leaves out keeps its value.
    public function fromSCIM(array $attributes): void
    {
        if (array_key_exists('displayName', $attributes)) {
            $this->setDisplayName(Sanitizer::requireString($attributes['displayName']));
        }
        if (array_key_exists('members', $attributes)) {
            $this->setMembers(self::memberIdsFromSCIM($attributes['members']));
        }
    }

    // The ids in a SCIM 'members' value: a list of {"value": id} objects or of
    // bare ids, or a single one of either.
    public static function memberIdsFromSCIM(mixed $value): array
    {
        $members = is_array($value) && array_is_list($value) ? $value : [$value];
        return array_map(function (mixed $member): string {
            return Sanitizer::requireString(is_array($member) ? ($member['value'] ?? null) : $member);
        }, $members);
    }

}
