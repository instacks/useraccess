<?php

namespace VoltCMS\UserAccess;

use VoltCMS\FileDB\FileDB;

// What the three providers need from FileDB, with the parts of its behavior
// that do not fit an identity store corrected in one place.
//
// FileDB's own search expands '*' wildcards, so a lookup built from client
// input could match a document other than the one it names. find() here
// compares whole values instead.
class DocumentStore
{
    private FileDB $db;

    public function __construct(string $directory)
    {
        $this->db = new FileDB($directory);
        Utils::protectDirectory($directory);
    }

    // The document with this id, or null. Ids become file names, so anything
    // but a UUID is answered without touching the file system.
    public function read(string $id): ?array
    {
        $id = trim(strtolower($id));
        if (!preg_match(Sanitizer::REGEX_UUID, $id)) {
            return null;
        }
        return $this->db->read($id)[0] ?? null;
    }

    public function readAll(): array
    {
        return $this->db->readAll();
    }

    // The documents whose $attribute is exactly $value. Names and e-mail
    // addresses are compared without regard to (ASCII) case, as SCIM defines
    // them; pass $caseSensitive for values where case carries meaning.
    public function find(string $attribute, string $value, bool $caseSensitive = false): array
    {
        $attribute = trim($attribute);
        $value = trim($value);
        if ($attribute === 'id') {
            $document = $this->read($value);
            return $document === null ? [] : [$document];
        }
        $matches = [];
        foreach ($this->readAll() as $document) {
            $candidate = $document[$attribute] ?? null;
            if (!is_scalar($candidate)) {
                continue;
            }
            $candidate = (string) $candidate;
            if ($caseSensitive ? $candidate === $value : strcasecmp($candidate, $value) === 0) {
                $matches[] = $document;
            }
        }
        return $matches;
    }

    // Stores a new document and returns it with the id FileDB gave it.
    public function create(array $attributes): array
    {
        return $this->db->read($this->db->create($attributes))[0];
    }

    public function update(string $id, array $attributes): void
    {
        $this->db->update($id, $attributes);
    }

    public function delete(string $id): void
    {
        $this->db->delete($id);
    }

    public function deleteAll(): void
    {
        $this->db->deleteAll();
    }

}
