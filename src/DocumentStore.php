<?php

namespace VoltCMS\UserAccess;

use Closure;
use Exception;
use Throwable;
use VoltCMS\FileDB\FileDB;

// What the three providers need from FileDB, with the parts of its behavior
// that do not fit an identity store corrected in one place.
//
// FileDB's own search expands '*' wildcards, so a lookup built from client
// input could match a document other than the one it names. find() here
// compares whole values instead.
//
// FileDB also gives up on the whole directory when one file in it cannot be
// read. Here such a file is logged and skipped, so that one damaged account
// does not lock everybody else out. isDamaged() tells the providers about it:
// what the file held is unknown, so they must not hand its name to anyone else.
//
// FileDB writes straight into the file, where a reader can find half a document
// and a crash or a full disk leaves one. Here it writes to a staging directory,
// and only a complete document is moved into place.
/** @template T of object */
class DocumentStore
{
    private const FILE_EXTENSION = '.json';
    private const STAGING_DIRECTORY = '/.staging';
    private FileDB $db;
    private FileDB $staging;
    private string $directory;
    /** @var Closure(array<string, mixed>): ?T */
    private Closure $restore;
    /** @var array<string, true> */
    private array $reported = [];

    // $restore turns a document into its entity. It returns null for a document
    // of another kind and throws for one that is damaged.
    /** @param Closure(array<string, mixed>): ?T $restore */
    public function __construct(string $directory, Closure $restore)
    {
        $directory = rtrim($directory, '/') ?: '/';
        $this->db = new FileDB($directory);
        $this->staging = new FileDB($directory . self::STAGING_DIRECTORY);
        $this->directory = $directory;
        $this->restore = $restore;
        Utils::protectDirectory($directory);
        Lock::addDirectory($directory);
    }

    public function getDirectory(): string
    {
        return $this->directory;
    }

    // The entity with this id, or null. Ids become file names, so anything but
    // a UUID is answered without touching the file system.
    /** @return ?T */
    public function read(string $id): ?object
    {
        $id = trim(strtolower($id));
        if (!preg_match(Sanitizer::REGEX_UUID, $id)) {
            return null;
        }
        try {
            return $this->load($id)[1] ?? null;
        } catch (Throwable $e) {
            $this->report($id, $e);
            return null;
        }
    }

    /** @return list<T> */
    public function readAll(): array
    {
        return array_column($this->loadAll(), 1);
    }

    // The entities whose $attribute is exactly $value. Names and e-mail
    // addresses are compared without regard to (ASCII) case, as SCIM defines
    // them; pass $caseSensitive for values where case carries meaning.
    /** @return list<T> */
    public function find(string $attribute, string $value, bool $caseSensitive = false): array
    {
        $attribute = trim($attribute);
        $value = trim($value);
        if ($attribute === 'id') {
            $entity = $this->read($value);
            return $entity === null ? [] : [$entity];
        }
        $matches = [];
        foreach ($this->loadAll() as [$document, $entity]) {
            $candidate = $document[$attribute] ?? null;
            if (!is_scalar($candidate)) {
                continue;
            }
            $candidate = (string) $candidate;
            if ($caseSensitive ? $candidate === $value : strcasecmp($candidate, $value) === 0) {
                $matches[] = $entity;
            }
        }
        return $matches;
    }

    // Whether there is a file whose content is unknown.
    public function isDamaged(): bool
    {
        $damaged = false;
        $this->loadAll($damaged);
        return $damaged;
    }

    // Stores a new document and returns its entity, with the id FileDB gave it.
    /**
     * @param array<string, mixed> $attributes
     * @return T
     */
    public function create(array $attributes): object
    {
        return $this->publish($this->staging->create($attributes));
    }

    // Returns the entity as it is stored now, with its new timestamp.
    /**
     * @param array<string, mixed> $attributes
     * @return T
     */
    public function update(string $id, array $attributes): object
    {
        // FileDB merges the attributes into the document it finds, so it needs a
        // copy of the current one.
        if (!copy($this->file($id), $this->stagedFile($id)) || !chmod($this->stagedFile($id), fileperms($this->file($id)) & 0777)) {
            throw new Exception('Cannot write to the directory ' . $this->directory . self::STAGING_DIRECTORY);
        }
        try {
            $this->staging->update($id, $attributes);
            return $this->publish($id);
        } finally {
            if (is_file($this->stagedFile($id))) {
                unlink($this->stagedFile($id));
            }
        }
    }

    public function delete(string $id): void
    {
        $this->db->delete($id);
    }

    public function deleteAll(): void
    {
        $this->reported = [];
        foreach ($this->ids() as $id) {
            try {
                $this->db->delete($id);
            } catch (Throwable) {
                // FileDB reads a file before it deletes it.
                unlink($this->file($id));
            }
        }
    }

    // Moves a staged document into place and returns its entity. Reading it back
    // first makes sure that it is complete, and syncing it that it is still so
    // after a power failure.
    /** @return T */
    private function publish(string $id): object
    {
        $this->staging->read($id);
        $handle = fopen($this->stagedFile($id), 'r+');
        if ($handle !== false) {
            fsync($handle);
            fclose($handle);
        }
        if (!rename($this->stagedFile($id), $this->file($id))) {
            throw new Exception('Cannot write to the directory ' . $this->directory);
        }
        return $this->load($id)[1] ?? throw new Exception('EXCEPTION_ENTRY_NOT_EXIST');
    }

    private function file(string $id): string
    {
        return $this->directory . '/' . $id . self::FILE_EXTENSION;
    }

    private function stagedFile(string $id): string
    {
        return $this->directory . self::STAGING_DIRECTORY . '/' . $id . self::FILE_EXTENSION;
    }

    // The names of the document files. Not glob(), which would read brackets in
    // the directory's name as a pattern.
    /** @return list<string> */
    private function ids(): array
    {
        $ids = [];
        foreach (scandir($this->directory) ?: [] as $file) {
            if (str_ends_with($file, self::FILE_EXTENSION)) {
                $ids[] = substr($file, 0, -strlen(self::FILE_EXTENSION));
            }
        }
        return $ids;
    }

    /** @return list<array{array<string, mixed>, T}> */
    private function loadAll(bool &$damaged = false): array
    {
        $loaded = [];
        foreach ($this->ids() as $id) {
            try {
                $loaded[] = $this->load($id);
                unset($this->reported[$id]);
            } catch (Throwable $e) {
                $damaged = true;
                $this->report($id, $e);
            }
        }
        return array_values(array_filter($loaded));
    }

    // One document and its entity. Null when there is none, or when it belongs
    // to another provider; throws when it cannot be read.
    /** @return ?array{array<string, mixed>, T} */
    private function load(string $id): ?array
    {
        /** @var ?array<string, mixed> $document */
        $document = $this->db->read($id)[0] ?? null;
        $entity = $document === null ? null : ($this->restore)($document);
        if ($entity === null) {
            return null;
        }
        if (($document['_id'] ?? null) !== $id) {
            throw new Exception('The id in the document is not the name of the file.');
        }
        return [$document, $entity];
    }

    private function report(string $id, Throwable $e): void
    {
        if (!isset($this->reported[$id])) {
            $this->reported[$id] = true;
            error_log('UserAccess: skipping the unreadable file ' . $this->file($id) . ' (' . $e->getMessage() . ')');
        }
    }

}
