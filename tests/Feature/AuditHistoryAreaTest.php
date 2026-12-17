<?php

declare(strict_types=1);

namespace Larena\Audit\Tests\Feature;

use Closure;
use Illuminate\Support\Facades\DB;
use Larena\Audit\Contracts\AuditHistoryArea;
use Larena\Audit\Providers\AuditServiceProvider;
use Larena\Audit\ReadModel\AuditHistoryReader;
use Larena\Audit\Tests\TestCase;

/**
 * The history of a person whose rights come only from a space (T-041): they see the events of the objects of their
 * area — the pages of their space and of a space nested in it — and nothing else: not a page of another space, not the
 * site's own events (sign-ins, settings, files of no space), in the list, its count, or one event by its id. The
 * administrator of the whole site sees everything, as before.
 */
final class AuditHistoryAreaTest extends TestCase
{
    private const string PAGE_A = 'storage-record:page-a';
    private const string PAGE_A_NESTED = 'storage-record:page-a-open';
    private const string PAGE_B = 'storage-record:page-b';

    protected function setUp(): void
    {
        parent::setUp();
        $this->insertEvent(1, 'storage.record.updated', self::PAGE_A);
        $this->insertEvent(2, 'storage.record.updated', self::PAGE_B);
        $this->insertEvent(3, 'storage.record.created', self::PAGE_A_NESTED);
        $this->insertEvent(4, 'admin_login_succeeded', 'user:admin_identity:10');
        $this->insertEvent(5, 'file_uploaded', 'file:1');
        $this->insertEvent(6, 'access.operation.denied', self::PAGE_B);
    }

    public function testTheAdministratorOfTheWholeSiteSeesEveryEvent(): void
    {
        $reader = $this->reader(static fn (): ?array => null);

        self::assertSame([5, 3, 2, 1], array_column($reader->history(), 'id'));
        self::assertSame([6, 4], array_column($reader->history(true), 'id'));
        self::assertNotNull($reader->find(2));
    }

    public function testASpaceAuthorSeesTheEventsOfTheirAreaOnly(): void
    {
        $reader = $this->reader(static fn (): array => [self::PAGE_A, self::PAGE_A_NESTED]);

        self::assertSame([3, 1], array_column($reader->history(), 'id'));
        self::assertSame([], $reader->history(true), 'sign-ins and refusals are the site\'s, not of the space');
        self::assertSame([3, 1], array_column($reader->events(), 'id'));
        self::assertSame('storage.record.updated', $reader->find(1)['operation_code'] ?? null);
        // Another space's page is not there: not by its id, not by its object.
        self::assertNull($reader->find(2));
        self::assertNull($reader->find(6));
        self::assertNull($reader->find(4));
        self::assertSame([], $reader->history(false, 100, self::PAGE_B));
        self::assertSame([], $reader->history(true, 100, self::PAGE_B));
        self::assertSame([1], array_column($reader->history(false, 100, self::PAGE_A), 'id'));
    }

    public function testAPersonLimitedToAnAreaWithNoOpenObjectSeesNothing(): void
    {
        $reader = $this->reader(static fn (): array => []);

        self::assertSame([], $reader->history());
        self::assertSame([], $reader->history(true));
        self::assertSame([], $reader->events());
        self::assertNull($reader->find(1));
    }

    public function testTheOpenSubjectsComeFromAccessAndTheDeclaredAreas(): void
    {
        $areaA = new class () implements AuditHistoryArea {
            public function subjects(string $actor): ?array
            {
                return $actor === 'user:admin_identity:10' ? ['storage-record:page-a', 'storage-record:page-a-open'] : null;
            }
        };
        $silent = new class () implements AuditHistoryArea {
            public function subjects(string $actor): ?array
            {
                return null;
            }
        };
        $limited = static fn (string $actor): bool => $actor === 'user:admin_identity:10';

        // The administrator, and anyone Access does not limit: everything, as before.
        self::assertNull(AuditServiceProvider::openSubjects(static fn (): string => 'user:admin_identity:1', $limited, static fn (): array => [$areaA])());
        // No signed-in person (a console, a job): the operation's own check decides.
        self::assertNull(AuditServiceProvider::openSubjects(static fn (): ?string => null, $limited, static fn (): array => [$areaA])());
        // A space's author: the subjects of the declared areas, together.
        self::assertSame([self::PAGE_A, self::PAGE_A_NESTED],
            AuditServiceProvider::openSubjects(static fn (): string => 'user:admin_identity:10', $limited, static fn (): array => [$areaA, $silent])());
        // With no area declared, or one that does not say, nothing: the history fails closed.
        self::assertSame([], AuditServiceProvider::openSubjects(static fn (): string => 'user:admin_identity:10', $limited, static fn (): array => [])());
        self::assertSame([], AuditServiceProvider::openSubjects(static fn (): string => 'user:admin_identity:10', $limited, static fn (): array => [$silent])());
    }

    /** @param Closure(): ?list<string> $open */
    private function reader(Closure $open): AuditHistoryReader
    {
        return new AuditHistoryReader(DB::connection(), 100, [], $open);
    }

    private function insertEvent(int $id, string $eventType, string $subject): void
    {
        DB::table('larena_audit_events')->insert([
            'id' => $id,
            'source_package' => 'larena/storage',
            'category' => 'storage_record',
            'event_type' => $eventType,
            'actor' => 'user:admin_identity:1',
            'subject' => $subject,
            'severity' => 'notice',
            'retention_class' => 'operational',
            'correlation_id' => 'correlation-'.$id,
            'occurred_at' => '2026-12-17 08:0'.$id.':00',
            'payload' => '{}',
            'created_at' => '2026-12-17 08:0'.$id.':00',
        ]);
    }
}
