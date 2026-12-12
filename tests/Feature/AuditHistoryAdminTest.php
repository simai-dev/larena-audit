<?php

declare(strict_types=1);

namespace Larena\Audit\Tests\Feature;

use Illuminate\Support\Facades\DB;
use Larena\Audit\Tests\TestCase;

final class AuditHistoryAdminTest extends TestCase
{
    public function testEmptyHistoryHasUsefulState(): void
    {
        $this->get('/admin/audit')
            ->assertOk()
            ->assertSee('Audit history')
            ->assertSee('No Page activity yet')
            ->assertSee('data-larena-audit-empty', false);
    }

    public function testNewestEventsRenderThroughSafeAllowlist(): void
    {
        $this->insertEvent(1, 'file_uploaded', [
            'slug' => 'welcome',
            'status' => 'draft',
            'version' => '1',
            'body' => 'TOP SECRET BODY',
            'token' => 'do-not-render',
            'unknown' => '<script>unsafe</script>',
        ]);
        $this->insertEvent(2, 'file_metadata_updated', [
            'slug' => '<welcome>',
            'status' => 'published',
            'version' => 2,
        ]);
        $this->insertEvent(3, 'file_used', [
            'operation' => 'used',
            'status' => 'review',
            'body' => 'REVIEW BODY MUST STAY PRIVATE',
        ]);
        $this->insertEvent(4, 'file_deleted', [
            'operation' => 'deleted',
            'source_revision' => 1,
            'revision' => 6,
            'token' => 'restore-token-must-not-render',
        ]);
        $this->insertEvent(5, 'unrelated_event', ['slug' => 'not-visible'], 'larena/auth', 'identity');

        $response = $this->get('/admin/audit');

        $response->assertOk()
            ->assertSee('data-larena-audit-history="persistent"', false)
            // The events reach the admin shell's shared list as a plain description.
            ->assertSee('data-larena-fixture-list="audit-history"', false)
            ->assertSee('data-page-id="page.admin.audit-history"', false)
            ->assertSeeInOrder(['File deleted', 'File used on page', 'File metadata updated', 'File uploaded'])
            ->assertDontSee('larena-audit::admin.operations')
            ->assertSee('<welcome>')
            ->assertSee('user:admin_identity:1')
            ->assertSee('published')
            ->assertDontSee('TOP SECRET BODY')
            ->assertDontSee('do-not-render')
            ->assertDontSee('REVIEW BODY MUST STAY PRIVATE')
            ->assertDontSee('restore-token-must-not-render')
            ->assertDontSee('unsafe')
            ->assertDontSee('not-visible')
            ->assertDontSee('"payload"');

        self::assertSame(5, DB::table('larena_audit_events')->count());
    }

    public function testDefaultRouteContractRequiresAuthenticatedAdministrator(): void
    {
        /** @var array<string, mixed> $config */
        $config = require __DIR__ . '/../../config/larena-audit.php';

        self::assertSame([
            'web',
            'larena-auth.entry',
            'larena-auth.admin-required',
            'larena-admin.locale',
            'access:audit.history.read',
        ], $config['admin']['middleware']);
        self::assertSame(['local', 'testing'], $config['admin']['allowed_environments']);
    }

    public function testSecurityLifecycleEventsUseSafeProjection(): void
    {
        $this->insertEvent(1, 'auth.user.created', [
            'role' => 'editor', 'password' => 'must-not-render', 'password_hash' => 'must-not-render-either',
        ], 'larena/auth', 'identity_lifecycle');

        $this->get('/admin/audit')->assertOk()
            ->assertSee('Security activity')
            ->assertSee('auth.user.created')
            ->assertSee('role')
            ->assertSee('editor')
            ->assertDontSee('must-not-render');
    }

    public function testStorageEventsAppearThroughSafeProjection(): void
    {
        $this->insertEvent(1, 'storage.record.created', [
            'version' => 1, 'operation' => 'create',
            'values' => ['title' => 'RECORD VALUE MUST STAY PRIVATE'],
            'field_key' => 'secret-field-key',
        ], 'larena/storage', 'storage_record');
        $this->insertEvent(2, 'storage.workbench.structure.archived', [
            'operation' => 'archive', 'definition' => 'STRUCTURE DEFINITION MUST STAY PRIVATE',
        ], 'larena/storage', 'storage_structure');
        $this->insertEvent(3, 'storage.schema.version_rejected', [
            'reason' => 'incompatible', 'target_definition' => 'TARGET DEFINITION MUST STAY PRIVATE',
        ], 'larena/storage', 'storage_schema');
        $this->insertEvent(4, 'storage.locale.written', ['value' => 'LOCALIZED VALUE MUST STAY PRIVATE'], 'larena/storage', 'storage_locale');

        $this->get('/admin/audit')->assertOk()
            ->assertSeeInOrder(['Storage activity', 'Schema version rejected', 'Structure archived', 'Record created'])
            ->assertSee('storage.record.created')
            ->assertSee('incompatible')
            ->assertDontSee('larena-audit::admin.operations')
            ->assertDontSee('MUST STAY PRIVATE')
            ->assertDontSee('secret-field-key');
    }

    public function testDeclaredNamesReplaceRawReferences(): void
    {
        // The package that owns the people names them; a stale or foreign declaration is skipped.
        config()->push('larena-audit.reference_names', \Larena\Audit\Tests\Fixtures\Names\PeopleNames::class);
        config()->push('larena-audit.reference_names', 'Larena\\Gone\\RemovedNames');
        config()->push('larena-audit.reference_names', \stdClass::class);
        $this->insertEvent(1, 'file_uploaded', ['slug' => 'welcome']);

        $this->get('/admin/audit')->assertOk()
            ->assertSee('Anna Admin')
            ->assertDontSee('user:admin_identity:1')
            ->assertDontSee('Not on the page')
            // Nobody names files here: the subject stays its reference.
            ->assertSee('file:1');
    }

    public function testDeclaredEventFamiliesAppearWithTheirOwnLabel(): void
    {
        // A package declares its family in its own provider; the audit package names none of them.
        config()->push('larena-audit.history_sources', ['prefix' => 'env.', 'label' => 'larena-audit::admin.title']);
        config()->push('larena-audit.history_sources', ['prefix' => 'every', 'label' => 'Wider than a family']);
        // A family of underscored types closes with its underscore (larena/setting's `setting_`).
        config()->push('larena-audit.history_sources', ['prefix' => 'setting_', 'label' => 'Settings']);
        app('translator')->addLines(['admin.title' => 'Server activity'], 'en', 'larena-audit');
        $this->insertEvent(1, 'env.person.owner_assigned', ['owner' => 'demo', 'token' => 'must-not-render'], 'larena/env', 'panel');
        $this->insertEvent(2, 'envelope.sealed', ['owner' => 'not-a-family'], 'larena/other', 'other');
        $this->insertEvent(3, 'setting_changed', ['operation' => 'changed'], 'larena/setting', 'settings');
        $this->insertEvent(4, 'settings_imported', ['owner' => 'not-the-family'], 'larena/other', 'other');

        $this->get('/admin/audit')->assertOk()
            ->assertSee('Server activity')
            ->assertSee('env.person.owner_assigned')
            ->assertSee('demo')
            ->assertDontSee('must-not-render')
            // `env.` is a family of its own: an event that only starts with the same letters stays out, and a
            // declaration without a closing dot is ignored.
            ->assertDontSee('envelope.sealed')
            ->assertDontSee('Wider than a family')
            ->assertSee('setting_changed')
            ->assertDontSee('settings_imported');
    }

    public function testStorageEventsHaveRussianLabels(): void
    {
        $this->insertEvent(1, 'storage.record.deleted', ['operation' => 'archive'], 'larena/storage', 'storage_record');
        $this->insertEvent(2, 'storage.record.purged', ['operation' => 'purge'], 'larena/storage', 'storage_record');
        $this->app->setLocale('ru');

        $this->get('/admin/audit')->assertOk()
            ->assertSee('Запись удалена навсегда')
            ->assertSee('Запись перемещена в архив')
            ->assertDontSee('larena-audit::admin.operations');
    }

    public function testEveryReaderLabelHasEnglishAndRussianTranslations(): void
    {
        $source = (string) file_get_contents(__DIR__ . '/../../src/ReadModel/AuditHistoryReader.php');
        preg_match('/function operationLabel.*$/s', $source, $method);
        preg_match_all("/=> '([^']+)'/", $method[0] ?? '', $matches);
        $labels = array_values(array_unique($matches[1]));

        /** @var array{operations: array<string, string>} $en */
        $en = require __DIR__ . '/../../resources/lang/en/admin.php';
        /** @var array{operations: array<string, string>} $ru */
        $ru = require __DIR__ . '/../../resources/lang/ru/admin.php';

        self::assertContains('Storage activity', $labels);
        self::assertContains('Record purged', $labels);
        foreach ($labels as $label) {
            self::assertArrayHasKey($label, $en['operations'], $label);
            self::assertArrayHasKey($label, $ru['operations'], $label);
        }
        self::assertSame(array_keys($en['operations']), array_keys($ru['operations']));
    }

    public function testHistorySurfaceHasRussianTranslationParity(): void
    {
        $this->insertEvent(1, 'file_used', [
            'operation' => 'used',
            'status' => 'review',
        ]);
        $this->insertEvent(2, 'file_deleted', [
            'operation' => 'deleted',
            'source_revision' => 1,
        ]);
        $this->app->setLocale('ru');

        $this->get('/admin/audit')
            ->assertOk()
            ->assertSee('История действий')
            ->assertSee('Файл удалён')
            ->assertSee('Файл добавлен на страницу')
            ->assertDontSee('larena-audit::admin.operations');
    }

    /** @param array<string, mixed> $payload */
    private function insertEvent(
        int $id,
        string $eventType,
        array $payload,
        string $sourcePackage = 'larena/file-manager',
        string $category = 'file',
    ): void {
        DB::table('larena_audit_events')->insert([
            'id' => $id,
            'source_package' => $sourcePackage,
            'category' => $category,
            'event_type' => $eventType,
            'actor' => 'user:admin_identity:1',
            'subject' => 'file:1',
            'severity' => 'notice',
            'retention_class' => 'operational',
            'correlation_id' => 'correlation-' . $id,
            'occurred_at' => '2026-07-10 08:0' . $id . ':00',
            'payload' => json_encode($payload, JSON_THROW_ON_ERROR),
            'created_at' => '2026-07-10 08:0' . $id . ':00',
        ]);
    }
}
