<?php

declare(strict_types=1);

namespace Larena\Audit\Providers;

use Closure;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Database\DatabaseManager;
use Illuminate\Support\ServiceProvider;
use Larena\Access\Runtime\AccessOperationRegistry;
use Larena\Access\ValueObjects\AccessOperationDescriptor;
use Larena\Audit\Admin\AuditHistoryPresenter;
use Larena\Audit\Contracts\AuditHistoryArea;
use Larena\Audit\Contracts\AuditReferenceNames;
use Larena\Audit\Contracts\AuditSink;
use Larena\Audit\Contracts\ConnectionBoundAuditEventPipeline;
use Larena\Audit\Runtime\AuditEventPipeline;
use Larena\Audit\Runtime\DatabaseAuditEventPipeline;
use Larena\Audit\Runtime\DefaultAuditRedactor;
use Larena\Audit\ReadModel\AuditHistoryReader;
use Larena\Audit\Sinks\DatabaseAuditSink;

final class AuditServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/../../config/larena-audit.php', 'larena-audit');
        // Core installs record their install audit trail here; without Core nothing is registered.
        if (interface_exists(\Larena\Core\Contracts\InstallAuditTrailAdapter::class)) {
            $this->app->singletonIf(\Larena\Core\Contracts\InstallAuditTrailAdapter::class, \Larena\Audit\Install\CoreInstallAuditTrailAdapter::class);
        }
        $this->app->bind(DatabaseAuditSink::class, static function (Application $app): DatabaseAuditSink {
            /** @var DatabaseManager $database */
            $database = $app->make(DatabaseManager::class);

            return new DatabaseAuditSink($database->connection());
        });
        $this->app->bind(AuditSink::class, DatabaseAuditSink::class);
        $this->app->bind(AuditEventPipeline::class, static function (Application $app): AuditEventPipeline {
            return new AuditEventPipeline(
                new DefaultAuditRedactor(),
                [$app->make(DatabaseAuditSink::class)],
            );
        });
        $this->app->bind(DatabaseAuditEventPipeline::class, static function (Application $app): DatabaseAuditEventPipeline {
            /** @var DatabaseManager $database */
            $database = $app->make(DatabaseManager::class);

            return new DatabaseAuditEventPipeline($database->connection());
        });
        $this->app->alias(DatabaseAuditEventPipeline::class, ConnectionBoundAuditEventPipeline::class);
        $this->app->bind(AuditHistoryReader::class, static function (Application $app): AuditHistoryReader {
            /** @var DatabaseManager $database */
            $database = $app->make(DatabaseManager::class);

            return new AuditHistoryReader(
                $database->connection(),
                (int) $app->make(ConfigRepository::class)->get('larena-audit.admin.limit', 100),
                self::historySources($app->make(ConfigRepository::class)->get('larena-audit.history_sources', [])),
                self::historyArea($app),
            );
        });
        $this->app->bind(AuditHistoryPresenter::class, static function (Application $app): AuditHistoryPresenter {
            $names = [];
            $declared = $app->make(ConfigRepository::class)->get('larena-audit.reference_names', []);
            foreach (is_array($declared) ? array_unique(array_filter($declared, 'is_string')) : [] as $class) {
                // Only a class that implements the contract: a stale declaration of a removed package is skipped.
                if (is_a($class, AuditReferenceNames::class, true)) {
                    $names[] = $app->make($class);
                }
            }

            return new AuditHistoryPresenter($app->make('translator'), $names);
        });
    }

    /** The right to read the history: Access names the area a person holds it in. */
    public const string HISTORY_READ = 'audit.history.read';

    /**
     * The history of a person whose rights come only from a space (T-041): Access says whether the signed-in person is
     * limited to an area for the history's read right (EffectiveAccessReader::adminArea(), the roots of their node
     * grants whose role holds it, folded by AdminArea::nodes()), and the packages that own the objects say which of
     * theirs lie in it (larena-audit.history_areas). Null where Access is neither installed nor bound: then no right
     * can come from a space (a node grant is Access's). Answered once per request: «История» reads twice.
     *
     * @return (Closure(): ?list<string>)|null
     */
    private static function historyArea(Application $app): ?Closure
    {
        // Read by name: Access is suggested, not required.
        $reader = self::ACCESS_READER;
        if (!class_exists($reader) && !$app->bound($reader)) {
            return null;
        }
        // The person as Access names them at the check (AccessOperationAuthorizer): the entry's actor under the attribute
        // larena/auth names (larena-auth.admin_entry.access_actor_attribute), else the signed-in user.
        $actorOf = static function () use ($app): ?string {
            $request = $app->bound('request') ? $app->make('request') : null;
            if (!$request instanceof \Illuminate\Http\Request) {
                return null;
            }
            $attribute = $app->make(ConfigRepository::class)->get('larena-auth.admin_entry.access_actor_attribute', 'larena_access_actor');
            $attribute = is_string($attribute) && trim($attribute) !== '' ? $attribute : 'larena_access_actor';
            $named = $request->attributes->get($attribute, '');
            $actor = is_string($named) ? trim($named) : '';
            if ($actor !== '') {
                return $actor;
            }
            $user = $request->user();
            $id = is_object($user) && method_exists($user, 'getAuthIdentifier') ? $user->getAuthIdentifier() : null;

            return is_scalar($id) && (string) $id !== '' ? 'user:'.(string) $id : null;
        };
        $limited = self::limitedByAccess($app);
        $areas = static function () use ($app): array {
            $areas = [];
            $declared = $app->make(ConfigRepository::class)->get('larena-audit.history_areas', []);
            foreach (is_array($declared) ? array_unique(array_filter($declared, 'is_string')) : [] as $class) {
                // Only a class that implements the contract: a stale declaration of a removed package is skipped.
                if (is_a($class, AuditHistoryArea::class, true)) {
                    $areas[] = $app->make($class);
                }
            }

            return $areas;
        };

        return static function () use ($app, $actorOf, $limited, $areas): ?array {
            $person = $actorOf();
            $open = self::openSubjects(static fn (): ?string => $person, $limited, $areas);
            $request = $app->bound('request') ? $app->make('request') : null;
            if (!$request instanceof \Illuminate\Http\Request) {
                return $open();
            }
            // Once per request and person: «История» reads the list and the security events apart, through readers made
            // anew each time. Kept on the request, so it ends with it.
            $answers = $request->attributes->get(self::OPEN_SUBJECTS_KEY);
            $answers = is_array($answers) ? $answers : [];
            if (!array_key_exists($person ?? '', $answers)) {
                $answers[$person ?? ''] = $open();
                $request->attributes->set(self::OPEN_SUBJECTS_KEY, $answers);
            }
            $answer = $answers[$person ?? ''];

            return is_array($answer) ? array_values(array_filter($answer, 'is_string')) : null;
        };
    }

    /** Where a request keeps the subjects open to its person (historyArea()). */
    private const string OPEN_SUBJECTS_KEY = 'larena_audit_open_subjects';

    /** Access's reader of a person's admin area, read by name. */
    public const string ACCESS_READER = 'Larena\\Access\\Runtime\\EffectiveAccessReader';

    /** Access's reader of node grants, read by name. */
    public const string ACCESS_NODE_GRANTS = 'Larena\\Access\\Contracts\\NodeGrantReader';

    /**
     * Whether a person reads the history in an area only, by Access: not when a role of theirs on the whole site holds
     * the history's read right (the area is whole); yes when the area has nodes; and yes, with nothing open, when the
     * area is empty while a node grant holds the right — a grant whose plane cannot be read leaves no root, yet the
     * right's check still passes through it, so the history must fail closed, not open (security review of T-041,
     * B-2). An area that is empty with no grant holding the right is not limited: the right's own check refuses or
     * decides (a configured test actor). Access installed but not bound: limited, with nothing open.
     *
     * @return Closure(string): bool
     */
    public static function limitedByAccess(\Illuminate\Contracts\Container\Container $app): Closure
    {
        return static function (string $actor) use ($app): bool {
            if (!$app->bound(self::ACCESS_READER)) {
                return true;
            }
            $area = $app->make(self::ACCESS_READER)->adminArea($actor, self::HISTORY_READ);
            if ($area->whole) {
                return false;
            }
            if (!$area->isEmpty()) {
                return true;
            }

            return !$app->bound(self::ACCESS_NODE_GRANTS)
                || $app->make(self::ACCESS_NODE_GRANTS)->allowsThroughNodeGrants($actor, self::HISTORY_READ) === true;
        };
    }

    /**
     * The subjects the current reader may see, for AuditHistoryReader: null for a reader who is not limited — no signed-in
     * person known (a console, a job), the administrator of the whole site, anyone whose right does not come from a space
     * (the operation's own check decides, as in Storage's SpaceRecordArea) — else the subjects the declared areas open
     * for them, together; none when no area is declared, or an area does not say (fails closed).
     *
     * @param Closure(): ?string $actor the signed-in person
     * @param Closure(string): bool $limited whether the person reads the history in an area only
     * @param Closure(): list<AuditHistoryArea> $areas the declared areas
     * @return Closure(): ?list<string>
     */
    public static function openSubjects(Closure $actor, Closure $limited, Closure $areas): Closure
    {
        return static function () use ($actor, $limited, $areas): ?array {
            $person = $actor();
            if ($person === null || !$limited($person)) {
                return null;
            }
            $open = [];
            foreach ($areas() as $area) {
                foreach ($area->subjects($person) ?? [] as $subject) {
                    if ($subject !== '') {
                        $open[$subject] = true;
                    }
                }
            }

            return array_keys($open);
        };
    }

    /**
     * The declared event families, each a prefix with a label: anything else is left out, so a mistyped declaration can
     * never widen the history to every event. A prefix ends with its separator, `env.` (dotted types) or `setting_`
     * (underscored ones, as larena/setting's `setting_changed`), so a family never takes another that only starts with
     * the same letters.
     *
     * @return list<array{prefix: string, label: string, words?: string}>
     */
    private static function historySources(mixed $declared): array
    {
        $sources = [];
        foreach (is_array($declared) ? $declared : [] as $source) {
            $prefix = is_array($source) ? ($source['prefix'] ?? null) : null;
            $label = is_array($source) ? ($source['label'] ?? null) : null;
            if (is_string($prefix) && preg_match('/^[a-z][a-z0-9_]*(\.[a-z0-9_]+)*[._]$/', $prefix) === 1 && is_string($label) && $label !== '') {
                $words = $source['words'] ?? null;
                $sources[] = ['prefix' => $prefix, 'label' => $label]
                    + (is_string($words) && preg_match('/\A[a-z][a-z0-9-]*::[a-z][a-z0-9_.]*\z/D', $words) === 1 ? ['words' => $words] : []);
            }
        }

        return $sources;
    }

    public function boot(): void
    {
        // The access bridge: with larena/access installed (a suggested package), the history read is an
        // access operation; the classes are named, not spelled as strings, so a rename breaks loudly.
        if (class_exists(AccessOperationRegistry::class) && class_exists(AccessOperationDescriptor::class)) {
            $this->app->make(AccessOperationRegistry::class)->register(new AccessOperationDescriptor(
                'audit.history.read', 'larena/audit', 'larena-audit::operations.history_read', 'audit.history:all', 'read', 'high',
            ));
        }

        $this->loadMigrationsFrom(__DIR__ . '/../../database/migrations');
        $this->loadViewsFrom(__DIR__ . '/../../resources/views', 'larena-audit');
        $this->loadTranslationsFrom(__DIR__ . '/../../resources/lang', 'larena-audit');

        /** @var ConfigRepository $config */
        $config = $this->app->make(ConfigRepository::class);
        // The history screen is the only thing in audit that renders anything: a page of the admin shell
        // (its layout larena-admin::layouts.app) built with larena/ui. Without both — a headless composition —
        // audit still records, reads and pipelines events; it just has no screen. The shell's views are known
        // once every provider has booted, so the route is decided then.
        if ($this->app->environment((array) $config->get('larena-audit.admin.allowed_environments', ['local', 'testing']))
            && (bool) $config->get('larena-audit.admin.enabled', false)
            && class_exists(\Larena\Ui\Smart::class)) {
            $this->app->booted(function (): void {
                if ($this->app->make('view')->exists('larena-admin::layouts.app')) {
                    $this->loadRoutesFrom(__DIR__ . '/../../routes/admin.php');
                }
            });
        }
    }
}
