<?php

declare(strict_types=1);

namespace Larena\Audit\Contracts;

/**
 * The events of the history a person whose rights come only from a space may see (T-041, admin by scope: «Да, суженная
 * админка», owner 2026-12-01). Access says whether the person is limited to an area for `audit.history.read`
 * (EffectiveAccessReader::adminArea()); the package that owns a kind of subject says which of its subjects lie in that
 * area — Storage the pages of the person's spaces, as `storage-record:<id>`. A package declares its class in
 * `larena-audit.history_areas` from its provider's boot. For a limited person the history shows the events of these
 * subjects only, in every read (the list, its count, one event by its id); with no package declaring an area, none.
 */
interface AuditHistoryArea
{
    /**
     * @return list<string>|null the exact subjects of the events the person may see among this package's, or null when
     *         this package does not limit the person (then it adds nothing for a limited one)
     */
    public function subjects(string $actor): ?array;
}
