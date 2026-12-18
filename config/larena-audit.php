<?php

declare(strict_types=1);

$adminRoutes = getenv('LARENA_AUDIT_ADMIN_ROUTES');

return [
    'admin' => [
        'enabled' => $adminRoutes === false
            ? true
            : filter_var($adminRoutes, FILTER_VALIDATE_BOOL),
        'allowed_environments' => ['local', 'testing'],
        'prefix' => 'admin/audit',
        'middleware' => [
            'web',
            'larena-auth.entry',
            'larena-auth.admin-required',
            'larena-admin.locale',
            'access:audit.history.read',
        ],
        'limit' => 100,
    ],
    // Event families other packages show in the history: each declares {prefix: 'env.', label: '<package>::<key>'}
    // by pushing onto this list in its provider's boot, so the audit package needs to know none of them.
    'history_sources' => [],
    // Who and what the history names: each package that owns a kind of reference (people, pages…) pushes the class
    // that names it (implementing Larena\Audit\Contracts\AuditReferenceNames); the rest stay raw references.
    'reference_names' => [],
    // Which events a person whose rights come only from a space sees (T-041): each package that owns a kind of subject
    // pushes the class that says which of its subjects lie in the person's area (implementing
    // Larena\Audit\Contracts\AuditHistoryArea); such a person sees the events of those subjects only, and none without one.
    'history_areas' => [],
];
