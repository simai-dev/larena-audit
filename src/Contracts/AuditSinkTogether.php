<?php

declare(strict_types=1);

namespace Larena\Audit\Contracts;

/** A sink that keeps several events in one write, in their order, each exactly as {@see AuditSink::write()} keeps it. */
interface AuditSinkTogether extends AuditSink
{
    /** @param list<AuditEvent> $events */
    public function writeAll(array $events): void;
}
