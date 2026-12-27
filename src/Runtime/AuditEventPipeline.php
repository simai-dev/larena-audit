<?php

declare(strict_types=1);

namespace Larena\Audit\Runtime;

use InvalidArgumentException;
use Larena\Audit\Contracts\AuditEvent;
use Larena\Audit\Contracts\AuditEventDescriptor;
use Larena\Audit\Contracts\AuditRedactor;
use Larena\Audit\Contracts\AuditSink;
use Larena\Audit\Contracts\AuditSinkTogether;

final readonly class AuditEventPipeline
{
    /**
     * @param list<AuditSink> $sinks
     */
    public function __construct(
        private AuditRedactor $redactor,
        private array $sinks,
    ) {
    }

    public function route(AuditEventDescriptor $descriptor, AuditEvent $event): AuditEvent
    {
        [$sinks, $redacted] = $this->prepared($descriptor, $event);
        foreach ($sinks as $sink) {
            $sink->write($redacted);
        }

        return $redacted;
    }

    /**
     * Several events, each checked and redacted as route() does, in their order. A sink that keeps several at once
     * ({@see AuditSinkTogether}) gets them in one write; any other, one after another. Nothing is written when one of
     * them is refused.
     *
     * @param list<array{0: AuditEventDescriptor, 1: AuditEvent}> $events
     */
    public function routeAll(array $events): void
    {
        $accepted = [];
        foreach ($events as [$descriptor, $event]) {
            [$sinks, $redacted] = $this->prepared($descriptor, $event);
            foreach (array_keys($sinks) as $index) {
                $accepted[$index][] = $redacted;
            }
        }
        ksort($accepted);
        foreach ($accepted as $index => $written) {
            $sink = $this->sinks[$index];
            if ($sink instanceof AuditSinkTogether) {
                $sink->writeAll($written);
                continue;
            }
            foreach ($written as $event) {
                $sink->write($event);
            }
        }
    }

    /** @return array{0: array<int, AuditSink>, 1: AuditEvent} the sinks that take the event, by their place, and what they get */
    private function prepared(AuditEventDescriptor $descriptor, AuditEvent $event): array
    {
        $this->assertDescriptorMatchesEvent($descriptor, $event);

        $acceptedSinks = array_filter(
            $this->sinks,
            static fn (AuditSink $sink): bool => $sink->accepts($descriptor),
        );

        if ($acceptedSinks === []) {
            throw new InvalidArgumentException('No audit sink accepts the event descriptor.');
        }

        return [$acceptedSinks, AuditEvent::create(
            sourcePackage: $event->sourcePackage,
            category: $event->category,
            type: $event->type,
            actor: $event->actor,
            subject: $event->subject,
            severity: $event->severity,
            retentionClass: $event->retentionClass,
            correlationId: $event->correlationId,
            occurredAt: $event->occurredAt,
            payload: $this->redactor->redact(
                $event->payload,
                $descriptor->redactedPayloadFields(),
                $descriptor->forbiddenPayloadFields(),
            ),
        )];
    }

    private function assertDescriptorMatchesEvent(AuditEventDescriptor $descriptor, AuditEvent $event): void
    {
        foreach ([
            'source_package' => $descriptor->sourcePackage() === $event->sourcePackage,
            'category' => $descriptor->category() === $event->category,
            'type' => $descriptor->type() === $event->type,
            'severity' => $descriptor->severity() === $event->severity,
            'retention_class' => $descriptor->retentionClass() === $event->retentionClass,
        ] as $field => $matches) {
            if (!$matches) {
                throw new InvalidArgumentException("Audit descriptor/event metadata mismatch: {$field}.");
            }
        }
    }
}
