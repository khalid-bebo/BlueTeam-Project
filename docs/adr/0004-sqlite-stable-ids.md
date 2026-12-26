# ADR 4: SQLite and stable IDs

Status: DRAFT, the team must confirm the reasons before submitting.

## Context
The same alerts are read again on every live cycle and on replay.

## Decision
SQLite storage, with incident and action IDs hashed from their content.

## Alternatives considered
PostgreSQL: another service to run. Random IDs: duplicates on every replay.

## Consequences
Simple to run and safe to repeat. Not meant for several writers at scale.
