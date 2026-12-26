# ADR 1: Rules decide, the ML model only flags

Status: DRAFT, the team must confirm the reasons before submitting.

## Context
Attack steps must be detected and explained. There is little labeled data.

## Decision
Deterministic rules detect known attacks. A nearest-neighbour novelty model looks only at windows no rule explained. It never starts an action.

## Alternatives considered
ML classifier only: needs labeled attacks. Isolation Forest: did not measure well how far a value was outside the training range.

## Consequences
Easy to explain and test. Unknown attacks are only flagged, and slow password spraying is still missed.
