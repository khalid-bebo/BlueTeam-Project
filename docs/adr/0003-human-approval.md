# ADR 3: Tiered autonomy with a human in the loop

Status: DRAFT, the team must confirm the reasons before submitting.

## Context
An automatic response can cut off our own services.

## Decision
A temporary IP block runs alone when the evidence score reaches the threshold. Disabling an account and isolating a host always wait for a person, on every asset tier. Protected addresses are never blocked.

## Alternatives considered
Everything automatic: risk of self denial of service. Everything manual: slow containment.

## Consequences
Critical actions are slower. The evidence score is a fixed rule, not a probability. Blocking an attacker address is treated as low impact even when the target is Tier 1.
