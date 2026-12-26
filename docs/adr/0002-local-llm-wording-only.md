# ADR 2: A local LLM rewrites, it decides nothing

Status: DRAFT, the team must confirm the reasons before submitting.

## Context
Security logs are sensitive and can contain text written by an attacker.

## Decision
llama3.2:3b on Ollama, on CPU. It only rewrites the evidence. Text with a new number or another attack name is dropped.

## Alternatives considered
Cloud LLM: data leaves the lab and costs per call. No LLM: less readable notes.

## Consequences
No API cost. Slower on CPU. The check covers numbers and names, not meaning.
