# Wane: product steering

Wane is a shared audit and verification layer with domain-specific enforcement. **Tether** is the only application on the
implementation critical path. **Ossuary is deferred**: do not implement it, add it to the critical path, or build another
second application.

The source of truth is `docs/Wane_Architecture.md`. Do not redesign it. If an implementation detail is ambiguous, decide it
within the architecture and record the decision in `docs/IMPLEMENTATION_NOTES.md`.
