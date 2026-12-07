# Working agreement

Read this before changing anything in this repository. It states what must stay true, not how to
do a task.

## What this repository is

The capability layer of Eutopia: the seven components a complete agent has. This layer is
necessary rather than optional — what is genuinely optional is supplied by the ecosystem as a
plugin, published by whoever wrote it and installed by whoever wants it, and never shipped
with the harness.

The design this implements is [Eutopia's architecture](https://github.com/Astra-Lab-Group/eutopia).

## Hard rules

1. **This layer has no disabled configuration.** A deployment that does not want a component
   names none of it — it does not switch the component off. A flag that turns a component off
   makes the layer optional, which it is not.
2. **A component's configuration is a value of the composition, not a file the harness reads.**
   There is no startup configuration file and no directory the harness watches.
3. **A component cannot grant what the composition or the session did not.** A workflow cannot
   give a step a capability the composition withheld; a command cannot give itself authority
   the session lacks.
4. **Each component names what it is not.** A workflow is not a schedule, a command is not a
   workflow, a language server does not edit. Neighbouring components are not interchangeable.
5. **Telemetry observes and does not decide.** It records what happened, not what was planned,
   and it is a separate record from the session — neither derives from the other.
6. **`master` receives nothing but merges.** Work on `feature/<topic>`, merge into `development`,
   reach `master` through a pull request.
7. **No private topology in committed content.**

## Document rules

- Type first: reference states *what*, explanation states *why*, how-to states *steps*.
- Each document has a scope section stating what it fixes and at what granularity.
- Links, never copies. Mermaid for diagrams.

## Commits

- Signed; the identity is in `AGENTS.local.md`.
