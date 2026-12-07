# Eutopia security

Two components, two directions: who reaches an instance, and what the harness carries out
with. Neither is a policy about what an agent may do — that is permission and approval, in
the execution layer.

| Component | Responsibility |
|:--|:--|
| [`eutopia-access`](reference/access.md) | Decides whether a peer may reach this instance, and under which account |
| [`eutopia-keyring`](reference/keyring.md) | Holds the harness's own credentials, which no other component may read |

Each component has its own contract in [Reference](reference/), in English and Chinese,
with a record that keeps the two sides in step.

## Credentials have three domains

A credential store is not one pool: a harness domain the harness alone reads, an agent
domain agents write, and a user domain whose standard fields belong to the user. The
domains are paths, not databases — a deployment may keep them in one store or in three,
and what is recommended is separation.
