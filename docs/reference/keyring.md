# The harness's own credentials


`eutopia-keyring` is one of the two components this repository ships.

What the harness carries out with: a grant obtained through a conversation with a person, a
key a deployment supplied, the token an upstream issued. No component that runs on behalf of
a model may read them.

The keyring is deliberately narrow. It resolves a reference to a value, describes a
reference without exposing it, writes a value, and forgets one. Everything wider than that
— what a model may look up, how an entry is found by description — belongs to
`tool-credential`, which serves a different domain.

## Scope

This document covers the harness domain: which credentials the harness holds, who may read
them, how a reference resolves, and what a store must be able to do. It does not cover
credentials a model looks up, which is `tool-credential`; nor admission, which is `access`;
nor the flow that obtains a credential through a conversation with a person, which belongs
to the distribution that knows the protocol.

## Three domains, and which one this is

A credential store is not one pool:

| Domain | Who writes | Who reads |
|:--|:--|:--|
| Harness | the harness | the harness, alone |
| Agent | agents | agents and the user |
| User | the user | agents, on the fields the user does not write |

`keyring` serves the harness domain and nothing else. An agent that needs a credential asks
`tool-credential`; a component that runs on behalf of a model is refused here, not trusted
with a narrower view.

The domains are paths, not databases. A deployment may keep them in one store or in three,
and the component declares which paths it serves. What is recommended is separation: a
harness credential synced to every machine that holds the store is a credential every one of
those machines can read.

## A store declares what it can do, and this component declares what it needs

A store names the operations it supports — reading, writing, listing, searching — and this
component names the ones it needs. The two are checked against each other when the
composition loads: a component that needs to write and a store that cannot write fails with
both named, rather than failing at the moment of the write.

The declaration is per domain, because the same store may be writable in one domain and
read-only in another.

A store that cannot do what is asked reports that at load. It does not report an empty
value, and it does not defer the failure to the operation that needed it.

## A reference resolves once per operation

A reference is a name; the value behind it is read when it is used, not when it is
configured. A credential changed in the store reaches the next operation without a restart
and without an edit to configuration.

## Describing a reference never exposes it

A reference can be described — whether it is configured, where the value comes from, whether
it can be written — without the value being part of the description. A masked preview is
the store's to generate; the full value is never part of a description.

## What the keyring does not do

It does not decide what a model may look up. Whether an agent can reach a credential is a
question about the agent domain, answered by `tool-credential`.

It does not obtain a credential through a conversation with a person. A flow that signs a
human in belongs to the distribution that knows that protocol; what the flow leaves behind
is a value this component stores.

It does not admit anyone. Reaching in and going out are two directions, and the first is
`access`.

## The store this ships with

**A file is the built-in store.** The component's config names it with `(path "…")`; an entry that
names none uses `$XDG_DATA_HOME/eutopia/keyring.scm`, or `~/.local/share/eutopia/keyring.scm` when
that variable is unset. The file is S-expression, because every other artefact in this project is,
and it carries the two fields this component reads:

```scheme
((declarations (harness read write))
 (values (((harness . "deepseek/api-key") . "sk-…"))))
```

**A file that does not exist is an empty store, not an error.** The first write creates it, mode
`0600`, and the directory it lives in, mode `0700`. A store another account can read is not a
store.

**Every write reaches the file before it returns.** A value that lives only in memory is a value
that disappears with the process, and a credential the harness cannot find after a restart is
worse than one it never had.

**A store that cannot be read or written is reported when it is opened**, naming the path, rather
than at the first operation that needed it.

## Composition

`keyring` is named in the composition alongside the credentials it holds, so a deployment
that supplies every credential in configuration — one that has no grant to store and no
upstream that issues one — carries no keyring.

## The obligation it carries

The layer this belongs to is necessary: a complete agent reaches elsewhere. `keyring` ships
with the harness, and it has no "disabled" configuration — a deployment that supplies every
credential in configuration stores none, rather than switching the component off.
