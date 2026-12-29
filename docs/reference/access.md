# Admission to an instance


`eutopia-access` is one of the two components this repository ships.

Whether a peer may reach this instance, and under which account. One component owns the
whole decision: the account store, the login page, the rate limiter and the locality rule
belong together because they answer one question — may this caller in.

`access` is not a filter placed in front of another component's gate. A reference
implementation withholds a method from peers and bolts a plugin in front of it to admit
callers by locality and a bearer key; that plugin reads the request's claimed origin, and a
version of it once admitted every remote caller that sent a loopback `Host` header. The
rule lives here, so the gate's own rule is not unreachable from outside it.

## Scope

This document covers admission: who reaches the instance, how they are identified, what an
account is, and what happens when a caller is refused. It also covers the one question about a
caller that is answered after admission: which configuration fields that caller's group may
change — the settings-surface permission. It does not cover what an agent may do (a file
write, a process start) — that is permission and approval, in the execution layer — nor what
identity the instance presents elsewhere, which is the keyring's. It does not cover
credentials a model looks up, which is `tool-credential`.

## Locality comes from the peer address

A caller writes its own headers; it does not write the address it connected from. Locality
is therefore taken from the transport, never from anything the request carries.

A rule that reads a caller-supplied header decides locality from a value the caller chose.
That is the whole of the incident this component exists to prevent: one plugin in this role
decided locality from the `Host` header, and `Host: 127.0.0.1` from another machine was
enough to open the interface, the API, and every route on that port.

## The account is a record, not a session

The operator declares accounts and groups in a single data file. `password` is a non-empty
plain text string. Access compares it directly, without a hash, keyring lookup, initialisation
command or file rewrite. Anyone who can read the file or a backup can read the passwords.
Do not put it in version control. The example uses a placeholder, not a default password.

```scheme
(access
  (groups (editors (llm model)) (operators (tool-terminal *)))
  (users (account (username "alice") (password "<password>") (enabled #t)
                  (groups (editors operators)))))
```

`display` and `groups` are optional. No groups means no settings writes. Unknown fields,
duplicate declarations, undefined groups, malformed permissions and non-boolean enabled
flags invalidate the whole file. `wheel` is built in and cannot be redefined.

## Groups carry the permission

**A group is a named set of settings fields a member may change.** A caller is admitted as
an account, and the account names the groups it belongs to; a caller may be in several
groups, as a Unix user is, and a group is a set of permissions rather than a rank.

**`wheel` is the group that holds every permission.** The caller on the loopback address —
the owner of the deployment, proven by the owner-only credential file — is in `wheel`
without being listed. A deployment may name an extended reach in `config`, so that
connections from that range also receive the `wheel` permission after they are admitted;
this is the one place the local caller's privilege can be extended beyond the loopback.

**The permission is on a field, not on a method.** `config-set` is one method; what a group
decides is which `(component field)` entries it may write. A field entry is a pair, and a
group lists the pairs it may write — `(llm model)` a single field, `(llm *)` every field of
one component, `(all)` every field.

**Reading is not writing, and the permission is on the write.** `config-describe` answers
every component and every field to any admitted caller, whatever its groups: a member of a
group with no field entries opens the settings surface and sees the deployment exactly as a
`wheel` member sees it. What its groups withhold is the write — each `config-set` it attempts
is refused, and the document is not touched. The surface shows the refusal it was given.

A group with no permissions at all is therefore a read-only account, not an account without a
settings surface.

**These permissions govern the deployment's own configuration** — the instance document's
components and their config, the one a settings surface reads and writes. **The harness's own
configuration is not in the settings surface**: the group table, the account store and the
admission rule are not returned by `config-describe` and are not written by `config-set`; a
deployment changes them in its own files.

## Admission is a decision with three outcomes

A caller is admitted, admitted under an ordinary account, or refused. An ordinary account
meets whatever gate the deployment has configured for ordinary callers — the decision is
made here, the terms of that gate are the deployment's.

**The loopback caller is admitted as the owner's account, not as an ordinary one.** The
owner-only credential file is what proves it: a caller that can read it is the user that
runs the deployment, and that identity is the one in `wheel`.

A refusal reports why. It does not report the account store, the rule that refused, or
anything else that would help a caller who is not supposed to be here.

## The harness's own configuration is a file of the deployment

**The group table, the account store and the admission rule are the harness's own
configuration**, not the instance document's. A settings surface does not read or write
them: `config-describe` answers the deployment's components, and `config-set` writes a
component's field.

Access reads `config.d/access.scm` under the deployment home. Use a private directory
(`0700`) and a regular file owned by the deployment user (`0600` or `0400`). The file
contains one expression, read as data. Missing or unsafe files cannot grant access.

## The rule is a value of config

Which rule a deployment admits by — by account, by locality, by key, or by any combination
— is a value of `config`. There is no flag that turns admission on, and no second component
that decides it: a deployment that wants a different rule configures a different rule,
rather than replacing this component.

## What `access` does not do

It does not decide what an agent may do once admitted — a file write, a process start. That
is permission's. What it does decide after admission is the settings-field permission a
caller's group carries (above); the two are different questions and have different owners.

It does not rate-limit on behalf of a caller's intent. It limits the rate at which callers
are admitted, which is a property of the instance rather than of any one caller.

It does not hold a credential the instance presents elsewhere. Reaching in and going out
are two directions, and the second is the keyring's.

## Composition

`access` is named in the composition alongside the instance it guards, so a deployment that
admits nothing — one reachable only through a channel that has already decided — carries no
admission rule of its own.

## The obligation it carries

The layer this belongs to is necessary: a complete agent can be reached. `access` ships
with the harness, and it has no "disabled" configuration — a deployment that admits nothing
names no rule, rather than switching the component off.
