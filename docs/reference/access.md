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
account is, and what happens when a caller is refused. It does not cover what a peer may do
once admitted — that is permission and approval, in the execution layer — nor what identity
the instance presents elsewhere, which is the keyring's. It does not cover credentials a
model looks up, which is `tool-credential`.

## Locality comes from the peer address

A caller writes its own headers; it does not write the address it connected from. Locality
is therefore taken from the transport, never from anything the request carries.

A rule that reads a caller-supplied header decides locality from a value the caller chose.
That is the whole of the incident this component exists to prevent: one plugin in this role
decided locality from the `Host` header, and `Host: 127.0.0.1` from another machine was
enough to open the interface, the API, and every route on that port.

## The account is a record, not a session

An account is a username, a password record, a display name and whether it is enabled. The
password is stored as a hash the record can be checked against, never as a value that could
be read back.

Parsing an account store fails closed: an entry with an unknown key, a password that is not
a hash, an enabled flag that is not a boolean, or a duplicated username rejects the whole
file rather than dropping the entry. A silently dropped entry leaves an operator believing
an account exists that does not.

## Admission is a decision with three outcomes

A caller is admitted, admitted under an ordinary account, or refused. An ordinary account
meets whatever gate the deployment has configured for ordinary callers — the decision is
made here, the terms of that gate are the deployment's.

A refusal reports why. It does not report the account store, the rule that refused, or
anything else that would help a caller who is not supposed to be here.

## The rule is a value of config

Which rule a deployment admits by — by account, by locality, by key, or by any combination
— is a value of `config`. There is no flag that turns admission on, and no second component
that decides it: a deployment that wants a different rule configures a different rule,
rather than replacing this component.

## What `access` does not do

It does not decide what a caller may do once admitted. A caller who is in and a caller who
is permitted to write a file are different questions, and the second is permission's.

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
