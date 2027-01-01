# 5. What is checked, and what is not

This page says who and what looks at a connector today, and where that
stops. Read it before you tell anybody that your connector is tested.

## What is checked today

**Your own tests.** `pytest` runs what you wrote in `tests/`.

**The checks of `servonaut connector test`.** You run them, on your computer
or in CI. Each one is listed on
[page 3](3-test-a-connector.md#every-check). Nobody else runs them for you.

**The app, every time it uses a connector.** These checks can't be skipped:

- It reads `connector.toml` and uses no connector whose manifest breaks a
  rule.
- At every start the connector must offer the tools its manifest needs, and
  describe itself with the same contract number and the same name. If not,
  it is refused.
- It uses only the capabilities and tools that `connector.toml` lists.
- It checks every server of every listing. A server that does not fit the
  contract is left out and reported.
- It takes the account's secret values out of a message before it shows it.
- It holds the connector to the
  [limits](1-what-a-connector-is.md#limits) and stops one that goes over.

**No review.** No person and no program of Servonaut reads a connector's
code today.

## What "(unreviewed)" means

Servonaut puts `(unreviewed)` after the title of every connector that was
added from a folder. It means: nobody but the author has looked at this copy.
It says nothing about the quality of the connector, good or bad.

A connector can't take the mark away, and its title can't claim the
opposite. See
[the rules for a title](7-publish-under-your-own-name.md#the-title).

There is no other mark today. Nothing in Servonaut says that a connector is
certified or safe, and nothing in this guide promises that.

## What the tests can not find

### Whether the stand-in is like the real API

You write the stand-in and the connector from the same reading of the
provider's documentation. A connector with a guessed endpoint passes every
test here, because the stand-in was written from the same guess. It fails
for the first real user. The tests can't protect you from this. Only the
documentation can.

That is why `docs/evidence.md` exists, and why the main rule is to invent
nothing. `servonaut connector test . --live` helps for reading: it lists the
real servers and reads real states. It never tries a power action. Whether
"stop" really stops a server at the provider is proven only when a person
does it with a real account.

### A secret in another form

The checks `secret.errors` and `secret.fields` look for each secret setting
as it is, and in its base64, hexadecimal and URL-encoded forms, also as the
password of a `Basic` sign-in with another setting as the name. They do not
find a signature or a token that is derived from a secret: an HMAC of a
request, a session token the provider gave in exchange for a password, a
hash.

Pass every such value through `connector.hide(value)`, and never put a
request header or a provider's answer into a message.

### A second power request after a long wait

For `power.once`, the stand-in answers one power request only after 11
seconds. A connector that gives up earlier and sends the request again is
found. A connector whose time limit is above 11 seconds gets its answer in
time, so the check does not see what it would do after its own limit.

The rule holds without the check: do not retry a power request, whatever the
time limit is.

### A request that does not reach the stand-in

`hosts.declared` compares the hosts in `connector.toml` with the requests
that reach the stand-in. It can't see a request that goes somewhere else by
another way. The app does not limit which addresses a connector contacts.
The `hosts` are what the connector says it uses.

### A program that stays behind

`process.ends` closes the connection and looks at what is left. It finds a
connector that keeps running. It looks for programs the connector started
only on Linux and macOS, for one second, and does not find one that moved
out of the connector's process group.

End the programs you start. Why that matters most on macOS and Windows is on
[page 2](2-write-a-connector.md#end-the-programs-you-start).

### What a connector does on a user's computer

No check looks at the files a connector reads, the programs it talks to or
the data it sends away. `process.package` sees only a file written into the
connector's own package folder.

A connector runs as the user, with the user's rights, and is not isolated.
The full statement is on
[page 1](1-what-a-connector-is.md#what-a-connector-gets-and-what-it-does-not).

## What follows for you

- Say in your README what was tested and how: against the stand-in only, or
  also with a real account, and which power actions a person has tried.
- An honest "this part is not proven" is a good result. A connector that
  looks finished and is not is the worst one.
- Keep the source code public and easy to read. Today, reading it is the only
  review a user can get.
