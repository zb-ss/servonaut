# 7. Publish under your own name

This page is for a hosting provider that wants a connector for its own
service to carry its own name. It says where the name stands, what it proves
today, and how users move from a community connector to yours.

## Where the publisher name stands

Every connector has an id of two parts in `connector.toml`:

```toml
id = "acme/acme-cloud"     # <publisher>/<family>
family = "acme-cloud"
```

The second part is the connector's name. The first part is the publisher. A
new project has the publisher `community`; choose another with
`servonaut connector new acme-cloud --publisher acme`, or change the id by
hand. A publisher name has the same form as a connector's name: lower-case
letters and digits, with single dashes between, at most 32 characters.

## What a publisher name proves today

Nothing. Anybody can write any publisher into a manifest, and Servonaut does
not check it. That is one reason why every connector added from a folder is
shown as `(unreviewed)`, yours too.

Publishing in a marketplace is not open yet. Whether and how a name can be
proven there is not published. This guide promises nothing about it.

What you can do today is publish the source code where your customers
already trust you: under your company's account on a code hosting site, with
a link from your own documentation. Set `source` in `connector.toml` to that
address. A user can then see who stands behind the code.

## The title

The title is what a user sees. Servonaut refuses three kinds of title, for
every connector:

- A title with a word that mixes Latin letters with Cyrillic, Greek, Armenian
  or Cherokee ones: some of them look the same. Words of one alphabet, also
  side by side with words of another, are fine.
- A title that claims a review or an origin. It can't hold `official`,
  `verified`, `reviewed`, `certified` or `servonaut`: not with other
  capitals, accents or spaces, and not inside a longer word. Four words that
  say the opposite are allowed: `unofficial`, `unreviewed`, `unverified` and
  `uncertified`, each written in one piece and in plain letters. `Acme
  Unofficial` is fine; `Acme Un-official` is refused.
- A title that begins with the name of a provider that is built into
  Servonaut, such as AWS, Azure, Google Cloud, Hetzner or OVH.

So `Acme Cloud` is fine, and `Acme Cloud Official` is refused, also for
Acme itself. The check `package.title` finds such a title, and the command
that makes a project refuses it at once.

A whole word in another alphabet can still look like a known name, and
Servonaut doesn't find that. Don't choose such a title: a user could take
your connector for somebody else's.

Servonaut adds `(unreviewed)` after the title. A title of more than 51
characters is cut to make room for it.

## Take over a connector of your service

Somebody else may already have written a connector for your service, and
people use it. Servonaut keeps one connector for each name. Your connector
can replace the other one on a user's computer, and the user decides.

Keep these three things the same, so that the user loses nothing:

- the name (`family`): accounts are saved under it;
- the keys of the settings: an account holds its values by key;
- the id of each server: keys, notes and memory of a server are stored under
  it.

The user then does this:

```
servonaut connector remove acme-cloud --keep-settings
cd servonaut-acme-cloud
python3 -m venv .venv
.venv/bin/python -m pip install -e .
servonaut connector run . --keep --account acme-cloud
```

The first command removes the old connector and keeps the accounts. Without
it, Servonaut refuses the new one: a connector of that name with another id
is already added.

The last command starts your connector with a saved account. Before it does,
Servonaut says that the folder gets the settings saved for that account, and
the user types the connector's name to agree. It asks once more before it
adds the connector. So the credentials go to the new publisher only after
the user has said yes.

Talk to the author of the other connector first. Their work brought you
users, and the two of you can tell those users the same thing.

## What is asked of a connector that carries a provider's name

No rule of Servonaut asks more of it than of any other connector. Your
customers will expect more:

- every point of "Done means all of this" in `AGENTS.md`, with a real
  account;
- a README that says which rights the credential needs, and what "stop"
  does;
- a credential with the fewest rights that still work, and a `help` text for
  it that says where to create it.

## Who to write to

Questions and problems go to the issue tracker of Servonaut:
<https://github.com/zb-ss/servonaut/issues>. Do not put a credential or a
customer's data into an issue.
