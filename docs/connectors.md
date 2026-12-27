# Connectors

A connector adds the servers of one more provider to your server list. You can
find, install, update and remove connectors on the **Connectors** page or with
the `servonaut connector` commands. Both do the same things.

> The connector marketplace is not open yet in this version of Servonaut. The
> page and the commands that use the list say so, and the sidebar entry is not
> shown.

## Before you install one

**A connector runs as you.** It can read and change everything your user account
can, including your SSH keys and Servonaut's own files. Servonaut does not
separate it from your other files and programs.

Connectors in the list have one of two labels:

- **Official**: written and maintained by Servonaut.
- **Reviewed**: its source code was read before this version was listed.

A connector decides which address and user name Servonaut connects to for its
servers, so keep host key checking on.

## The Connectors page and the commands

| On the page | Command |
| --- | --- |
| The list and the search field (`/`) | `servonaut connector search` |
| Details (`Enter`) | `servonaut connector info <name>` |
| Install (`i`) | `servonaut connector install <name>` |
| Update (`u`) | `servonaut connector update` |
| Remove (`d`) | `servonaut connector remove <family>` |
| Refresh list (`r`) | done by `search`, `info`, `install` and `update` |

The page shows the list stored on this computer at once, then fetches a new one.
The filters above the list show all connectors, the installed ones, those with
an update, and those that need attention. The sidebar entry shows how many need
attention.

Add an account with `servonaut connector account add <family>`. A connector
lists no servers until it has one.

## Installing and updating

Nothing is downloaded or changed before you say yes. The question shows what the
connector can do, the addresses it says it contacts, what you will enter for it
and where the files come from. For an update it shows what the new version may
do differently, each line marked as added, removed or changed. Cancel has the
focus first.

While a connector is being installed, the page shows each step and the time it
takes. You can cancel until the last step, and nothing is changed then. The
version you have stays in use until the new one is installed and has started.

The first connector on a computer also downloads an installer and Python.

## Servers you added by hand

When a connector lists a server that you also added by hand, the server list
says so. In the review you can hide your own entry or keep both. Hiding only
changes what is listed, and you can show the entry again in the review or in the
connector's settings. A running agent server (`servonaut --mcp`) reads the
settings when it starts, so restart it after you hide or show a server.

## Removing

Removing asks you to type the connector's family name. It removes the connector,
its accounts, their cached servers and their private folders, and what you chose
about servers added by hand: those you hid are listed again. To keep the
accounts' settings and those choices, use
`servonaut connector remove <family> --keep-settings`.

## Blocked and no longer listed

A version can be blocked, or a connector can leave the list. Servonaut then
stops starting it and says so on the page, with what to do. Its servers stay in
your list as they were last seen.

## Without a network

The stored list stays in use until it runs out. After that, installing and
updating are off until a current list arrives. Installed connectors keep
working, and blocked ones stay blocked.
