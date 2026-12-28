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

**(unreviewed)** marks a connector that was added from a folder, for example one
you are writing, with `servonaut connector run <folder> --keep`. Nobody reviewed
it and it isn't in the list. Read its code before you use it.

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

A connector lists no servers until it has an account. Add one in the app (below)
or with `servonaut connector account add <family>`.

## Accounts in the app

Every installed connector has a page under **Settings**, in **Cloud providers**.
You can also reach it with **Accounts and settings** in a connector's details, or
with **Add an account** right after you install it. **About this connector** on
that page leads back to the details. `Esc` returns to where you came from.

- **Add** an account with **Add account** (`n`). The form asks for what this
  connector needs. A password or token can be typed, or given as `$NAME` for an
  environment variable or `file:/path` for a file.
- **Test** it with **Test connection** (`t`), also before you save. A test saves
  nothing.
- **Save** the form with `Ctrl+S`. Each account is saved on its own. **Save
  changes** at the bottom of the page saves only the **Enabled** switch.
- **Edit** (`e`) or **Remove** (`d`) a saved account. A saved password or token
  isn't shown. Leave its field empty to keep it. To delete an optional one,
  choose **Remove the saved value** and save.
- **Turn off** a connector with the **Enabled** switch and **Save changes**. Its
  servers leave the server list, and agents are no longer offered its tools. Its
  accounts stay.

What you install, remove or change with the commands while the app is open shows
in the app at the next refresh of the server list (`r`), or when you open the
Connectors page. Restart a running agent server (`servonaut --mcp`) after a
change to accounts.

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

## Tools for AI agents

A connector can offer tools of its own to AI agents that use the local agent
server (`servonaut --mcp`). The AI chat never has them.

Such a tool needs the `dangerous` [guard level](mcp-tools.md#guard-levels), and
every call has to be confirmed. A tool that the review of its version marked as
only reading runs at every guard level without a confirmation. Servonaut does
not check that when the tool runs. All of this has to hold at the moment you use
it:

- the connector was installed from the list, has the label **Reviewed** and the
  list on your computer is still valid;
- the list marks that tool, in exactly the version you have, as only reading;
- the list has no block or warning for that version.

After a warning the agent server asks for a confirmation at once, and after a
block it no longer runs the tool; an agent's client may show the old description
until it lists the tools again.

A connector added from a folder always needs the `dangerous` level and a
confirmation, whatever it says about itself.

## Servers you added by hand

When a connector lists a server that you also added by hand, the server list
says so. In the review you can hide your own entry or keep both. Hiding only
changes what is listed, and you can show the entry again in the review or in the
connector's settings. A running agent server (`servonaut --mcp`) reads the
settings when it starts, so restart it after you hide or show a server.

## Removing

Removing asks you to type the connector's family name. It removes the connector,
its accounts with their saved passwords and tokens, their cached servers and
their private folders, and what you chose about servers added by hand: those you
hid are listed again. To keep the accounts' settings and those choices, use
`servonaut connector remove <family> --keep-settings`.

## Blocked and no longer listed

A version can be blocked, or a connector can leave the list. Servonaut then
stops starting it and says so on the page, with what to do. Its servers stay in
your list as they were last seen.

## Without a network

The stored list stays in use until it runs out. After that, installing and
updating are off until a current list arrives. Installed connectors keep
working, and blocked ones stay blocked.
