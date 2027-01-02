# Convoy for Majakka

Import and install hotfixes and upgrades on Check Point management servers and
firewalls from [Majakka](https://github.com/jburanen/majakka), through
[Convoy](https://github.com/jburanen/convoy).

The plugin only talks to Convoy's API. It never connects to a firewall and has
no login for one. Convoy's own rules still apply, and its Jobs tab shows
everything the plugin started, as `api:<name of the token>`.

## Needs

- Convoy 1.9.0 or later, with sign-in on.
- Majakka with plugin API 9.7 or later.
- Hosts that are set up in Convoy with a stored login. Hosts in an environment
  that doesn't store credentials are listed, but can't be deployed to.

## Set up

1. In Convoy, click **API tokens** and create a token. **Read** only shows
   things. **Deploy** can also import, install and cancel.
2. In Majakka, open **Plugins**, **Import**, and give the link to this folder:
   `https://github.com/jburanen/convoy/tree/main/integrations/majakka/majakka_convoy`
3. In the plugin's settings, enter Convoy's address and the token. If Convoy has
   a self-signed certificate, fetch it there too.

With an `http://` address the token crosses the network unprotected, so the
plugin refuses it until you turn on **Allow http://**.

## What it does

| Action | |
|---|---|
| Read Convoy | Gets the hosts and packages. Runs by itself too. |
| Check a host | Convoy reads the host's version and packages again. |
| Import a package | Copies a package from Convoy to one host. Nothing restarts. |
| Install a package | Installs a package that is ready on one host. **The host may restart.** |

The panels show a summary, the hosts and the latest jobs. A running job can be
cancelled from its row.

**Installing from a panel** first asks Convoy for a dry run. You see its
warnings, such as "this is the active member", and then confirm.

**Installing in a workflow** is a dry run until you turn that off in the step.
Each step installs on one host and waits for it. The step fails, and the
workflow stops, unless Convoy reports a clean success. That includes an install
that worked but whose pre- and post-flight checks differ. For a cluster, use one
step per member, standby first.

## Good to know

- **Cancelling or timing out in Majakka does not stop Convoy.** The job there
  runs on. Cancel it in the jobs panel or in Convoy.
- If Convoy's answer to an import or install is lost, the plugin does not send
  it again. It tells you to look in Convoy first.
- While waiting, it puts up with Convoy being unreachable for 15 minutes.
- Uploading packages, uninstalling, updating the Deployment Agent and CDT
  are not available here. Use Convoy.

## What it stores and contacts

It stores its settings, with the token encrypted by Majakka, and the last list
of hosts and packages. It contacts only the Convoy address you enter.
