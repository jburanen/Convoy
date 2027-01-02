# Convoy for Majakka

Upload, import, install and uninstall hotfixes and upgrades on Check Point
management servers and firewalls from [Majakka](https://github.com/jburanen/majakka), through
[Convoy](https://github.com/jburanen/convoy).

The plugin only talks to Convoy's API. It never connects to a firewall and has
no login for one. Convoy's own rules still apply, and its Jobs tab shows who
started what, such as "alice via majakka".

## Needs

- Convoy 1.9.0 or later, with sign-in on. To set up Convoy from Majakka, 1.13.0.
- Majakka with plugin API 9.18 or later.
- Hosts that are set up in Convoy with a stored login. Hosts in an environment
  that doesn't store credentials are listed, but can't be deployed to.

## Set up

1. In Convoy, click **API tokens** and create a token. **Read** only shows
   things. **Deploy** can patch too. **Manage** can also
   [set up Convoy](#setting-up-convoy).
2. In Majakka, open **Plugins**, **Import**, and give the link to this folder:
   `https://github.com/jburanen/convoy/tree/main/integrations/majakka/majakka_convoy`
3. In the plugin's settings, enter Convoy's address and the token. If Convoy has
   a self-signed certificate, fetch it there too.
4. Add each Check Point host to Majakka, with the OS type **Check Point** and the
   address that it has in Convoy. It needs no login: Majakka never signs in to it.

Hosts are matched by address only. If several in Convoy have the same one, enter
the right one, such as `default/fw-01`, in the host's settings in Majakka. Hosts
that are only in Convoy are listed, but can't be deployed to from Majakka.

To upload packages from Majakka too:

- Enter the **Address for browsers** in the plugin's settings. That is where your
  browser reaches Convoy, such as `https://convoy.example.lan`. Majakka never uses
  the other address for this.
- Set `CONVOY_MAJAKKA_URL` in Convoy to the address at which you open Majakka.
- If you open Majakka over HTTPS, Convoy needs HTTPS too, with a certificate that
  your browser trusts. A proxy in front of Convoy has to allow files that large.

Everything else works without this.

With an `http://` address the token crosses the network unprotected, so the
plugin refuses it until you turn on **Allow http://**.

## What it does

| Action | |
|---|---|
| Read the packages in Convoy | Reads the hosts and packages. Runs every 30 minutes. |
| Check a Check Point host | Convoy reads the host's version and packages again. |
| Import a Check Point package | Copies a package from Convoy to the host. Nothing restarts. |
| Import a package from Check Point's cloud | The host gets the package itself. Nothing restarts. |
| Install a Check Point package | Installs a package that is ready on the host. **The host may restart.** |
| Uninstall a Check Point package | **The host may restart.** Not in workflows. |
| Update the Deployment Agent | With a package in Convoy, or from Check Point's cloud. The host doesn't restart. Not in workflows. |
| Upload, keep and delete packages | On the page with the packages in Convoy. Click **Packages** in the summary. |

Spark firewalls have no import from the cloud, uninstall or Deployment Agent.

It is a patch provider, so Majakka's own jobs to check for and install updates
include these hosts. The updates of a host are the packages that are ready on it.
Maintenance windows apply.

**Installing and uninstalling from a panel** first asks Convoy for a dry run. You
see its warnings, such as "this is the active member", and then confirm. To
uninstall, you also enter the name of the host.

**Installing in a workflow** is a dry run until you turn that off, and also needs
**The host may restart**. Nobody is asked anything then: Convoy's warnings are in
the output, and only its blockers stop the step. The step waits for Convoy. It
fails, and the workflow stops, unless Convoy reports a clean success. That
includes an install that worked but whose pre- and post-flight checks differ. For
a cluster, use one step per member, standby first.

**Without a chosen package, nothing is installed**, also if only one is ready.
That goes for workflows and for jobs that update many hosts at once. The result
names the packages that are ready, and counts as failed, as the host is not up to
date. Jobs for security updates only install nothing either, as Convoy doesn't
know which packages are.

**Uploads** go from your browser straight to Convoy, which takes files of up to
5 GB unless `CONVOY_MAX_UPLOAD_BYTES` says otherwise there. The plugin then asks Convoy whether it stored the file. It refuses, for example, a
file with the name of a package that has other content.

**The deployments** are Convoy's own jobs, live, whoever started them. Click one
for its log. A running job can be cancelled from its row.

## Setting up Convoy

With a token that has the scope **Manage**, an administrator of Majakka can make a
new, empty Convoy ready for patching. Click **Setup** in the summary, and add an
environment. Then, on its page:

1. **Bootstrap a management server**: the primary one. Enter a login that it already
   has, which isn't kept, the account to make for Convoy, and the server's expert
   password. Convoy stores the new account as a credential set. Leave its password
   empty, and Convoy makes up a strong one.
2. **Connect to Primary.** Convoy makes an API key there and stores it.
3. **Discover servers**, and choose which ones to add. With a login that they already
   have, Convoy makes its account there too.
4. **Discover firewalls**, and choose which ones to add. For Multi-Domain, first choose
   the domain. Convoy tries to sign in to
   them. **Bootstrap credentials** makes the account on those that refuse, through
   the primary server.

**If the account already exists on a server**, or Convoy can't tell, you are asked
before it is taken over. Convoy then resets its password, so whoever or whatever uses
it now can't sign in with the old one any more.

After each step, the page shows the next one, with what you entered filled in. If
Majakka restarts in between, go on with the buttons at the top.

If the primary server already has an account for Convoy, begin with **Add credential
set**, and go on with step 2. For Smart-1 Cloud, **Connect Smart-1 Cloud** takes the
place of steps 1 to 3.
After that, add the hosts to Majakka too, as described above.

Click a host or credential set to change it. That is also where you accept the SSH
key of a host that was rebuilt. If someone changed the same thing in the meantime,
nothing is saved: reload the page and look again.

- **Only administrators** see names, addresses and accounts here, and can change
  anything. Others who can see the plugin and open these pages only see their headings.
- **Passwords and keys go straight to Convoy.** Majakka doesn't store or log them,
  and Convoy never sends them back: a field only says whether one is set.
- Anyone who has the token can change what Convoy connects to. If you only needed
  it for the setup, replace it with a **Deploy** token.

## If something breaks off

- **Cancelling or timing out in Majakka does not stop Convoy.** The job there
  runs on. Cancel it in the deployments or in Convoy.
- **If Majakka restarts**, its own job fails, but Convoy's goes on. The deployments
  show how it really went.
- **If Convoy's answer is lost**, the plugin sends the same request again for two
  minutes, with the same id. Convoy then gives the job that is already there, so
  nothing starts twice. After that, start the same thing again: it still has that
  id, and leads to the same job.
- This needs the same token name. If you replace the token, give the new one the
  name of the old one.
- While waiting for a job, it puts up with Convoy being unreachable for 15 minutes.

## What still needs Convoy's own UI

- Deploying to hosts in an environment that doesn't store credentials. Convoy asks
  for them each time, and the inputs of a job in Majakka can't hold secrets. You can
  manage such an environment here, except for connecting its primary server or Smart-1
  Cloud.
- The account on a Spark firewall, which is made with commands that you run there.
- What an environment suggests for an install, such as its flight checks.
- Everything with CDT.
- Comparing the results of pre- and post-flight checks, if an install asks for a
  review.
- API tokens, other settings and users.

## What it stores and contacts

It stores its settings, with the token encrypted by Majakka, the last list of
hosts and packages, and the requests whose outcome it doesn't know yet, with the
name of who made them. It sends that name to Convoy with every change, cut to 64
characters. It contacts only the Convoy address you enter. Your browser contacts
the address for browsers.
