# NAME

otpme-swbundle - manage OTPme software bundles

# SYNOPSIS

**otpme-swbundle** *command* \[*options*\] \[*swbundle*\]

# DESCRIPTION

**otpme-swbundle** manages software bundles. A bundle is a list of
packages that a user or a host needs. You say once what a user works
with, and install it on every new host of that user with one job.

A bundle holds:

-   Packages, each one for every system, for one OS (**--os debian**) or
    for one OS version (**--os-version debian-12**). A package may have
    a version, which is then installed exactly as given.

-   Other bundles of its site. It takes in their packages, and those of
    the bundles they take in, and so on.

-   The users and the hosts it is for, of its own site.

**otpme-deploy**(1) installs the bundles:

> **otpme-deploy add --host host1 --arg users=alice sw_mgmt install**  
> The packages of the bundles of **alice**.
>
> **otpme-deploy add --host host1 --arg host_bundles=yes sw_mgmt install**  
> The packages of the bundles of **host1**.

The node puts the bundles together into one list of packages when the
job is made, and the job is signed with that list. So a host installs
what the signature says, and never sees a bundle. Every host takes the
packages for its own system out of the list and leaves the rest.

New users and hosts can be put into bundles by themselves, with the
config parameters **user_sw_bundles** and **host_sw_bundles** of the
site or a unit, see **New Users and Hosts**.

**otpme-user show** *user* and **otpme-host show** *host* show the
bundles of a user or host.

## Packages

A package is written as *name* or *name***=***version*. The version goes
to the package manager as it is (**apt-get install**
*name***=***version*), so it has to be the exact version, for example
**2.2.5-3+b1**, not **2.2**.

Stored and shown, a package carries its system after an **@**:
**sl@debian**, **figlet=2.2.5-3+b1@debian-12**. The system is the OS
(the **ID** in */etc/os-release*) or the OS version as the inventory
names it, see **otpme-inventory**(1). A job can carry entries of that
form as well: **--arg packages=htop@debian-12**.

When a host gets more than one entry of a package, the one for the
closest system counts: the OS version before the OS, the OS before every
system.

When a package is added, the package lists of the reference hosts are
asked whether the package (and the version) is there, see
**reference_hosts** in **otpme**(7). It is added anyway, and the command
only says what it found: a package may come from a repository no
reference host has.

## New Users and Hosts

**user_sw_bundles** and **host_sw_bundles** name bundles of the site.
Every user (host) that is added below the site or unit is put into them.
That needs no ACL then: whoever sets the parameter needs **add:user**
(**add:host**) on every bundle named.

A user or host that is deleted is taken out of its bundles.

# COMMANDS

## Software Bundle Management

**add *swbundle***  
Create a bundle. With a path, e.g. **swbundles/office/tools**, it goes
into that unit; else into the unit a **defaultunits** policy names, see
**otpme-policy**(1), or into **swbundles**. The name is in lower case,
unique in the site, and may be **max_swbundle_name_len** long (64 by
default).  
Needs **add:swbundle** on the unit.

**del** \[**--no-trash**\] *swbundle*  
Delete the bundle. It goes to the trash, see **otpme-trash**(1);
**--no-trash** deletes it right away.  
The bundles that take it in lose its packages, and the question says how
many there are. It is taken out of them.  
Needs **delete:object** on the bundle or **delete:swbundle** on the
unit.

**show** \[**-a**\] \[**-z** *N*\] \[**--fields** *F1,F2*\] \[**--limit** *N*\] \[**--policy-limit** *N*\] \[**--sort-by** *field*\] \[**--reverse**\] \[**--raw**\] \[**--csv**\] \[**--csv-sep** *sep*\] \[*swbundle*\]  
Without a bundle: a table of all of them, with their unit, status,
packages, bundles, users, hosts, policies, ACL inheritance and
description. A disabled member is marked **(D)**. The options are those
of **otpme-vlan**(1). A column you may not see says **-**.  
With a bundle named, this prints the bundle itself, one value per line:
**PACKAGES**, **BUNDLES**, **USERS** and **HOSTS**; one you may not see
is empty. That needs **view_public:object**.

**show_oid** \[**--full**\] *swbundle*  
Show the OID of the bundle: **swbundle\|&lt;realm\>/&lt;site\>/&lt;name\>**.
With **--full** the full OID, which names the unit as well.  
Needs the ACL **view_public:object**.

**show_uuid *swbundle***  
Show the UUID of the bundle.  
Needs the ACL **view_public:object**.

**list** \[**-a**\] \[**--attribute** *attribute*\] \[*pattern*\]  
List the bundle names, and with a pattern only those that match it, see
**SELECTING OBJECTS** in **otpme**(1). You get the bundles you may
change; **-a** adds those you may only look at.

**enable *swbundle***  
**disable *swbundle***  
A disabled bundle gives no packages to a job, also not through a bundle
that takes it in.  
Needs **enable:object** or **disable:object**.

**rename *swbundle* *new_name***  
Rename the bundle. Members, the bundles that take it in and the config
parameters keep it: they name it by its UUID.  
Needs **rename:object**.

**move** \[**--keep-acls**\] *swbundle* *unit*  
Move the bundle into another unit, as with **otpme-vlan**(1).  
Needs **move** on the bundle and **add:swbundle** on the unit.

**touch *swbundle***  
Write the index entries of the bundle again.  
Needs **touch**.

**auto_disable *swbundle* *time***  
Set auto-disable time, e.g. **+30D** or **"09:53 13.06.2023"**; **0**
removes it.  
Needs **edit:auto_disable**.

**auto_delete *swbundle* *time***  
Set auto-delete time, e.g. **+30D** or **"09:53 13.06.2023"**; **0**
removes it. When the time is over, the master node of the site deletes
the bundle, as **del** does. It looks every 5 minutes. The bundle goes
to the trash, see **auto_delete_objects_to_trash** in **otpme**(7).  
Needs **edit:auto_delete**.

## Packages

Adding and removing ask first; the global option **-f** skips the
question.

**add_package** \[**--os** *os*\] \[**--os-version** *os_version*\] *swbundle* *package*\[**=***version*\]  
Add a package, for every system, for **--os**, or for **--os-version**.
With both, the OS version has to be one of the OS (**debian-12** of
**debian**), and the package is for that OS version.  
A bundle has one entry per package and system. A second one with another
version is refused: remove the first one.  
The command says when the package lists of the reference hosts do not
have the package or the version, or when there are no lists for the
system, see **Packages**.  
Needs **add:package**.

**remove_package** \[**--os** *os*\] \[**--os-version** *os_version*\] *swbundle* *package*\[**=***version*\]  
Remove a package, with the same options it was added with. Without a
version the entry of the package for that system goes, whatever its
version.  
Needs **remove:package**.

**list_packages** \[**-r**\] *swbundle*  
The packages of the bundle, one per line, with their system after an
**@**. **-r** adds those of the bundles it takes in: what a job for a
member of the bundle gets.  
Needs **view:packages**, with **-r** on every bundle taken in.

## Bundles

**add_bundle *swbundle* *member_swbundle***  
Let the bundle take in the packages of another bundle of the site. A
loop is refused: a bundle cannot take in itself, also not through
others.  
Needs **add:bundle**.

**remove_bundle *swbundle* *member_swbundle***  
Stop taking in the other bundle. A UUID is taken as well, for a bundle
that is gone.  
Needs **remove:bundle**.

**list_bundles** \[**-r**\] *swbundle*  
The bundles it takes in; **-r** also those they take in, and so on.  
Needs **view:bundles**.

## Users and Hosts

**add_user *swbundle* *user***  
**add_host** \[**--auto-remove** *time*\] *swbundle* *host*  
Put a user or host of the site into the bundle.  
**--auto-remove** *time* takes the host out again at *time*: **+1D**
from now, or a date like **"31.12.2026 14:00"**. **0** keeps a host that
is in already, see **Members That Leave on Their Own** in **otpme**(7).
Packages that are installed stay. **list_auto_remove** *swbundle* shows
the hosts that leave, and when (needs **view:hosts**).  
Needs **add:user** or **add:host**.

**remove_user *swbundle* *user***  
**remove_host *swbundle* *host***  
Take a user or host out of the bundle. A UUID is taken as well, for one
that is gone.  
Needs **remove:user** or **remove:host**.

**list_users *swbundle***  
**list_hosts *swbundle***  
The users or hosts of the bundle.  
Needs **view:users** or **view:hosts**.

## Object Changelog

Every change to the bundle writes an entry into its changelog, as
described in **otpme-vlan**(1): **changelog**, **edit_changelog**,
**del_changelog** and **clear_changelog**. A change can carry a comment
of its own, through the global option **--changelog**.

## Policy, ACL and Configuration

**add_policy**, **remove_policy**, **list_policies**, **add_acl**,
**del_acl**, **list_acls**, **enable_acl_inheritance**,
**disable_acl_inheritance**, **config**, **show_config**,
**get_config**, **description**, **info**, **dump_info**, **show_info**,
**export** and **remove_orphans** work as for a VLAN, see
**otpme-vlan**(1). **remove_orphans** takes out users, hosts and bundles
that were deleted.

Besides the ACLs every object has, these matter for a bundle:
**add:package**, **add:bundle**, **add:user** and **add:host** add,
**remove:** with the same values takes out again, and **view:packages**,
**view:bundles**, **view:users** and **view:hosts** list.

# OPTIONS

Every option belongs to one command and is described with that command
above.

Global options work with every command, see **otpme**(1).

# CONFIG PARAMETERS

Set on the site or a unit, not on the bundle:

**max_swbundle_name_len (int, default: 64)**  
The longest name a bundle may get.

**user_sw_bundles (list)**  
**host_sw_bundles (list)**  
The bundles every new user or host below the site or unit is put into,
see **New Users and Hosts**. Setting one needs **add:user** or
**add:host** on every bundle named; removing one needs no ACL on the
bundle. A bundle that is gone stays as its UUID until **remove_orphans**
of the site or unit takes it out.

**changelog** and **allow_changelog_clearing** count for a bundle as for
every object, see **otpme**(7).

# EXAMPLES

**otpme-swbundle add office**  
Add the bundle **office**.

**otpme-swbundle add_package office libreoffice**  
A package for every system.

**otpme-swbundle add_package --os debian office hunspell-de-de**  
Only for Debian hosts.

**otpme-swbundle add_package --os-version debian-12 office openssl=3.0.15-1~deb12u1**  
Only for Debian 12, in exactly that version.

**otpme-swbundle add base**  
**otpme-swbundle add_bundle office base**  
**office** takes in the packages of **base** as well.

**otpme-swbundle add_user office alice**  
**alice** needs what **office** holds.

**otpme-swbundle list_packages -r office**  
What a job for **alice** installs.

**otpme-deploy add --on-demand --host host1 --arg users=alice sw_mgmt install**  
Install it on **host1**.

**otpme-unit config users user_sw_bundles base**  
Every new user in the unit **users** is put into **base**.

# AUTH ON ACTION HOOKS

An auth on action policy can ask for a login again before these actions.
See **Auth On Action Policy** in **otpme-policy**(1). A swbundle has the
hooks every object type has, and these:

> add_bundle, add_host, add_package, add_user, remove_bundle,
> remove_host, remove_package, remove_user.

# FILES

*/var/lib/otpme/tree/*  
The objects of the realm. A bundle is the directory *&lt;name\>.swbundle*
in the directory of its unit, e.g.
*&lt;realm\>.realm/&lt;site\>.site/swbundles.unit/office.swbundle/*, on the
nodes of every site, never on a host. Change them with the commands
above, not in the files.

# SEE ALSO

**otpme**(1), **otpme**(7), **otpme-deploy**(1), **otpme-inventory**(1),
**otpme-user**(1), **otpme-host**(1), **otpme-unit**(1),
**otpme-site**(1), **otpme-policy**(1), **otpme-trash**(1)

# AUTHOR

the2nd &lt;the2nd@otpme.org\>

# NOTE

This manual page was created with AI assistance.

# COPYRIGHT

Copyright © 2014-2025 the2nd. License: GPLv3
