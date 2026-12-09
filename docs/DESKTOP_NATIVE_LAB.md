# Linux desktop enforcement lab

The existing `gui` command and Windows preview do not install firewall rules.
The separate `lab-desktop` command exposes one **Apply reviewed policy** and one
**Stop and verify cleanup** action to an unprivileged Linux user. It requires a
matching local plan, an administrator-reviewed digest, and the existing native
service running in the disposable isolated lab. The desktop does not start,
elevate, or discover that service. It does not activate staged selections.

## State shown in the app

- **Active** means the authenticated service has confirmed installation of
  the reviewed policy. It is not a claim that a particular packet was blocked.
- **Off** requires a valid service receipt after checking for rule removal.
- **Unconfirmed** means activation may have been attempted but the desktop did
  not receive sufficient evidence of the outcome. It does not retry.
- Closing while active requests a stop and leaves the window open so the result
  stays visible. Close again once the result arrives.

The engineering test drives the desktop buttons as a separate unprivileged
user in the original disconnected topology. An independent harness checks
denied and permitted IPv4/IPv6 traffic, drop counters, and resumed
connectivity after Stop and natural lease expiry. Run only on an authorized disposable test host:

```sh
tools/linux_native_acceptance.sh --authorized-disposable-host --desktop-authenticated
```

This does not enable host enforcement or production Windows country blocking.
