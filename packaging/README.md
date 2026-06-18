# Packaging notes

This tree contains the minimal scaffolding for Debian and Flatpak packaging.

## Debian direction

- ship the existing scanner as the privileged collector
- install configs in `/etc/autosentinel`
- install logs under `/var/log/autosentinel`
- expose `autosentinel` and `autosentinel-dashboard`

## Flatpak direction

- ship only the dashboard/viewer
- read exported reports from a user-writable directory
- do not capture packets inside the sandbox

