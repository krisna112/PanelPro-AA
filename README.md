<div align="center">

# Ocean Panel

PanelPro-AA

[![PanelPro-AA](https://img.shields.io/badge/PanelPro-AA-original-blue)](https://github.com/krisna112/PanelPro-AA)
[![social](https://img.shields.io/github/stars/krisna112/PanelPro-AA?style=social)](https://github.com/krisna112/PanelPro-AA)

</div>

<p align="center">
  <a href="https://github.com/krisna112/PanelPro-AA">Repository</a>
</p>

## About Ocean Panel

**Ocean Panel is a hosting control panel** with a web interface for managing a Linux server.

* **One-click setup:** install a LNMP or LAMP stack and common software from the panel.
* **Less time on setup:** the panel handles deployment so the work stays on your own project.

## License

This project is maintained by Krisna (krisna112) and released under the MIT License. See [LICENSE](LICENSE).

## What it does

Ocean Panel manages a Linux server from a browser: sites, databases, FTP, SSL, firewall, cron, files, and the web terminal.

## Installation

> Use a clean system. Do not install Ocean Panel on a server that already runs Apache, Nginx, PHP, or MySQL from another stack.
> Developed and tested on Ubuntu 22.04 and newer.

Run the installer as root.

* Memory: 512 MB minimum, 768 MB recommended (the panel itself uses about 60 MB)
* Disk: 100 MB free (the panel itself uses about 20 MB)
* System: Ubuntu 22.04 or 24.04, Debian 11 or 12, CentOS 9, Rocky Linux 8 or 9, AlmaLinux 8 or 9

**Install from this repository**

```bash
git clone https://github.com/krisna112/PanelPro-AA.git && cd PanelPro-AA && bash install.sh
```

The installer copies this source onto the server. Pro features in this build are enabled locally. If `git` is missing, install it first: `apt-get install -y git` on Debian/Ubuntu, or `yum install -y git` on CentOS, Rocky Linux, and AlmaLinux.

When the installer finishes it prints the panel URL, username, and password. Change that password after the first login.

* Panel port: chosen at install (the installer prints it)
* phpMyAdmin: 888
* Site files: `/www/wwwroot`
* MySQL data: `/www/server/data`
* Virtual hosts: `/www/server/panel/vhost`

Maintained by [krisna112](https://github.com/krisna112).
