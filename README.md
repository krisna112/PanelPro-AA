<div align="center">
  <img src="https://www.aapanel.com/images/bt_logo.png" alt="Ocean Panel " width="270"/>
</div>
<br/>

<div align="center">
<img src="https://forum.aapanel.com/assets/logo-kr3kouky.png" alt="Ocean Panel " width="120"/>
</div>
<br/>
<div align="center">

[![PanelPro-AA](https://img.shields.io/badge/PanelPro-AA-original-blue)](https://github.com/krisna112/PanelPro-AA)
[![social](https://img.shields.io/github/stars/krisna112/PanelPro-AA?style=social)](https://github.com/krisna112/PanelPro-AA)

</div>
<p align="center">
  <a href="https://www.aapanel.com">Official</a> | 
  <a href="https://doc.aapanel.com/web/#/3?page_id=117">documentation</a> |
  <a href="https://demo.aapanel.com/fdgi87jbn/">Demo</a> |
</p>

## About Ocean Panel

**Ocean Panel is a simple but powerful hosting control panel**, it can manage the web server through web-based GUI(Graphical User Interface).

* **one-click function:** such as one-click install LNMP/LAMP developing environment and software.
* **save the time:** Our main goal is helping users to save the time of deploying, thus users just focus on their own project that is fine.

## License

This project is an original work by Krisna (krisna112), released under the MIT License. See [LICENSE](LICENSE).

## Demo

Demo：https://demo.aapanel.com/fdgi87jbn/<br/>
username: aapanel<br/>
password: aapanel

<!-- ![image](https://github.com/aaPanel/aaPanel/assets/31841517/c40d68f5-1cbb-4117-ab47-b52b14228cce) -->
![image](https://www.aapanel.com/static/new/images/index/home.png)

## What can I do

Ocean Panel is a server management software that supports the Linux system.

It can easily manage the server through the Web terminal, improving the operation and maintenance efficiency.

## Installation

> Make sure it is a clean operating system, and have not installed Apache /Nginx/php/MySQL from other environments
> Ocean Panel is developed based on Ubuntu 22+, it is strongly recommended to use Ubuntu 22+ linux distribution

 Note, please execute the installation command with root authority

* Memory: 512M or more, 768M or more is recommended (Pure panel for about 60M of system memory)

* Hard disk: More than 100M available hard disk space (Pure panel for about 20M disk space)

* System: Ubuntu 22.04 24.04, Debian 11 12, CentOS 9, Rocky/AlmaLinux 8 9, to ensure that it is a clean operating system, there is no other environment with Apache/Nginx/php/MySQL installed (the existing environment can not be installed)

**PanelPro-AA Installation Command (installs directly from this GitHub repo)**

`git clone https://github.com/krisna112/PanelPro-AA.git && cd PanelPro-AA && bash install.sh`

> The panel source is installed straight from this repository (all Pro features are already unlocked locally — no subscription needed). If `git` is not installed yet on your VPS, run `apt-get install -y git` (Debian/Ubuntu) or `yum install -y git` (CentOS/Rocky/AlmaLinux) first.

**Ocean Panel Docker Deployment**

> The docker image is officially released by Ocean Panel

Maintained by: [krisna112](https://github.com/krisna112)



How to use

`$docker run -d -p 8886:8888 -p 22:21 -p 443:443 -p 80:80 -p 889:888 -v ~/website_data:/www/wwwroot -v ~/mysql_data:/www/server/data -v ~/vhost:/www/server/panel/vhost aapanel/aapanel:lib`

Now you can access Ocean Panel at http://youripaddress:8886/ from your host system.

* Default username:`aapanel`
* Default password:`aapanel123`

Port usage analysis
* Control Panel   : 8888
* Phpmyadmin      : 888

Dir usage analysis
* Website data    : /www/wwwroot
* Mysql data      : /www/server/data
* Vhost file      : /www/server/panel/vhost 

**Note: after the deployment is complete, please immediately modify the user name and password in the panel settings and add the installation entry**


