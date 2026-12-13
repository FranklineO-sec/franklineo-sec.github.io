---
title: "Exploiting Web Server Misconfigurations: Information Disclosure & Directory Listing"
date: 2025-08-15
description: "Identified enabled directory indexing and exposed configuration files on a web server using Nikto and manual verification."
summary: "Used Nikto to discover an indexed /config/ directory on an Apache server, manually verified unauthenticated access to configuration-related files, and documented hardening steps for Apache and Nginx."
tags: ["Nikto", "Information Disclosure", "Directory Listing", "Apache", "Web Server Hardening", "Kali Linux"]
categories: ["Penetration Testing"]
featureimage: "https://encrypted-tbn0.gstatic.com/images?q=tbn:ANd9GcTGIQyokBk_UPm7Phdt3wonrDIN_FqLwxE7GaJ0LRL9NA&s=10"
showTableOfContents: true
showReadingTime: true
showDate: true
draft: false
---

**Repository:** [Exploiting-Web-Server-Misconfiguration](https://github.com/FranklineO-sec/Exploiting-Web-Server-Misconfiguration)

## Executive Summary

This assessment evaluated a publicly accessible web application for common web server misconfigurations that could expose sensitive resources to unauthenticated users. Using automated reconnaissance and manual verification, I identified a directory indexing vulnerability that allowed direct access to configuration-related files stored within the web root.

The assessment demonstrates how improper web server configuration can lead to information disclosure, exposure of sensitive assets, and a larger visible attack surface.

| Attribute | Details |
|-----------|---------|
| **Category** | Information Disclosure and Unauthenticated Data Access |
| **Risk Rating** | Medium–High |
| **Tools Used** | Nikto, Web Browser, Kali Linux |
| **Role** | Penetration Tester / Security Analyst |
| **Objective** | Identify exposed directories and sensitive files resulting from insecure web server configurations |

---

## Skills Demonstrated

### Core Competencies

- **Web Vulnerability Scanning:** Using specialized tooling to parse server headers and discover hidden file paths.
- **Information Asset Discovery:** Bypassing standard navigation flows to identify exposed configuration assets.
- **Web Server Hardening:** Writing defensive directives for Apache and Nginx deployment environments.

---

## Technical Methodology

### Phase 1: Automated Reconnaissance & Vulnerability Discovery

I began with automated enumeration of the target web server using Nikto to identify insecure configurations, exposed directories, missing security headers, and publicly accessible resources.

**Command**

```bash
nikto -h http://10.5.5.12
```

**Scan results**

```text
(kali㉿kali)-[~]
$ nikto -h 10.5.5.12

- Nikto v2.5.0

+ Target IP: 10.5.5.12
+ Target Hostname: 10.5.5.12
+ Target Port: 80

+ Server: Apache/2.4.10 (Debian)

+ Cookie PHPSESSID created without the httponly flag
+ X-Frame-Options header is not present
+ X-Content-Type-Options header is not set

+ Root page / redirects to: login.php

+ Apache/2.4.10 appears to be outdated

+ /config/: Directory indexing found
+ /config/: Configuration information may be available remotely

+ /docs/: Directory indexing found

+ /icons/README: Apache default file found
```

#### Assessment Analysis

The scan identified multiple security weaknesses, including:

- Missing security headers
- Outdated Apache version
- Publicly accessible indexed directories
- Potential exposure of configuration-related assets

The most critical finding was the `/config/` directory, where active directory indexing exposed internal application resources to unauthenticated users.

---

### Phase 2: Directory Enumeration & Information Disclosure Validation

After the automated discovery, I manually reviewed the identified directory to validate the finding and check whether sensitive resources were accessible without authentication.

**Manual verification**

```text
http://10.5.5.12/config/
```

**Directory listing output**

```text
Index of /config

Parent Directory

config.inc.php      1.9K
db_form.html        1.3K

Apache/2.4.10 (Debian)
```

#### Finding

The server automatically generated a directory index because no default landing page was present and directory browsing was enabled. This exposed internal files that should not be publicly accessible, including:

- `config.inc.php`
- `db_form.html`

#### Security Impact

An attacker could:

- Enumerate sensitive application files
- Identify configuration structures
- Discover internal application components
- Gather intelligence for further exploitation

---

### Phase 3: Resource Access & Sensitive Data Exposure

With the exposed files identified, I checked whether sensitive resources could be accessed directly.

**Resource access**

```text
http://10.5.5.12/config/db_form.html
```

**Retrieved output**

```text
Great work!

You found the flag file for Challenge 2!

Flag Code:
aWe-49**
```

> **Note:** The flag is partially redacted.

#### Assessment Analysis

The successful retrieval confirms that resources stored in the exposed directory were accessible without authentication.

This demonstrates a complete information disclosure attack chain:

1. Automated discovery of an indexed directory
2. Manual enumeration of the exposed contents
3. Direct access to sensitive resources
4. Retrieval of protected application information

---

## Key Findings

| Finding | Risk |
|---------|------|
| Directory Indexing Enabled | Medium |
| Public Access to Configuration Files | High |
| Sensitive Resource Exposure | High |
| Missing Security Headers | Medium |
| Outdated Apache Version | Medium |

---

## Risk Assessment

**Vulnerability:** Directory Listing / Information Disclosure

### Business Impact

Unauthorized users may obtain information intended only for administrators or developers, which significantly reduces the effort needed for follow-on attacks against the application.

Potential consequences include:

- Exposure of application architecture
- Disclosure of configuration data
- Increased attack surface visibility
- Facilitation of future exploitation attempts

---

## Remediation Recommendations

### 1. Disable Directory Indexing

**Apache**

```apache
<Directory /var/www/html>
    Options -Indexes
</Directory>
```

**Nginx**

```nginx
location / {
    autoindex off;
}
```

### 2. Remove Sensitive Files from the Web Root

Configuration files, development artifacts, and administrative resources should never be stored in publicly accessible directories. Recommended locations:

```text
/var/www/private/
/etc/application/
/opt/app/config/
```

### 3. Implement Access Controls

Restrict access to sensitive resources using:

- Authentication mechanisms
- Authorization policies
- IP allowlists
- Reverse proxy restrictions

### 4. Apply Security Headers

Implement security headers including:

```text
X-Frame-Options
X-Content-Type-Options
Strict-Transport-Security
Content-Security-Policy
```

### 5. Patch and Upgrade Web Server Components

Upgrade outdated Apache versions and establish a vulnerability management process so security patches are deployed on time.

---

## Conclusion

The assessment identified and validated a web server misconfiguration that enabled unauthenticated directory enumeration and access to sensitive application resources. The vulnerability came from enabled directory indexing combined with inadequate separation of sensitive files from publicly accessible web content.

Immediate remediation should focus on disabling directory listings, moving sensitive assets outside the web root, implementing access controls, and enforcing secure server configuration standards.
