# Subdomains, CNAMEs & rDNS Lookup by IP.THC.ORG

<div align="center">

[![Watch demo on YouTube](https://img.youtube.com/vi/_Khoi7uQuYI/hqdefault.jpg)](https://www.youtube.com/watch?v=_Khoi7uQuYI)

[Watch the demo video on YouTube](https://www.youtube.com/watch?v=_Khoi7uQuYI)

> _made in **Brazil** 🇧🇷_  
> _or in hell, I can't remember sorry_

</div>

A Burp Suite extension (Community and Professional) for looking up subdomains, reverse DNS, and reverse CNAMEs against the [IP.THC.ORG](https://ip.thc.org) datasets (over 6 billion indexed domains maintained by The Hacker's Choice, with no account or API key required). Lookups run only when you start them; nothing fires in the background or at startup.

---

## What it does

**Lookup modes:**

- **Subdomains** (`POST /api/v1/lookup/subdomains`) lists indexed subdomains under an apex domain, sub-zone, or multi-label suffix (such as `microsoft.com`, `cloud.google.com`, or `net.br`). Apex and exact-host queries both work.
- **Reverse DNS** (`POST /api/v1/lookup`) lists domains resolving to an IPv4 address, an IPv4 CIDR block (`/8`, `/16`, `/24`), or an IPv6 address, with ASN, organization, country, and city metadata.
- **Reverse CNAME** (`POST /api/v1/lookup/cnames`) finds domains whose CNAME records point to a target hostname (such as `hashnode.network` or `github.io`), useful for SaaS tenant mapping and subdomain takeover checks.

**Offline input validation.** Targets are checked locally using a bundled copy of the Mozilla Public Suffix List (ICANN section) and IP/CIDR parsers before any request is sent. Private RFC 1918, loopback, CGNAT, link-local, multicast, documentation, and reserved IPs are blocked, along with unsupported CIDR masks, single-label TLDs (`com`, `org`, `br`), and local or nonexistent TLDs (`.local`, `.internal`, `.lan`, `.corp`, `.localhost`, etc.). Multi-label ICANN suffixes such as `net.br` and `co.uk` are accepted, matching the API. rDNS never resolves DNS implicitly, so it requires an IP or CIDR.

**Paging and export.** Each lookup fetches one JSON page (200 records by default), and **Load Next Page** fetches the next one. **Bulk CSV Export** calls `/api/v1/*/download` for up to 50,000 records and saves straight to disk.

**Inside Burp:**

- A dedicated `IP.THC.ORG` tab that matches Burp's light and dark themes, with pre-filled examples (`microsoft.com`, `1.1.1.1`, `hashnode.network`), inline hints, and a **? Help** guide.
- A right-click context menu in Proxy History, Site Map, Target, Repeater, and HTTP message editor selections.
- A 3-column **Lookup History** (`Target`, `Type`, `Lookup Time`) holding up to 50 runs or 10,000 rows. It saves inside `.burp` project files on Pro and stays in memory on Community. Lookups finished while you are on another tab, or in a batch run, show an orange unread dot and bold text until clicked (plus **Mark All Read**).
- A **Settings > Extensions** panel for defaults and debug logging.
- A results table with mode-specific default columns, a **Columns** toggle menu, a live filter, in-table pivoting, **Add to Target Scope** (HTTPS or HTTP), **Send to Repeater** (HTTPS or HTTP), a **Burp Status** column (`In Scope` / `In Site Map`), and copy/export as `.txt`, `.csv`, `.json`, or `.jsonl`.
- All HTTP traffic goes through Burp's own HTTP stack, so upstream proxies, SOCKS, and TLS settings work automatically.

**Logging.** Timestamped `INFO`, `WARN`, `ERROR`, and optional `DEBUG` logs appear under **Extensions > Subdomains, CNAMEs & rDNS Lookup by IP.THC.ORG > Output / Errors**.

---

## Requirements

- Burp Suite Community or Professional with Montoya API support.
- JDK 21+ (only if building from source).

---

## Build from source

```bash
git clone https://github.com/extencil/ip-thc-org-burp-suite-extension.git
cd ip-thc-org-burp-suite-extension

./gradlew test shadowJar
```

The self-contained JAR is written to:

```text
build/libs/ip-thc-org-burp-suite-extension-1.0.0-all.jar
```

---

## Install in Burp Suite

1. Open Burp Suite and go to **Extensions > Installed**.
2. Click **Add**.
3. Set **Extension type** to **Java**.
4. Select `build/libs/ip-thc-org-burp-suite-extension-1.0.0-all.jar`.
5. Click **Next** and verify the startup log in **Output** with no errors in **Errors**.

---

## Usage

**Suite tab.** Pick a lookup type (**Subdomains**, **Reverse DNS**, or **Reverse CNAME**), choose **Single Target** or **Batch (max 25)**, enter a target and any optional filters, then click **Lookup**. Use **Load Next Page** for more pages, **Force Refresh** to bypass the local cache, or **Bulk CSV Export...** to save up to 50,000 rows to a `.csv` file. Right-click any row to pivot, copy or export, add hosts to Target Scope, or send them to Repeater.

**Context menu.** Right-click a request or response in Proxy History, Site Map, Target, or Repeater, or highlight a hostname or IP in an HTTP message editor, then open **Extensions > Subdomains, CNAMEs & rDNS Lookup by IP.THC.ORG**.

**Settings.** Go to **Settings > Extensions > Subdomains, CNAMEs & rDNS Lookup by IP.THC.ORG** to adjust the JSON page size (`1-200`), Bulk CSV cap (`1-50000`), session cache TTL (`0-60` minutes), retries (`0-3`), verbose `DEBUG` logging (off by default), or a custom HTTPS base URL.

---

## Rate limits and fair use

IP.THC.ORG is free and community-funded, with a **250-token burst** and a **0.5 tokens/sec** refill (1 token per JSON page; 3 tokens per Bulk CSV download). To protect the service, this extension runs requests sequentially at `<= 0.5 req/s`, caps batches at 25 targets, caches identical queries for 15 minutes by default, backs off with jitter on `408`/`429`/`5xx` (honoring `Retry-After`), and pauses automatically when remaining tokens drop low.

Use this extension only for authorized security assessments, in-scope bug bounty programs, and defensive research. Do not try to bypass rate limits or abuse the service.

---

## Credits

- Burp Suite extension: [extencil](https://github.com/extencil) (`extencil@segfault.net`)
- Datasets and API: [The Hacker's Choice (IP.THC.ORG)](https://ip.thc.org/), around since 1995
- Reference CLI logic: inspired in part by [haltman-io/ip-thc](https://github.com/haltman-io/ip-thc)
- Public Suffix List: [Mozilla Public Suffix List](https://publicsuffix.org/)

*Greets to Messede, Saber, Jiab77, Clonazepunk, NUMEX and the rest of THC.*

---

## License

[MIT](LICENSE).

<div align="center">

![](https://www.thc.org/android-chrome-192x192.png)  
by extencil@segfault.net, 2026

</div>
