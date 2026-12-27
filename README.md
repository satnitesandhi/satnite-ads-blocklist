# SatNite Ads Blocklist

Single-file **compressed, deduplicated, low-RAM** DNS blocklist (`satnite-ads-blocklist.txt`) built automatically every day via **GitHub Actions** from 12 trusted AdGuard Home upstream sources.

## Subscribe in AdGuard Home

Add this URL in **AdGuard Home → Filters → DNS blocklists → Add blocklist**:

- **GitHub Raw:**
  ```text
  https://raw.githubusercontent.com/satnitesandhi/satnite-ads-blocklist/main/satnite-ads-blocklist.txt
  ```
- **jsDelivr CDN:**
  ```text
  https://cdn.jsdelivr.net/gh/satnitesandhi/satnite-ads-blocklist@main/satnite-ads-blocklist.txt
  ```

## How It Works

1. Fetches all 12 upstream lists defined in `sources.txt`:
   - AdGuard DNS filter
   - AWAvenue Ads Rule
   - Dandelion Sprout's Anti Push Notifications
   - HaGeZi's Allowlist Referral
   - IDN: ABPindo
   - Phishing URL Blocklist (PhishTank and OpenPhish)
   - HaGeZi's DNS Rebind Protection
   - HaGeZi's The World's Most Abused TLDs
   - The Big List of Hacked Malware Web Sites
   - HaGeZi's OPPO & Realme Tracker Blocklist
   - HaGeZi's Threat Intelligence Feeds - Mini
   - HaGeZi's Pro Blocklist
2. Removes exact duplicates across all lists.
3. Performs **safe parent-domain collapse** — removes `||sub.example.com^` only when `||example.com^` is already blocked.
4. Applies `exemptions.txt` (keeps TikTok domains allowed for in-app watch-coin events).
5. Preserves upstream `@@` allowlist rules and valid special/regex AdGuard Home rules.
6. Validates every emitted pure `||domain^` rule strictly before writing `satnite-ads-blocklist.txt`.

## Automation

GitHub Actions (copy `workflow-template/update.yml` to `.github/workflows/update.yml` once on GitHub) rebuilds and commits `satnite-ads-blocklist.txt` daily at `03:00 WIB` (`20:00 UTC`) with zero CPU/RAM load on your AdGuard Home host. You can also trigger it manually via `workflow_dispatch`.
