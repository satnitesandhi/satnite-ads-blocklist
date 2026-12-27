# SatNite Ads Blocklist

Daftar blokir DNS **ultra-ringan** (`410` domain akar & subdomain khusus iklan, `< 9 KB`) berformat **AdGuard Home / AdBlock (`||domain^`)**, dirancang khusus untuk perangkat hemat memori (ARM64 STB / router low-RAM) dengan prinsip **efektivitas maksimum & nol gangguan aplikasi penting**.

## Link Subscribe AdGuard Home

Salin salah satu URL berikut ke **AdGuard Home → Filters → DNS blocklists → Add blocklist**:

- **GitHub Raw:**
  ```text
  https://raw.githubusercontent.com/satnitesandhi/satnite-ads-blocklist/main/satnite-ads-blocklist.txt
  ```
- **jsDelivr CDN (lebih cepat & stabil):**
  ```text
  https://cdn.jsdelivr.net/gh/satnitesandhi/satnite-ads-blocklist@main/satnite-ads-blocklist.txt
  ```

## Mengapa Ultra-Ringan tapi Tetap Efektif?

Pada sintaks AdGuard Home (`||domain.tld^`), **1 baris domain akar otomatis memblokir seluruh subdomain iklan di bawahnya** (contoh: `||doubleclick.net^` mencakup ratusan subdomain `ad.*`, `stats.*`, `googleads.g.*` sekaligus).
Hasilnya, `410` aturan terkurasi ini hanya memakan **< 9 KB** di disk dan **~1–2 MiB RAM** di AdGuard Home, namun menyasar tulang punggung jaringan iklan global, mobile SDK, pop-under/redirect, hingga portal Indonesia.

## Cakupan 6 Kategori (`satnite-ads-blocklist.txt`)

1. **Global Search, Display & Programmatic Ad Networks (`131` rules)** — Google Ads (`doubleclick.net`, `googlesyndication.com`, `admob.com`, dll.), subdomain khusus iklan media sosial, serta bursa SSP/DSP/RTB utama (`criteo`, `taboola`, `outbrain`, `mgid`, `pubmatic`, `openx`, `adnxs`, `adsrvr`, dll.).
2. **Mobile In-App Ad SDKs (`56` rules)** — SDK iklan in-app murni (`applovin`, `unityads`, `ironsrc`, `vungle`, `inmobi`, `mintegral`, `pangle`, `startapp`, `chartboost`, dll.).
3. **Aggressive Pop-Under, Redirect, Malvertising, Adult & Gambling Ad Networks (`95` rules)** — `popads`, `popcash`, `propellerads`, `monetag`, `adsterra`, `hilltopads`, `clickadu`, `adcash`, `exoclick`, `juicyads`, `trafficjunky`, `trafficstars`, `twinrdsrv`, dll.
4. **Indonesia & Southeast Asia Ad Networks (`37` rules)** — `jixie`, `dable`, `innity`, `geniee`, `anymind360`, serta subdomain khusus iklan (`ads.*`) pada portal berita besar Indonesia tanpa mengganggu konten utama.
5. **Smartphone Vendor Dedicated Ad Subdomains (`45` rules)** — subdomain khusus iklan Xiaomi/Poco, Huawei, Samsung, OPPO/Realme, dan Vivo tanpa menyentuh OTA, Cloud, Account, maupun Push.
6. **Pure Ad-Tracking & Audience Data Brokers (`46` rules)** — pelacak iklan & data broker murni (`scorecardresearch`, `quantserve`, `hotjar`, `clarity.ms`, `demdex`, `bluekai`, `krxd`, dll.).

## Jaminan Anti-Rusak (*Explicitly Protected*)

Daftar ini **secara sengaja tidak memblokir**:
- **Perbankan, Fintech, & Payment Gateway** (BCA, Mandiri, BRI, BNI, BSI, CIMB, GoPay, OVO, DANA, ShopeePay, QRIS, Midtrans, Xendit)
- **Media Sosial & CDN Resmi** (`facebook.com`, `fbcdn.net`, `cdninstagram.com`, `tiktokcdn.com`, `googlevideo.com`, `ytimg.com`, `twimg.com`, `whatsapp.net`, `telegram.org`)
- **Provider & Telco Resmi** (MyTelkomsel, myXL, MyIM3, bima+, MyRepublic, Oxygen)
- **In-App Banner/CRM Resmi, Push, Deep-Link & CAPTCHA** (`clevertap`, `moengage`, `braze`, `onesignal`, `pushwoosh`, `branch.io`/`app.link`, `onelink.me`/`appsflyer`, `adjust`/`adj.st`, `firebase`, `recaptcha`, `hcaptcha`, `cloudflare`)
- **Layanan Inti Vendor Smartphone & Google** (OTA update, login akun, cloud, Find Device, Play Services, `gstatic.com`, `googleapis.com`)

## Catatan

- Semua aturan telah divalidasi otomatis (bebas duplikat, bebas subdomain redundan, sintaks AdBlock ketat).
- Blokir level DNS tidak dapat menyembunyikan iklan *first-party* (yang disajikan dari domain yang sama dengan situs utama); untuk iklan kosmetik/in-page di browser, padukan dengan adblocker browser.
