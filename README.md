# shimix-taiko-patch

[日本語](README.ja.md) | **English**

Atmosphere ExeFS patches (`.ips`) and a build script for **Taiko no Tatsujin: Rhythm Festival** on Nintendo Switch.

## Supported versions

| Variant | Title ID | NSO Build ID |
|---|---|---|
| JP v6.2.0 | `0100BCA0135A0000` | `8FB1F9DFF2F56B29DFC870D432899168` |
| JP v7.0.0 | `0100BCA0135A0000` | `D907A35C2F7F0ED627C1A930CBE0803E` |
| US v7.0.0 | `01006B0016AD6000` | `3529F63D750C6ABD6363F2DB5A43AC36` |
| ASIA v6.2.0 | `01002460135A4000` | `A32D8BD5E6D5DE22BE624934850DF843` |

## Features

- Skips the Music Pass subscription-song unlock check
- Offline only: single Don/Katsu counts as Big Don/Katsu
- Skips boot screens (logos, warnings, BootMovie, FuriFuri explanation)
- Skips result reward dialogs (reward granting and saving are preserved)
- Jump straight from title to the normal song select screen
- Faster loading & transitions
- Fixes 2P/4P multiplayer drum SE hard panning (centered)
- Removes the save-data owned-song filter (shows all songs)
- Forces the network-availability check offline, so boot no longer hangs online — airplane mode not needed
- Fixes scores/crowns not being saved when more than 1,500 songs are installed (save-slot overflow)
- Expands the save-data song record capacity from 1,500 to 8,188 songs (**existing save data must be reset once**)
- Loads song cache files directly from `romfs/Data/StreamingAssets/Cache/` (no JKSV/DBI cache import needed; existing SDCache still works)

## Installation

Copy the `atmosphere` folder to the SD card root (`.ips` files per Build ID included, applied automatically).

> **Note for SaltyNX users:** This pack does not require SaltyNX. SaltyNX asm64 patches targeting `nn::nifm` / `nn::account` symbols (e.g. SaltyNoNet) are unnecessary duplicates here — they patch the same functions to the same return values. If you use such patches for other games, remove the ones that overlap with this pack.

## Related tool

- [tja-to-switch-converter](https://github.com/shimi0403/tja-to-switch-converter) — converts TJA charts as DLC into Nintendo Switch cache data (SDCache), so you can play custom charts on Switch.
