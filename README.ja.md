# shimix-taiko-patch
**日本語** | [English](README.md)

Nintendo Switch 版『太鼓の達人 ドンダフルフェスティバル』向け ExeFS パッチ（`.pchtxt` / `.ips`）とビルドスクリプトです。

## 対応バージョン

| バリアント | Title ID | NSO Build ID |
|---|---|---|
| JP v6.2.0 | `0100BCA0135A0000` | `8FB1F9DFF2F56B29DFC870D432899168` |
| JP v7.0.0 | `0100BCA0135A0000` | `D907A35C2F7F0ED627C1A930CBE0803E` |
| US v7.0.0 | `01006B0016AD6000` | `3529F63D750C6ABD6363F2DB5A43AC36` |
| ASIA v6.2.0 | `01002460135A4000` | `A32D8BD5E6D5DE22BE624934850DF843` |

## 機能一覧

- ミュージックパス曲アンロック検証スキップ
- オフライン専用 大音符判定緩和
- 起動画面スキップ（ロゴ・警告・BootMovie・フリフリ説明）
- リザルト報酬ダイアログスキップ（報酬付与・セーブは維持）
- タイトルから通常選曲画面へ直行
- 高速ロード＆遷移短縮（GC重複・各種待機スキップ）
- 2人プレイ時 太鼓SEハードパン修正（中央定位）
- セーブ所持曲フィルタ解除（全曲表示）
- ネットワーク可用性チェックをオフライン扱いに強制（オンライン時も起動が止まらない／機内モード不要）

## 導入方法

1. **Atmosphere**: `atmosphere` フォルダを SD カードのルートへコピーします（Build ID 別 `.ips` 同梱、自動適用）。
2. **IPSwitch**: `switch` フォルダをコピーし、該当バージョンの `v<バージョン>-<地域>-shimix.pchtxt` で `@enabled` / `@disabled` を切り替えて `.ips` を生成します。※ タイトルからの直行先はどちらか一方のみ有効にしてください。

## 関連ツール

- [tja-to-switch-converter](https://github.com/shimi0403/tja-to-switch-converter) — TJA譜面をDLCとしてSwitchのキャッシュデータ（SDCache）に変換するツール。自作譜面をSwitch版で遊べるようにします。
