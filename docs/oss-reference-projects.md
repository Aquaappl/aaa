# KAGURA OSS reference projects

KAGURA で再利用する OSS の一覧と、それぞれの使いどころ・使わないところ・ライセンス上の注意。

最終更新: 2026-11-09

## 方針

- SpringBoard の置き換えは後回しにする
- まず apt / dpkg / Sileo / FS の安定化に集中する
- 自前で全部作らず、役割ごとに OSS を組み合わせる
- upstream は pin し、パッチは最小限にする
- 公開ミラーにはソース取得スクリプトとパッチを置く

## 一覧

| プロジェクト | 役割 | ライセンス | KAGURA での使い方 |
| --- | --- | --- | --- |
| [LiveContainer](https://github.com/LiveContainer/LiveContainer) | iOS ゲストアプリのホスト | AGPL-3.0 | 既存のゲストアプリ・コンテナ・tweak 注入 |
| [LiveSimBooter](https://github.com/khanhduytran0/LiveSimBooter) | iOS Simulator runtime ホスト / プロセス基盤 | MIT + Apple APSL 2.0 | **プロセス層だけ**借りる。SpringBoard と runtime は使わない |
| [LinuxRunner](https://github.com/mxhm11cr/LinuxRunner) | ARM64 Linux ユーザーランド | GPL-3.0 | Linux バイナリ用の別サブシステム。apt/dpkg の第一候補ではない |
| [iSH](https://github.com/ish-app/ish) | x86 Linux エミュレータ | GPL-3.0 | LinuxRunner の系譜・参考。ARM64 の本体には使わない |
| [Procursus](https://github.com/ProcursusTeam/Procursus) | rootless bootstrap / apt / dpkg ビルド | 各パッケージに従う | apt 2.9.4 / dpkg 1.22.6 のソース・パッチ・bootstrap |
| [Sileo](https://github.com/Sileo/Sileo) | パッケージマネージャ UI | GPL-3.0 | UI として維持。パッチは最小限 |
| [litehook](https://github.com/ProcursusTeam/litehook) | シンボル rebind | MIT | 既存の FS / exec フック |
| [minish](https://github.com/ish-app/ish/tree/master) | 小型 shell | 要確認 | 既存。maintainer script 用は dash 優先 |
| [LiveProcess](https://github.com/LiveContainer/LiveContainer) | appex ベースの別プロセス | AGPL-3.0 | KAGURA の LiveProcess の土台 |

## LiveContainer

- URL: https://github.com/LiveContainer/LiveContainer
- ライセンス: AGPL-3.0
- KAGURA では既にゲストアプリのホストとして使用
- 再利用するもの
  - ゲストアプリのコンテナ
  - app data / keychain / URL scheme
  - tweak 注入
  - LiveProcess の基本
- 注意
  - パッケージ管理プロセスとは分離する
  - SpringBoard ホストと guest ホストを混ぜすぎない

## LiveSimBooter

- URL: https://github.com/khanhduytran0/LiveSimBooter
- ライセンス: MIT(オリジナル部分)+ Apple APSL 2.0(Apple 由来部分)
- 一言: iOS Simulator runtime を jailbreak なしで起動する実験的ホスト
- KAGURA で使うもの
  - `ProcessSupport`
    - `SpawnPlan` / `SpawnTransport`
    - spawn attributes / file actions
    - child status
  - `Guest/libLiveSimSpawn`
    - `SpawnShim`
    - `ChildWait`
    - `FakePTY`
    - `ProcessSession`
    - `ProcessIdentity`
    - `LaunchdCompatibility`
    - `LaunchdIdentity`
    - `ForkHook` / fork checkpoint
    - **`ProcursusMaintscript`**
  - `Tools/procursus`
    - `apt-worker-spawn.patch`
    - `apt-gpgv-spawn.patch`
    - `apt-ios.h`
    - `apt-libcxx.patch`
  - `LiveProcess` の plan / handoff の設計
- KAGURA で使わないもの
  - Simulator runtime
  - stock SpringBoard
  - `dyld_sim` / shared cache の再構築
  - Metal / IOSurface
  - App Group 前提のストレージ
- 注意
  - 26.0 build 23A343 固定。iOS 27 向けにはプロセス層だけを移植する
  - App Group ではなく KAGURA の security-scoped bookmark に置き換える
  - Apple APSL 2.0 部分と AGPL-3.0 の組み合わせは要法務確認
  - 一般 fork は限定的。apt/dpkg は posix_spawn / execve 中心なので影響は小さい
- 期待する効果
  - apt/dpkg をホストプロセスから出せる
  - maintainer script を書き換えずに実行できる
  - gpgv の 16 スロット、cipaction、libapt のグローバル状態を捨てられる

## LinuxRunner

- URL: https://github.com/mxhm11cr/LinuxRunner
- ライセンス: GPL-3.0
- 一言: iSH 由来の ARM64 Linux ユーザーランド。interpreter + optional JIT + Linux 互換層
- KAGURA で使う場合
  - Linux バイナリ用の `LinuxService`
  - Debian / Alpine の rootfs
  - Linux の apt / dpkg / apk
  - real fork / exec / wait / signal / PTY
- KAGURA で使わない場合
  - まず apt/dpkg の Darwin 側安定化を優先
  - SpringBoard とは切り離す
- 注意
  - interpreter は遅い。JIT は entitlements 依存
  - GPL-3.0 と AGPL-3.0 の組み合わせは可能だが、配布条件と notices が必要
  - `LICENSE.IOS` の追加条項を確認
- 位置づけ
  - KAGURA の Linux バイナリ機能
  - Darwin 側 apt/dpkg の代替ではない

## iSH

- URL: https://github.com/ish-app/ish
- ライセンス: GPL-3.0
- 一言: x86 Linux エミュレータ + Linux ABI 互換層
- 使い方
  - LinuxRunner の設計・互換層の参考
  - ARM64 の実行系としては使わない
- 理由
  - ARM64 Linux を動かすなら LinuxRunner の方が近い

## Procursus

- URL: https://github.com/ProcursusTeam/Procursus
- 用途
  - apt 2.9.4 のソースとパッチ
  - dpkg 1.22.6 のソースとパッチ
  - rootless bootstrap
- KAGURA での使い方
  - `Tools/pkg/fetch-sources.sh` で pin して取得
  - `patches/apt`, `patches/dpkg` に KAGURA 差分を置く
  - 既存の `Resources/APTPayload` / `Resources/SileoPayload` を再ビルド
- 注意
  - apt / dpkg / Sileo のライセンスは GPL 系
  - ソース取得スクリプト + パッチ方式にする

## Sileo

- URL: https://github.com/Sileo/Sileo
- バージョン: 2.5.1
- 使い方
  - UI として維持
  - 既存の refresh / index 保持パッチを維持
  - apt/dpkg の実行だけ PackageProcess にルーティング
- 注意
  - パッチは最小限
  - upstream の commit を pin
  - diagnostics はデバッグ限定

## 構成案

```
KAGURA host
  ├── SpringBoard / SpringBoardHome / CoverSheet (現行 in-process)
  ├── ゲストアプリ (LiveContainer / LiveProcess)
  └── PackageProcess (LiveSimBooter のプロセス層)
        ├── apt / dpkg / gpgv
        ├── maintainer scripts
        ├── fake PTY
        └── 物理 root: Documents/bindfs/var/jb

Optional:
  LinuxService (LinuxRunner)
        └── Linux ARM64 userland / apt / dpkg / CLI
```

## 優先順位

1. LiveSimBooter のプロセス層を `KAGURAPkgProcess` として移植
2. apt/dpkg を別プロセスで動かす
3. maintainer script を書き換えない方式にする
4. Sileo の APTWrapper を PackageProcess に接続
5. 物理 root で FS を整理
6. 中断復旧・診断・テスト
7. LinuxRunner は別機能として後回し
8. SpringBoard の置き換えは最後

## ライセンス整理

- KAGURA: AGPL-3.0-only
- LiveContainer: AGPL-3.0 → 互換
- LinuxRunner: GPL-3.0 → AGPL-3.0 と組み合わせ可能。配布条件に注意
- LiveSimBooter: MIT + Apple APSL 2.0
  - MIT 部分は互換
  - **APSL 2.0 は GPL 系と非互換の可能性がある**
  - MIT 部分だけを使う、APSL 部分を分離する、法務確認する
- Procursus / apt / dpkg / Sileo: GPL 系。ソース提供義務に注意

## 未決事項

- LiveSimBooter の MIT / APSL の切り分け
- PackageProcess を新規 appex にするか、既存 LiveProcess を拡張するか
- App Group を使わず security-scoped bookmark で運用できるか
- apt/dpkg を Darwin プロセスで動かすか、Linux ゲストに移すか
- Sileo の APTWrapper をどこで乗っ取るか
- iOS 27 で LiveSimBooter のプロセス層がどこまで動くか
- LinuxRunner を入れる場合の GPL / notices の整理


### Free account での App Group

`amzon 0021`(team `ZV6WP7HMLZ`)の無料アカウントでは、ホスト App ID
`ZV6WP7HMLZ.jp.amania.kagura` の profile には App Group が自動作成されました。
しかし `jp.amania.kagura.LiveProcess` の profile には入っていません。

- ホスト: そのまま動く
- LiveProcess: Xcode の Signing & Capabilities で App Groups を追加し、
  `group.jp.amania.kagura` を有効化して profile を再生成する
- 無料アカウントは App ID が 7 日で 10 個まで。新しい App ID を作らず、
  既存の `jp.amania.kagura.LiveProcess` を編集する

ホストの `KAGURA_BUNDLE_IDENTIFIER` は xcodebuild で上書きできます:

```sh
KAGURA_BUNDLE_IDENTIFIER=jp.amania.kagura.ZV6WP7HMLZ
```
