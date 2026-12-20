# CLAUDE.md — Escapist

Escapist は、**脱獄していない iPhone のアプリの中で**、roothide のユーザーランド（OwnGoal Stripe の bootstrap）と
ホーム画面（SpringBoard）を動かすアプリ。作者は Aquaappl、ライセンスは AGPL-3.0。iOS 本体には手を付けない。

作業の前に全部読むこと。実装を変えたら、このファイルも一緒に直す（経緯やビルド番号は書かず、今の仕組みと、知らないと
間違える点だけを書く）。

---

## 1. ゴール

1. Escapist を開くとホーム画面が出る（アイコン・フォルダ・App ライブラリ・ウィジェット・壁紙・ステータスバー）。
   **見た目とデータは iOS 純正のもの**。
2. NewTerm・Sileo・Zebra などの roothide アプリと、サイドロードしたアプリ（復号済み .ipa / .tipa）を起動できる。
   パッケージマネージャで入れた deb はそのまま使える（署名は自動）。
3. tweak（ellekit）が Escapist の中のプロセスに効く（SpringBoard 向けも）。
4. デーモンや特別な権限が要るもの（Irisin・Fila など）も動く。

対象外: ロック画面・コントロールセンター・設定アプリ（設定は Escapist のローダー）。
対象端末: iPhone 13 mini（A15 / RAM 4GB）/ iOS 27。画面サイズを決め打ちしない。

## 2. 決まり（変えるときはユーザーに確認）

| 項目 | 決定 |
|---|---|
| iOS 本体 | 一切手を付けない。アプリの外（iOS の SpringBoard・launchd・LaunchServices・chronod など）を読んだり変えたりしない。例外: ステータスバーの中身は UIKit が全アプリに配る値（UIStatusBarServer）を使う |
| 実行方式 | **JIT なし**。ゲストの Mach-O はユーザーの証明書で ZSign 署名してから動かす |
| 配布 | `.ipa` を SideStore / AltStore でサイドロード。entitlement は証明書が許す範囲だけ |
| 中身 | bootstrap・deb は実行時に配布元からダウンロード。bootstrap・deb・Apple のファームウェアや署名物はリポにも CI にも入れない |
| bootstrap | 手を加えない。直すのは Escapist の側 |
| 他のコード | LiveContainer（AGPL-3.0）と Dopamine の UI（MIT、ローダー）は vendoring してよい。それ以外は持ち込まない（考え方の参考はよい） |
| 見た目 | iOS 純正（SpringBoardHome・アプリ自身のアセットなど）。自前の色計算や見た目だけ似せた偽物は作らない。例外（ユーザーの指示）: アプリスイッチャー・壁紙の Move and Scale |
| 方針 | 自前のものより、端末の共有キャッシュにある純正のコードを使う（§5） |
| 公開 | ソースは public の `Aquaappl/aaa` の `slop` ブランチ、成果物はそのリリース。第三者のものは `README.md` の表と各 `VENDOR.md`。秘密（トークン・証明書・個人情報）・Apple や他人の配布物はリポにも履歴にも入れない。例外: アプリのアイコン（Apple Design Resources のテンプレートから丸を 1 つ消したもの。ユーザーが用意した。円は残し、描き直さない） |

## 3. 仕組み

```
Escapist.app（ホスト）
├─ カーネル（Sources/Escapist/Kernel）… 仮想プロセス表・launchd・署名・TTY・アプリ一覧
├─ シェル UI（Sources/Escapist/UI）… ゲストのシーン、ナビゲーションバー、スイッチャー、ローダー
└─ PlugIns/LiveProcess.appex … ゲストランタイム。ゲスト 1 つ = 拡張プロセス 1 つ
     └─ jbroot のプログラム、サイドロードしたアプリ、自前の SpringBoard（com.apple.springboard）、ウィジェットのホスト
```

- ホストとゲストは生の Mach RPC（`EKRPC`: OOL plist + OOL ports）でつながる。ゲストは起動時にカーネルへチェックインし、
  fd・環境変数・cwd・仮想 pid を受け取る。
- iOS から見ればゲストは全部「Escapist の拡張」。fork・exec・wait・シグナル・uid・launchd・Mach サービスはカーネルが
  仮想で持ち、ゲスト側のフック（共有キャッシュ外のイメージの GOT 書き換え）がそこへ通す。

### ソース

| 場所 | 中身 |
|---|---|
| `Sources/Shared` | `EKProtocol.h`（ホスト↔ゲストの取り決め・Darwin 通知名・`EK_NAV_BAR_HEIGHT`=52）、`EKRPC`、`EKMeta`（仮想の所有者・set-id。xattr `org.aquaappl.escapist.meta`。jbroot は既定 root:wheel、var/mobile は 501）、`EKRootlessIndex` |
| `Sources/Escapist/Kernel` | `EKKernel`（仮想 pid・親子・pgid/sid・資格情報・wait・シグナル・exec は同じ pid で新しい拡張プロセス）、`EKLaunchd`、`EKBuiltins`（launchctl・uicache・sbreload・ldrestart・killall・reboot）、`EKTTY`、`EKApps`、`EKSigner`/`EKZSign`、`EKPaths`、`EKNowPlaying` |
| `Sources/Escapist/Install` | `EKInstaller`、`EKTar`（zstd+tar を流しながら展開） |
| `Sources/Escapist/UI` | `EKShellViewController`、`EKSceneViewController`、`EKSwitcherView`、`EKWallpaperEditorViewController`、`Loader/`（Dopamine の UI の器と、Dopamine の裏方の代わり）、`EKLogViewController`・`EKDiagnostics` |
| `Sources/LiveProcess` | ゲストランタイム: `main.m`、`EKRebind`、`EKProc`、`EKFork`、`EKSpawn`、`EKFiles`、`EKDyldMap.c`、`EKServices`、`EKTweaks`、`EKCrash`、`EKAppSupport`、`EKRootless`・`EKRootlessDebs`、`EKTask`、`EKBadge`、`EKRespring`、`EKKeychain`、`EKNowPlaying` |
| `Sources/RootHideInit` | jbroot の `usr/lib/roothideinit.dylib` の自作版 |
| `Sources/SpringBoard` | 自前の SpringBoard（§4.4）。ビルドで `SpringBoard.tar` にしてアプリに同梱し、インストールの最後に入れる |
| `Sources/SpringBoardStubs` | プライベートフレームワークをリンクするための手書き .tbd |
| `Sources/WidgetHost`・`Sources/WidgetCommon`・`Sources/SpringBoard/Widgets` | ウィジェット（§4.5） |
| `third_party` | `dopamine`（MIT）、`livecontainer`（AGPL-3.0。LiveContainer の一部・ZSign・litehook）、`zstd`、`OpenSSL.xcframework`。変更は各 `VENDOR.md` |
| `scripts` | `check.sh`（文法チェック）、`build.sh`（CI のビルド） |

### データの置き場所（アプリのデータコンテナの中）
- jbroot: `Library/Escapist/.jbroot-<16桁の16進>`。rootfs（jbroot の外の `/var/mobile`・`/tmp` など）: `EKPaths.rootfs`。
- App Group: `rootfs/var/mobile/Containers/Shared/AppGroup/<group>`。自前の SpringBoard.app: `rootfs/System/Library/CoreServices/SpringBoard.app`。
- アップデートでデータコンテナの UUID（＝絶対パス）が変わる。記録は `Library/Escapist/` からの相対で持つ。パッケージが実パスで
  作ったリンクは、起動時にカーネルが今のコンテナへ付け替える（`repairMovedContainerLinks`）。

## 4. 実装の要点

### 4.1 インストール（ローダーの主ボタン）
1. OwnGoal Stripe の `bootstrap-iphoneos-arm64e.tar.zst`（`https://stripe.owngoal.dev/`）をダウンロード。
2. zstd+tar を流しながら jbroot に展開し、所有者を `EKMeta` に記録（終わりの印が無い tar は失敗）。
3. `usr/lib/roothideinit.dylib` を自作版に差し替え、中の Mach-O を全部署名。
4. `prep_bootstrap.sh`（`RELAXIN_DEFAULT_PASSWORD=alpine`）、apt のソースを書いて `apt-get update`。
5. Zebra・Sileo・libkrw0-dummy・ellekit・preferenceloader を 1 回の `dpkg -i` で入れる。roothide 用の Zebra・Sileo は
   roothide Bootstrap の repo からコミット固定で取る。ellekit・preferenceloader は `apt.owngoal.dev` の Packages から URL を
   引いてホストが取る（Filename が GitHub の絶対 URL で、apt に任せると 404）。
6. 同梱の SpringBoard を入れる（Info.plist の識別子・実行ファイルと Mach-O を確かめ、別のフォルダに展開してから入れ替える）。

**.deb / .ipa / .tipa の取り込み**（ローダーのトップのメニュー）:
- .deb は `apt-get install -y --allow-downgrades --reinstall /var/cache/escapist/<名前>.deb`（root）。前に `dpkg --configure -a`。
  依存が手に入らないと apt が言うときは止めて名前を出す（`EKMissingDependencies`）。それ以外で apt が断るときだけ `dpkg -i` +
  `apt-get install -f`。jbroot 全体をその場で署名し、`usr/lib/TweakInject` が変わったら SpringBoard を再起動する。
- .ipa / .tipa は一時フォルダへ展開して確かめてから、同じボリュームでフォルダを入れ替えて更新する。Payload の .app は 1 つだけ。
  ホーム・ローダーの識別子、同名で識別子が違うものは断る。zip は libarchive の ARCHIVE_WARN で止めない（名前は `…_utf8`）。
  中のリンクが外を指さないかは名前だけで調べる（`EKLinkStaysInside`。実パスで比べると `/private` の有無で正しいリンクを断る）。

### 4.2 プロセス・署名・コード
- アプリ別の tweak 設定はホストの `EKExcludedTweaks`。Bundle ID ごとに除外する dylib 名を保存し、`*` は全除外。
  全体の無効化・`_SafeMode=1`・`DISABLE_TWEAKS=1` が優先。check-in で該当分だけを渡す。
  個別除外があるときは自動注入に任せず、既存の Filter に合うものから除外分を引いて読み込む。反映は次回起動時。
- **署名**: 毎回ファイルの**新しいコピー**に書いてから置き換える（実行済みの vnode に書くと CODESIGNING で落ちる）。記録（sigdb）は
  `Library/Escapist/` からのパスがキー。元の entitlements は sigdb と xattr `org.aquaappl.escapist.entitlements` に保存（xattr 優先）。
  `EKMeta` の xattr は ZSign で消えるので、署名の前に読んで後で戻す（消えると setuid が消える）。roothide の依存探し用に、Mach-O の
  ディレクトリに `.jbroot` リンクを作る。署名の前に重複した LC_RPATH を外す（iOS 18 以降の dyld は新しい SDK のプログラムで断る）。
  ゲストが未署名の dylib を dlopen しようとしたら `EKFiles` がその場で署名させる。`prepareExecutable:`・`prepareLibrary:` は
  spawn・dlopen のたびに呼ばれるので autorelease pool を持つ。記録の保存は 1 本の直列キュー。
- **コードの mmap**（`EKDyldMap.c`）: 拡張のコンテナの外は PROT_EXEC で mmap できない。dyld の mmap にハードウェアブレークポイントを
  掛け、失敗したら拡張の `tmp/ek-exec` に APFS clone して署名を登録し、clone から map する。古い clone はカーネルの起動ごとに消す。
- **fork**（`EKFork`）: 同じプロセスの中で子として走らせ、終わったら巻き戻す（メモリの COW スナップショット、fd・シグナル・cwd、
  パイプはスプール）。exec された子は同じ pid の新しい拡張プロセス。exec しない子が空のパイプの read で待ちそうになったら子を
  後回しにして親を先に進め、親が wait・空のパイプの read・exit に来たら子を戻して最後まで走らせる（dpkg-deb -b のため）。後回しの間、
  子が待つパイプはリレーのスレッドがメモリに溜める。ポンプがまだ書いているパイプでは後回しにしない。親がパイプへの write で
  詰まる場合はまだ止まる。
  Mach の受信権はメモリと一緒には戻らない。チェックイン用 XPC は fd とカーネルのポートを受け取ってから明示的に
  cancel し、ゲスト開始前に無効化通知を最大 1 秒待つ。fork 中に増えた受信権には libdispatch のものもあり、一律に破棄しない。
- **セットアップ中のシェル**: sh・dash・bash がシグナルで終わったら、親子関係を外す前に最初の異常を祖先に伝える。
  prep が 0 を返しても、該当するコマンドの出力に `[shell failure: …]` があれば Installed with problems にする。
- **root**: Sileo・Zebra は apt/dpkg を `posix_spawnattr_set_persona_uid_np(0)` で起動する。呼び出し元が root か、元の entitlements に
  `com.apple.private.persona-mgmt` があれば子を uid/gid 0 にする。実ファイルは全部アプリのものなので所有者のビットしか効かない →
  実効 uid が root の open・mkdir・unlink・rename などが EACCES なら、親（と本人）に要るビットをその間だけ足してやり直す（`ek_unlock`）。
- **launchd**: jbroot の LaunchDaemons、オンデマンド起動、KeepAlive。userspace 再起動は RunAtLoad・KeepAlive・問い合わせ中のものを
  起動し直す。古いプロセスの終了を待ってサービス名を片付けてから次を起動する。
- **tweak**: ellekit の injector は、TweakInject のどれかのフィルタがそのプロセスに合うときだけ読み込む。injector が読まなかった
  合う tweak は Escapist が同じ規則で dlopen。MSHookFunction は GOT 書き換えで代替（共有キャッシュの中の呼び出しは変えられない）。

### 4.3 互換
- 長押しのクイックアクションは Info.plist とゲストが設定した shortcutItems を合わせて最大 4 件。
  動的項目はゲストの Library/Caches に保存。システムのアイコンには登録しない。選択時に型を照合し、
  URL と共通の受け渡しファイルから前面の scene またはアプリの delegate に渡す。userInfo は plist 互換のみ。
- jbroot のプログラムの環境は roothide の名前空間（PATH=/usr/bin…, HOME=/var/root, TMPDIR=/tmp）。libroothide は絶対パスに JBROOT を
  足す（`/rootfs/X` だけは実パス）ので、実パスを PATH に入れない。cwd だけは実パス。シバンはカーネルが解釈する。
- **argv**: `_NSGetArgv` と `-[NSProcessInfo setArguments:]`。iOS 27 ではそれでも拡張の引数が返るので `-arguments` を差し替え、
  NSUserDefaults の引数ドメイン（`-key value`）もゲストの argv から作り直す（plutil が使う）。
- **シーン以前のアプリ**（Sileo・Zebra）: `_wantsApplicationBehaviorAsExtension`=YES、窓は表示時にシーンへ付ける（`EKAppSupport`）。
- **アプリの SDK**: dyld は拡張の SDK を報告するので、アプリの LC_BUILD_VERSION の値を返す。
- **URL でアプリを開く**: データコンテナの `Library/Caches/org.aquaappl.escapist.openurl.plist` + Darwin 通知 `EK_NOTE_OPEN_URL`。
- **Patcher で変換した rootless**: コードの `/var/jb` は残る。印のあるイメージの定数 NSString（`__cfstring`）の `/var/jb` を jbroot に
  付け替え、GOT で見える C の呼び出しは `EKFiles` が読み替える（`EKRootless.c`）。共有キャッシュへ直接渡る C 文字列は直せない。
  jbroot に libroot.dylib が無いとき、その dlopen に Escapist の libroot が答える（接頭辞は実際の jbroot）。
- **rootless パッケージ**（ローダーの設定のスイッチ、既定はオフ。印 `/var/lib/escapist/rootless-mode`）: apt・Sileo が置いた索引のうち、
  roothide 版（同じ索引の iphoneos-arm64e か all）の無い rootless の項目を arm64e として載せ直し、Pre-Depends に rootless-compat と
  Patcher を足す（印 `X-Escapist-Rootless`）。dpkg の前と、アプリが dpkg-deb で .deb を調べるとき、その場で Patcher の
  `patch.sh … AutoPatches` で変換する（Architecture は stdout だけから読む。作業フォルダは先に作る。`EK_ROOTLESS_CONVERTING=1` で二重にしない）。
  Sileo・Zebra は起動時に索引を読むので、切り替えたらアプリの再起動が要る。
- **tweak の設定の共有**: LiveContainer の NSUserDefaults のフックのうち、アプリ自身と `group.*` 以外のドメインは共有の
  `rootfs/var/mobile` に置く（`lcSharedPreferencesHome`）。
- **NSTask**: 中の posix_spawn は共有キャッシュの中なので、launch などを差し替えて Escapist の spawn で起動（`EKTask.m`）。
- **respring**: `-[FBSSystemService sendActions:withResult:]` の Relaunch を `sbreload` にする（`EKRespring.m`）。respring はアプリも終わらせる。
- **バッジ**: `setApplicationIconBadgeNumber:` などをカーネル経由で SpringBoard へ（`EKBadge.m`）。
- **バックグラウンド再生**: ゲストが now playing で再生中で Escapist がバックグラウンドの間、Escapist が無音の audio session を鳴らす。
- **キーチェーン**: アプリが名指ししたアクセスグループで -34018 なら、グループを外してやり直す（`EKKeychain.m`）。
- **コード署名の要件**: 相手がゲストなら満たしたことにする（entitlement の要件だけは保存した元の entitlements で判定、`EKServices`）。
- iOS 本物の `com.apple.springboard*`・`com.apple.chrono*` のサービスは引かない（`EKServices` で拒否）。
- プライバシーの説明文（NS*UsageDescription）は拡張とアプリ本体の両方の Info.plist に要る（無いと TCC で abort）。

### 4.4 ホーム画面（`Sources/SpringBoard`）
- 左端に SpringBoardHome の `SBHTodayViewController` を設定し、Today.plist をホームの配置と分ける。
  Today の delegate は回転状態を答える SBIconController。SBHIconManager はアイコンの供給を担当する。
  ページ編集を閉じたら icon manager の delegate から配置を保存する。下スワイプは UISearchController で
  ゲストのアプリ名・Bundle ID を検索し、端末の Spotlight インデックスは参照しない。
- アイコンは宣言された画像と PNG の倍率違いの実ピクセルを比較する。テーマが優先。描画倍率は画面倍率以上。
  クリア用の分離入力は最大 512px。Solarium の画像が取れなければ同じクラスの前景抽出を試す。
  両方失敗した小画像は標準レンジの 256px に変換し一度だけ再試行する。テーマ以外でダーク画像の解像度が通常版より低ければ通常版を使う。
- マスク済み画像の角は IconServices の `ISShapeCompositorResource` の連続角マスクを使う。
  取得できない場合は指定半径でクリップする。元画像とテーマの選択はゲスト側に残す。
- ゲストの `PBUIStaticWallpaperView` に Escapist の画像だけを渡す。ファイル URL と cacheGroup は nil。
  端末の壁紙管理サービスは使わない。視差とぼかし画像は PaperBoardUI に依頼し、取得できないときは
  UIKit の画像ビュー・視差・ぼかしで表示する。切替のクロスフェードは UIKit。被写体の深度分離はしない。
- ホームへ戻るときだけ `SBScaleIconZoomAnimator` にゲストのモデル、現在のリスト、Dock、実際のアイコンを渡す。
  `EKHomeZoom` はコンテナを仲介する。prepare 後の完了・中断・タイムアウトで cleanup し、前の完了で次の
  アニメーションを消さない。ズームと壁紙、初回マスク取得はそれぞれ連続中断を検出して停止する。
- 中身は **iOS の SpringBoardHome**（SBHIconManager・フォルダ・App ライブラリ・編集）をそのまま動かす。自前なのは SpringBoard.framework
  側の役だけで、名前も iOS と同じ（`SpringBoard`・`SBApplicationController`/`SBApplication`・`SBApplicationIcon`・`SBIconController`・
  `SBHomeScreenViewController`）。SpringBoardHome の読み込みは LC の `bypass_os_variant_has_internal_content` で包む（SpringBoardUI の +load 対策）。
- tweak が呼ぶ iOS の SpringBoard にしか無い `-[SpringBoard …]` は、よく呼ばれるものを実装し、それ以外は `forwardInvocation:` で 0/nil。
  実装していない SpringBoardHome の delegate メッセージも 0/nil（`EKSBAnswering`）。
- 配置は `~/Library/SpringBoard/IconState.plist`。アイコンはアプリ自身の画像（ダークのアセットがあればそれ）。システムのアイコンエージェントに
  ゲストの ID を渡すと空白になる。LumenBoard の `var/mobile/Library/LumenBoard/IconMap.plist` にあればその画像。
- アプリのアセットカタログは UIKit が例外（`Need an imageRef`。平らな画像の無い Icon Composer のアイコンなど）を出すことがある。
  アイコンを読む所（SpringBoard の `SBLoadImageForTraits`、ホストの `EKAppIcon`、`WGGallery`）は全部 `@try` で受け、一度失敗した名前は
  聞き直さない（受けないと、そのアプリ 1 つで SpringBoard が起動のたびに落ち、ホストなら Escapist ごと落ちる）。
- 編集 › カスタマイズは SpringBoardHome のアクションをそのまま使う。選択画面に返す PosterUIFoundation の
  `PUIStylePickerHomeScreenConfiguration` と描画用の `SBHIconImageStyleConfiguration` は別々に保存する。
  後者を選択画面に渡すと layoutInsets がなく落ちる。選択画面のメソッドがない場合のみ UIKit の簡易メニューを使う。
  クリア・色合い調整ではアプリ自身の画像を同一プロセスの `ISIconSegmentation` で分離し、透明部分を塗らずに
  `SBIconView` にスタイルを渡す。ガラスと色は SpringBoardHome が担当。分離できない場合、白い外周で十分なコントラストのある不透明画像だけ Core Image の CIColorInvert と CIMaskToAlpha でマスク化し、それ以外は元画像を残す。
  ウィジェットも同じ設定を優先。大きいアイコンは
  `setListLayoutProviderLayoutOptions:` に `0x18`（0x08 と 0x10 の両方。名前を消すのは 0x10）。
- App ライブラリ: `SBHLibraryCategoryMapProvider` の source を自前にし（`EKSBLibraryCategorySource`）、`LSApplicationCategoryType`、
  無ければ App Store の lookup（`itunes.apple.com/lookup?bundleId=`、`AppStoreCategories.plist` に覚える）で分類する。App ライブラリで
  落ちたら次回は外す。
- レイアウト（`SBHomeLayout.m`）: ホーム画面は画面全体で、ナビゲーションバーが下端に重なる。ドックの高さと inset を増やし、ページの
  上下の inset を同じだけ減らす（行の間隔を iOS のままにするため）。
- 編集モードの ×: ウィジェットは「Remove Widget?」、アプリは Delete App / Remove from Home Screen。Delete App は取り込んだ .ipa だけ
  カーネルが消し、パッケージのアプリは Sileo・Zebra で消すよう出す。
- 壁紙: 編集モードのボタンとローダーから、写真ピッカー → Move and Scale（`EKWallpaperEditorViewController`、aspect fill から 4 倍、
  画面に見えている部分を画面の解像度で）→ `rootfs/var/mobile/Library/SpringBoard/Wallpaper.jpg` → `EK_NOTE_WALLPAPER`。iOS の壁紙
  エディタ（PhotosPosterUI）は PosterBoard の編集シーンと Photos の entitlement が要るので使えない。
- ステータスバー（`SBStatusBar.m`）: SpringBoard が UIKit の `UIStatusBar_Modern` を作り（tweak がフックするクラス）、layer を remote の
  CAContext に入れて context id を `EK_OP_SHELL` の `statusbar-context` で渡す。シェルが CALayerHost で全部の上に出し、iOS のバーを隠す。
  `forceUpdateData:` で時刻が来なければ `UIStatusBarServer` の `getStatusBarData` を読む。構造体ポインタは型の合う
  UIKit の受信メソッドか変換メソッドにその場で渡す。ゲストで時刻が来なければ `EK_OP_SHELL` の `statusbar-data` で
  ホストの UIKit にも聞く。プロセス間は `_UIStatusBarData` の secure coding だけで、ポインタは渡さない。
  currentData が存在しても時刻が空の場合がある。currentAggregatedData と timeEntry・shortTimeEntry も調べ、
  UIKit の時刻アイテムが表示中の文字も確認する。ホストはシーンのローカルバーを保持し、更新を待つ。
  データ適用だけではホスト経路に固定しない。時刻が入るまで context を渡さず、10 秒で諦めて iOS のバーを残す。UIKit の変換で時刻が空なら型が一致する場合のみ同じサーバーのキャッシュを独立したコピーに補う。初期化が連続2回中断されたら1回休む。
  色と高さは `EK_NOTE_STATUSBAR` の state。

### 4.5 ウィジェット
- 各アプリの WidgetKit 拡張を**別プロセス**（`EscapistWidgetHost`、`SpringBoard.app/WidgetHost/`）で dlopen し、アプリ自身の SwiftUI で
  描いて CAContext に出す。SpringBoard は拡張ごとに posix_spawn し、パイプで JSON をやり取りし、CALayerHost で表示する。
- タップ: アクセシビリティのボタン／リンク → 無ければ合成タッチ（UITouch + IOHIDEvent）。Link の URL は openURL を差し替えて SpringBoard へ。
- 追加画面は純正の `SBHAddWidgetSheetViewController`。一覧のメソッドをフックし、Escapist のアプリのウィジェットごとに
  `CHSWidgetDescriptor`（family のマスクは 1<<family）を作って `SBHApplicationWidgetCollection` にする。元の一覧（chronod・
  SpringBoardHome 自身のもの・「提案」）は使わない（開くと落ちる）。色は拡張のバンドルから読む（LaunchServices に聞くと URL が nil で落ちる）。
  開く前に一覧を出していないホストを起動して待つ（最大 3 秒）。追加・ドロップの後に IconState を保存。
- スタックの編集は純正のカード（`presentStackConfigurationCard`）。出なければ自前のシート。Edit Widget は自前（`WGWidgetEditor`。
  純正は chronod の設定 UI を使う）。
- Intents 拡張はウィジェットのホストに読み込んで既定値・選択肢を聞く。クラスを多く共有する拡張には聞かない（静的リンクした型がぶつかる）。
- App Group は rootfs の AppGroup、ログは `rootfs/var/mobile/Library/Caches/Widgets/`。

### 4.6 シェルとローダー
- 下端から上にスワイプでホーム、途中で約 0.22 秒止めるとスイッチャー。ローダーの「ホームとアプリ別設定」で
  ボタンを隠せる。ローダーとホーム未起動時は残す。Dock の余白は Respring 時に読み直す。
  起動時はホームのアイコンを拡大しない。同じアプリの起動要求は署名・起動中にまとめる。
  ホスト側のシーン接続とゲスト側の初回ウィンドウ表示通知（first-window）を待つ。12 秒で打ち切り、
  未準備なら元の画面を維持する。ホーム・戻る・別アプリ・スイッチャーへの操作で表示待ちを取り消す。
  閉じるときだけ Bundle ID ごとの通知でゲストのアイコンを動かす。アプリシーンはホストが
  アイコン矩形を基準に UIKit で拡縮する。矩形がない場合は中央で拡縮。「視差効果を減らす」では拡縮しない。
- 下に 52pt のナビゲーションバー。アプリはバーの上で終わる。◀ は前面アプリに `EK_NOTE_BACK`（シート／アラートを閉じるか 1 画面戻る。
  0.4 秒答えが無ければホーム）、● ホーム、▢ スイッチャー。
- スイッチャーの SpringBoard.framework は別ゲストの `EscapistWidgetHost --deck-samples` だけで読み込む。
  Logs の調査と同じ os_variant 対応を使う。ホストと自前の SpringBoard には読み込まない。計算用ゲストでは
  EKServices のサービス検索・登録で実機側へ転送しない。SBFluidSwitcherViewController は起動しない。
  `SBDeckSwitcherModifier` にサイズと枚数を渡し、カード間を8分割して中心・倍率・タイトルの透明度を返す。
  ホストの EKNativeDeck は全件を検証し、サイズと枚数ごとにキャッシュしてスクロール中は補間する。
  スナップショット・表示・操作は EKSwitcherView。起動待ち・失敗・17枚以上は従来の配置を使う。
  旧 DeckStarting の印は参照しない。致命的シグナルが確認できた場合だけビルドと OS ごとに停止する。
  通常終了・SIGKILL・SIGTERM・タイムアウト・終了理由不明では停止しない。更新後は再試行する。
- ローダー（ホーム画面の Escapist アイコン）は Dopamine の UI そのもの。トップのメニュー: 設定 / ホームとアプリ別設定 / SpringBoard を再起動 / Userspace を
  再起動 / .deb / .ipa / .tipa をインストール / クレジット。下のボタンは「証明書を取り込む」→「インストール」→「インストール済み」。
  段階の見出しは `DOJailbreaker.m` の `EKInstallPhaseFor` が EKInstaller の行の先頭で決める（文言を変えたらここも直す）。Dopamine の
  裏方は `Sources/Escapist/UI/Loader` の同名の代わりが答える。Dopamine が exit・フェードする所は UI を作り直す。
- SpringBoard が続けて落ちたら自動の再起動を止めてローダーを出す。

### 4.7 ログ（ローダーの Logs）
- `home zoom open/close` はアニメーターの呼び出し結果、`icon mask` はマスク取得元、
  `wallpaper:` は描画クラスとぼかしの取得元、視差設定メソッドの有無。実際の見え方は実機で確かめる。
- 純正カスタマイズシートの表示中はホームの下端ボタンとジェスチャーを止める。開閉は SBHIconManager の通知で追う。
- ゲストの初期化中の印は回数と起動ごとの EK_SB_RUN を記録。同じ起動内の再読み込みは加算しない。exit(0) とホストが明示して送った SIGKILL・SIGTERM の終了時は一致する起動分だけ戻す。原因不明の切断も SIGKILL になるため、シグナル番号だけで印を消さない。別ゲストのデッキは §4.6 参照。
- `icon pixels` はアプリ・外観ごとに元絵、使用画像、ガラス分離の成否、描画先を記録。
  `Today:`、`pages:`、`quick actions:`、`launch`、`tweaks: per-app exclusions` で接続と適用対象を確認する。
- `Library/Escapist/Logs/`: `kernel.log`、`guest.log`（全ゲストの ek_log・os_log/NSLog/syslog の写し・クラッシュ）、`app-<id>.log`・`daemon-*.log`。
  ウィジェットは `rootfs/var/mobile/Library/Caches/Widgets/`。起動時に 4MB を超えたら最後の 512KB に縮める。
- Logs を開くと `EKDiagnostics` が全部を `diagnostics.txt` にまとめる: 先頭に problems、storage、パスは `$JB`・`$E`・`~` に置き換え、
  jbroot の中のチェック（`EK_LOG_QUIET=1`）、純正のフレームワークの読み込みの調べ（§5）。
- `switcher:` は計算ゲストの起動・終了・クラッシュシグナル・配置経路と見送り理由、`icon style:` は選択画面・画像分離・保存の結果を見る。
- WidgetHost は診断とホームの両方で stat して通常ファイルならゲストとして起動する。コンテナ内の X_OK は拒否されるので使わない。
  見つからないときはパス・errno・有無・mode を見る。
- `status bar:` は UIKit のメソッド、選んだ経路と中身、失敗時はホストの変換直後・シーン・ゲストの current/aggregate の text と各項目の有無を比較する。
- `fork: child … receive/set` は子の前後の受信権・ポート集合の数と、消失・追加した名前（16進、各先頭 8 件）。
  同じ種類の変化は初回だけ。負数は取得エラー。クラッシュの pid と照合する。拡張の終了理由が不明なら SIGKILL 扱いになる。
- SIGABRT・SIGTRAP・SIGILL では全イメージと dyld の `__crash_info`、dyld が止まった理由（`dyld_all_image_infos` の errorMessage など、
  `dyld error: …`）を出す（文字でない値は出さない）。SIGTRAP が dyld の mmap に掛けたブレークポイントなら、そう書く（ハンドラが受け損ねた）。
- カーネルは起動時に、残った .deb（apt・取り込み・rootless の変換）・Patcher の作業フォルダ・インストール済みなら Downloads を消す。
- ログを足すときは「1 回の確認で原因まで分かる」ように: 状態を 1 行で、繰り返す処理は 1 回だけ。

## 5. 方針: iOS 純正のコードを増やす
tiann/iDroid のような書き換えない iOS は iPhone では動かせない（seccomp に当たるものが無い、JIT なしでは共有キャッシュの中の呼び出しを
変えられない、別のバージョンの共有キャッシュは端末のものとぶつかる、描画と IOKit は本物の iOS が持つ）。そこで JIT なしのまま、
**端末自身の共有キャッシュにある純正のコード**（SpringBoard.framework・SpringBoardFoundation・FrontBoard など。署名も要らない）を、
自前のものの代わりにできるだけ使う。今動いているものを壊さないよう、一段ずつ実機で確かめる。
0. 調べる: Logs が純正のフレームワークを 1 つずつ別のプロセス（`EscapistWidgetHost --probe-framework`）で読み込み、結果を出す。
1. SpringBoard.framework 無しで使えるもの（SpringBoardFoundation の壁紙の view など）から置き換える。
2. SpringBoard.framework を自前の SpringBoard に読み込む。同じ名前の自前のクラスは、純正のクラスに合わせて作り直す。
3. 純正のスイッチャー（`SBFluidSwitcherViewController`）に置き換える。ゲスト内に限定できる純正検索を調べる。
4. 純正の `SBSystemAppMain` を動かし、それが頼る FrontBoard・BackBoard・RunningBoard のサービスに Escapist の launchd が答える。

## 6. 状態

**実機で動いている**: 純正フレームワーク 4 本の読み込み調査、インストール、Zebra・Sileo（root の dpkg）、.ipa のサイドロード（YouTube・Spotify など）、ホーム画面・フォルダ・
編集・カスタマイズ、ウィジェット（表示・タップ・純正の追加画面）、スイッチャーの自前カード、roothide Patcher、Patcher で変換した Cylinder
（設定とアニメーション）、rootless パッケージのスイッチ（Cylinder・Felicity Pro）、LumenBoard の respring、アップデート後の起動。

**実機未確認**: 初回ウィンドウ待ちと連続タップ、ホームへ戻る純正ズームの見た目、IconServices のマスク、PaperBoardUI の描画と tweak の反映、Today の表示と保存、ページ編集後の復元、下スワイプ検索、開閉と下端操作、画像選択、壁紙効果、クイックアクション、アプリ別 tweak 除外、
別ゲストの純正デッキ計算・スワイプ時の補間・異常終了時の自前配置継続と更新後の再試行、純正のカスタマイズとガラス用の画像分離、XPC 無効化待ちによる dash の SIGTRAP 対策、子シェル異常の検出、ステータスバーの時刻表示、Move and Scale、root の権限の越え方（`ek_unlock`）、テーマのアイコン、
NSTask、バッジ、バックグラウンド再生、Delete App、SpringBoard の入れ替えと自動再起動の止め方。

**未解決**:
- セットアップ中の dash で libdispatch の Mach 受信が失敗する原因は未確定。fork と受信権の変化が重なるかログで確認する。
- ウィジェットのドラッグ・並べ替えがおかしい（保留。`WGHome.m` に調べ用のログ）。
- Chrome は起動時に SIGTRAP（PartitionAlloc のアドレス空間の予約。`extended-virtual-addressing` が付かず、今の配布方法では直せない）。
- fork の子を後回しにしても、親がパイプへの write で詰まる場合は止まる。
- Irisin は未確認。Fila は filad につながる。

**やめたもの**（繰り返さない）: アイコンエージェントにゲストの ID で描画を頼む（空白・落ちる）、ホーム画面の縮小表示
（左右に余白）、予備の拡張プロセス（使われずに消えた）、Sileo の警告に rootless のスイッチの案内を足すこと、Mac mini での CI。

## 7. 作業のルール

- やり取りは日本語。
- **1 回の push は 1 コミット**。メッセージには「なぜ」を書く。コミット・コード・コメントに Claude のセッションリンクを入れない
  （`Claude-Session:` 行も付けない）。
- フォールバックは、アプリの中という制限でどうしようもない所だけ。コメントに理由を書く。
- vendoring したコードはライセンス表記を残し、変更は各 `VENDOR.md` に書く。
- include パスは全部 `USER_HEADER_SEARCH_PATHS`（`-I` にすると ZSign の `util.h` が `<util.h>` を乗っ取る）。
- iOS SDK に無いもの: libproc.h（LC の `Tweaks/libproc.h` と `Sources/LiveProcess/EKProcInfo.h`）、servers/bootstrap.h。
  unavailable 指定の xpc 関数は dlsym で取る。
- push の前に `scripts/check.sh`（`SDK=<iPhoneOS27.0.sdk のパス>`。SDK は github.com/xybp888/iOS-SDKs を sparse checkout）。
- `slop` に push すると `.github/workflows/build.yml`（GitHub の macOS ランナー）が `scripts/build.sh` で未署名の .ipa / .tipa を作り、
  リリース `build-<コミットの12桁>` と AltStore / SideStore のソース（`altstore` ブランチの `apps.json`）に置く。失敗は
  `build-<12桁>-failed`（`errors.txt`）。GitHub 側の一時的なエラーなら re-run。CI が通ったのを確かめてからユーザーに渡す。
- ログを受け取ったら、まずビルド ID を確かめる（SideStore が古い ipa を入れ直すことがある）。実機の確認を減らすため、1 回で
  できるだけ多く直し、1 回のログでできるだけ多くを取る。

### 参考（必要なら `../refs/` に `git clone --depth 1`）
- LiveContainer（署名・拡張の中でアプリを動かす）、roothide Bootstrap（jbroot の仕様・Zebra・Sileo）、OwnGoal Stripe（bootstrap）。
- iOS 26.1 の SpringBoard・SpringBoardHome・PosterKit の逆コンパイル（github.com/EthanArbuckle/iPhone18-3_26.1_23B85_Restore、
  sparse checkout）。純正の呼び方を合わせるために読む（写さない）。
- iOS 27 SDK の PrivateFrameworks の .tbd（どのクラス・関数があるか）。
