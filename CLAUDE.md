# CLAUDE.md — Escapist 設計書

Escapist は、**脱獄していない iPhone で、アプリの中に** roothide のユーザーランド（OwnGoal Stripe の bootstrap）と
ホーム画面（SpringBoard）を動かすアプリ（作者の Aquaappl が作り、AGPL-3.0 で公開する）。iOS 本体には一切手を付けず、すべてアプリの中で完結する。

このファイルだけで、事前知識なしに作業を始められるように書いてある。作業の前に全部読むこと。
内容が古くなったら（実装を変えた・バグが直った・新しいバグが見つかった）このファイルも一緒に直す。

---

## 1. ゴール

ユーザーから見える完成形:

1. Escapist を開くとホーム画面（SpringBoard）が出る。アイコン・フォルダ・App ライブラリ・ウィジェット・壁紙・
   ステータスバーがあり、**見た目とデータは iOS 純正のもの**。
2. そこから NewTerm・Sileo・Zebra などの roothide アプリや、サイドロードした普通のアプリ（復号済み .ipa）を起動できる。
   パッケージマネージャで入れた deb は、そのまま使える（署名は自動）。
3. tweak（ellekit）が Escapist の中のプロセスに効く。SpringBoard 向けの tweak も含めて、roothide で動くものの大半。
4. Irisin・Fila など、デーモンや特別な権限が要るものも動く。
5. 純正にあって実現できるもの（now playing、ブラウザのダウンロードなど）を順に足す。

**対象外**: ロック画面・コントロールセンター・設定アプリ（設定は Escapist のローダーで行う）。

対象端末: iPhone 13 mini（A15 / RAM 4GB）/ iOS 27.0.1。いずれ他の端末でも使う（画面サイズに依存した決め打ちをしない）。

---

## 2. 前提と制約（変えるときはユーザーに確認）

| 項目 | 決定 |
|---|---|
| iOS 本体 | **一切手を付けない**。アプリの外（iOS の SpringBoard・launchd・LaunchServices・chronod など）を読んだり変えたりしない（例外: ステータスバーの中身は、UIKit が全アプリに配る値（UIStatusBarServer）を自前の SpringBoard のバーが読む。2026-12-08、ユーザーの判断） |
| 実行方式 | **JIT なし**。ゲストの Mach-O はユーザーのサイドロード証明書で ZSign 署名してから動かす |
| 配布 | `.ipa` を SideStore / AltStore でサイドロード（TrollStore は iOS 27 で使えない）。entitlement は証明書が許す範囲だけ |
| 中身 | bootstrap・deb は**実行時に配布元からダウンロード**する。bootstrap・deb・Apple のファームウェアや署名物はリポにも CI にも入れない |
| bootstrap | **手を加えない**。直すのは Escapist の側 |
| 他のコード | LiveContainer（AGPL-3.0）と Dopamine の UI（MIT、ローダーの見た目。ユーザーの指示）は vendoring して使ってよい。それ以外の既存プロジェクトのコードは持ち込まない（考え方の参考はよい） |
| 見た目 | iOS 純正（SpringBoardHome・PosterUI・アプリ自身のアセット）。**自前の色計算や見た目だけ似せた偽物は作らない** |
| 公開 | ソースは public の `Aquaappl/aaa` の `slop` ブランチ（2026-12-06 に、それまでの `Aquaappl/Escapist` の履歴を持ち込まず今の木を 1 コミットにして移した。ユーザーの指示）、成果物はそのリリース。ライセンスは **AGPL-3.0**（LiveContainer を含むため。`LICENSE`、第三者のものは `README.md` の表と各 `VENDOR.md`）。2026-12-06 に公開すると決めた（ユーザー）。秘密（トークン・証明書・個人情報）・Apple や他人の配布物はリポにも履歴にも入れない（例外: アプリのアイコン
`Sources/Escapist/Assets.xcassets/AppIcon.appiconset/AppIcon.png` は Apple Design Resources の iOS アプリアイコンのテンプレートから
丸を 1 つ消したもので、ユーザーが用意して使うと決めた。2026-12-06。円は残す・自前で描き直さない） |

---

## 3. 全体の仕組み

```
Escapist.app（ホスト）
├─ カーネル（Sources/Escapist/Kernel）… 仮想プロセス表・launchd・署名・TTY・アプリ一覧
├─ シェル UI（Sources/Escapist/UI）… ゲストのシーンを表示、下のナビゲーションバー、スイッチャー、ローダー
└─ PlugIns/LiveProcess.appex … ゲストランタイム。ゲスト 1 つ = 拡張プロセス 1 つ
     └─ jbroot の各プログラム（bash, apt, dpkg, Zebra, Sileo, NewTerm…）、サイドロードしたアプリ、
        自前の SpringBoard（com.apple.springboard）、ウィジェットのホスト
```

- ホストとゲストは生の Mach RPC（`EKRPC`: OOL plist + OOL ports）でつながる。ゲストは起動時にカーネルへチェックインし、
  fd・環境変数・cwd・仮想 pid を受け取る。
- ゲストのプロセスは iOS から見れば全部「Escapist の拡張」。fork・exec・wait・シグナル・uid・launchd・Mach サービスは
  カーネルが仮想で持ち、ゲスト側のフック（GOT 書き換え）がそこへ通す。

### ソースの場所

| 場所 | 中身 |
|---|---|
| `Sources/Shared` | `EKProtocol.h`（ホスト↔ゲストの取り決め、Darwin 通知名、`EK_NAV_BAR_HEIGHT`=52）、`EKRPC`、`EKMeta`（仮想の所有者: xattr `org.aquaappl.escapist.meta`。jbroot は既定 root:wheel、var/mobile は 501） |
| `Sources/Escapist/App` | アプリの入口 |
| `Sources/Escapist/Kernel` | `EKKernel`（仮想 pid=100〜、親子・pgid・sid・資格情報・wait・シグナル・FrontBoard から終了コード・exec は同じ pid で新しい拡張プロセス・fork の子の予約）、`EKLaunchd`（Mach サービス名、jbroot の LaunchDaemons、オンデマンド起動、KeepAlive、launchctl）、`EKBuiltins`（launchctl/uicache/sbreload/ldrestart/killall をカーネルが答える）、`EKTTY`（ソケット対＋行規律の疑似端末）、`EKApps`（jbroot の /Applications とサイドロードしたアプリの一覧、ロングポール）、`EKSigner`/`EKZSign`（ZSign で署名、元の entitlements を保存、`.jbroot` リンク）、`EKPaths`（jbroot・rootfs の場所、jbroot 名前空間でのリンク解決、絶対リンクの修復）、`EKNowPlaying` |
| `Sources/Escapist/Install` | インストーラ `EKInstaller`（下の §4.1）、`EKTar`（zstd+tar を流しながら展開） |
| `Sources/Escapist/UI` | `EKShellViewController`（SpringBoard のシーン＋前面アプリのシーン＋ナビゲーションバー＋スイッチャー）、`EKSceneViewController`、`Loader/`（ローダー: `EKLoaderViewController` が Dopamine の UI を入れる器、`EKLoaderActions` がローダーのする事、Dopamine の裏方の代わり `DOEnvironmentManager`・`DOJailbreaker`・`DOSceneDelegate`）、`EKLogViewController`・`EKDiagnostics`（ログをまとめて集める） |
| `Sources/LiveProcess` | ゲストランタイム。`main.m`（NSExtensionMain→チェックイン→fd/環境/cwd→フック→プログラムを dlopen して main）、`EKRebind`（共有キャッシュ外のイメージの GOT を一括で書き換え、dlsym も対応表を通す）、`EKProc`（pid/資格情報/wait/kill/proc_pidpath/sysctl）、`EKFork`（fork）、`EKSpawn`（posix_spawn・exec・system・popen）、`EKFiles`（仮想所有者、パスの付け替え、端末、dlopen 前に署名）、`EKDyldMap.c`（コードの mmap）、`EKServices`（XPC/NSXPC/bootstrap をカーネルの launchd 経由、監査トークン・entitlement・SecTask）、`EKTweaks`（ellekit）、`EKCrash`（os_log/syslog/NSLog の写し、クラッシュの記録）、`EKAppSupport`（App Group、URL、戻る操作、シーン以前のアプリ）、`EKRootless`（Patcher で変換した rootless の /var/jb）、`EKNowPlaying` |
| `Sources/RootHideInit` | jbroot の `usr/lib/roothideinit.dylib` を置き換える自作版（JBROOT = 実際の jbroot の実パス） |
| `Sources/SpringBoard` | 自前の SpringBoard（§4.4）。ビルド時に `SpringBoard.tar` にしてアプリに同梱し、インストールの最後に入れる |
| `Sources/SpringBoardStubs` | SpringBoardHome などのプライベートフレームワークをリンクするための手書き .tbd |
| `Sources/WidgetHost`・`Sources/WidgetCommon`・`Sources/SpringBoard/Widgets` | ウィジェット（§4.5） |
| `third_party` | `dopamine`（MIT。Dopamine の UI 一式・Preferences.framework のヘッダとリンク用 .tbd・テーマ画像・en/ja の文字列。変更は `VENDOR.md`）、`livecontainer`（AGPL-3.0。LiveContainer 本体の一部・ZSign・litehook・MultitaskSupport。変更は `VENDOR.md`）、`zstd`（単一ファイルのデコーダ。iOS の libarchive に zstd が無いため）、`OpenSSL.xcframework`（ZSign 用） |
| `scripts` | `check.sh`（ローカルの文法チェック）、`build.sh`（CI のビルド本体） |

### データの置き場所（アプリのデータコンテナの中）
- jbroot: `Library/Escapist/.jbroot-<16桁の16進>`（roothide と同じくランダムな名前）。
- rootfs: jbroot の外の `/var/mobile`・`/tmp` などをゲストに見せる場所（`EKPaths`）。
- App Group: `rootfs/var/mobile/Containers/Shared/AppGroup/<group>`。
- ゲストのアプリのデータコンテナ、ログ（`var/mobile/Library/Caches/Widgets/runtime.txt` など）もこの中。
- アップデートでデータコンテナの UUID（＝絶対パス）が変わる。保存する記録は絶対パスではなく `Library/Escapist/` からの相対で持つ。
  パッケージが実パスで作ったシンボリックリンクは、起動時にカーネルが今のコンテナへ付け替える（`repairMovedContainerLinks`）。

---

## 4. 実装の詳細

### 4.1 インストール（ローダーの主ボタン）

復号済みの .ipa と同じ形式の .tipa も扱う。Payload 直下の .app は 1 個だけに限り、ホーム・ローダー用の識別子、別名で登録済みの識別子、同名で識別子が異なるアプリは拒否する。
IPA は一時フォルダへ展開し、アーカイブの読み取り・書き込み、アプリの識別子と実行ファイルを確認する。既存アプリは同一ボリューム上のディレクトリ交換で更新し、その後に従来どおり配置先で署名する。tar の途中でヘッダを読み切れない場合は展開失敗を返す。
.ipa の zip は libarchive の ARCHIVE_WARN（C ロケールで変換できない名前など）では止めず続ける（名前は `…_utf8` で取る）。中のシンボリックリンクが
外を指さないかは名前だけで調べる（`EKLinkStaysInside`。実パスで比べると、在るパスだけ `/private` が外れて `Versions/Current` などを断った）。
`prepareExecutable:`・`prepareLibrary:` は spawn・dlopen のたびにカーネルのキューから呼ばれるので、それぞれ autorelease pool を持つ。
1. OwnGoal Stripe の `bootstrap-iphoneos-arm64e.tar.zst`（Stripe 1900、`https://stripe.owngoal.dev/`）をダウンロード。
2. zstd+tar を流しながら jbroot に展開し、ファイルの所有者を `EKMeta` に記録。
3. `usr/lib/roothideinit.dylib` を自作版（`Sources/RootHideInit`）に差し替え。
4. 中の Mach-O を全部署名。
5. `prep_bootstrap.sh` を実行（パスワードは `RELAXIN_DEFAULT_PASSWORD=alpine`）。
6. apt のソースを書き、`apt-get update`。
7. Zebra・Sileo・libkrw0-dummy・ellekit・preferenceloader をダウンロードして 1 回の `dpkg -i` で入れる。
   roothide 用の Zebra・Sileo はどの apt repo にも無い（roothide Bootstrap アプリが自分の repo にファイルで持っている）ので、
   そこからコミット固定で取る。ellekit・preferenceloader は `apt.owngoal.dev` の Packages から URL を引いてホストが取る
   （このリポは Filename に GitHub の絶対 URL を書くので、apt に任せると URL が壊れて 404 になる）。
8. 同梱の SpringBoard を入れる。

### 4.2 プロセス・署名・コードの読み込み

`EKLaunchd` の userspace 再起動は RunAtLoad・KeepAlive・問い合わせ中のサービスを再始動する。それ以外は次の問い合わせを待つ。
`kickstart -k` と同様、古いプロセスの終了通知でサービス名を片付けてから次を起動する。停止や再起動で以前の遅延再試行を無効化し、
起動中に unload されたプロセスは起動完了時に終了させる。実機未確認。


署名記録の明示保存と遅延保存は同じ直列キューで処理する。書き込み失敗時は次の保存時に再試行する。証明書を差し替えたときは進行中の署名が終わるまで旧証明書の署名用オブジェクトを保持する。
- **署名**: ゲストの Mach-O はユーザー証明書で ZSign 署名する。毎回ファイルの**新しいコピー**に書いてから置き換える
  （実行済みの vnode に書くと CODESIGNING で落ちる）。署名の記録（sigdb）は `Library/Escapist/` からのパスがキー（`EKDBKey`）。
  元の entitlements は sigdb と、ファイルの xattr `org.aquaappl.escapist.entitlements` の両方に保存し、xattr を優先して読む。
  roothide のバイナリが `@loader_path/.jbroot/…` で依存を探すので、Mach-O のあるディレクトリに `.jbroot` リンクを作る。
  署名の前に**重複した LC_RPATH を外す**（`EKDuplicateRpaths`、ログ `signer: … removed N duplicate LC_RPATH`）: roothide Patcher は
  /var/jb の rpath を `@loader_path/.jbroot/…` に変えるので、元から同じ rpath があると 2 つになる。iOS 18 以降の dyld は、新しい SDK の
  プログラム（自前の SpringBoard）では重複した rpath の dylib を断る（`duplicate LC_RPATH`。Cylinder.dylib が SpringBoard に
  読み込めなかった。古い SDK の TweakSettings では設定のバンドルが読めた）。前に署名したもので重複があるものは記録の `r` が無いので署名し直す。
- **dlopen 前の署名**: ゲストが未署名の dylib を読もうとしたら、`EKFiles` がその場でホストに署名させる（deb で入った tweak など）。
- **コードの mmap（`EKDyldMap.c`）**: iOS は拡張自身のコンテナの外のファイルを PROT_EXEC で mmap させない
  （`file system sandbox blocked mmap()`）。dyld の mmap にハードウェアブレークポイント（task の例外ポート + 全スレッドの
  debug state、ハンドラは LC の Dyld.m）を掛け、失敗したらファイルを拡張の `tmp/ek-exec` に APFS clone して署名を登録し、
  clone から map する。dyld は元の fd を持ったままなのでパスは変わらない。
- **fork（`EKFork`）**: 同じプロセスの中で子として走らせ、終わったら巻き戻す（メモリの COW スナップショット、fd・シグナル・
  cwd・スレッド、パイプはスプール）。exec された子はカーネルが新しい拡張プロセスとして同じ pid で起動する。
  exec しない子が空のパイプの read() で待ちそうになったら**子を後回しにする**（park）: 子のメモリの像・fd・cwd・
  シグナルの状態を取っておき、親を fork() から先に進める。親が wait*（WNOHANG も）・空のパイプの read・exit に来たら、
  親の状態を fork のときと同じく取っておいて子を戻し、子を最後まで走らせてから親に戻る（`EKFork.c` の
  `ek_park`・`ek_fork_run_parked`）。対象は本物のプロセスの直接の子だけ（入れ子は不可）で、スレッドを作った子・
  一度戻した子は後回しにしない。dpkg-deb -b（圧縮する子が tar の出力を読み、tar は親が後で書くファイル名を待つ）の
  ため。後回しの間、子が待っていたパイプは**リレー**（`ek_relay_main`、fork より前に作る生のスレッド、メモリは
  スナップショットの外）が読んでメモリに溜め（最大 768MB を予約、使った分だけ実メモリ）、子を戻すときは子の fd に新しい
  パイプをつなぎ、溜めた分とその後の分をリレーが流し込む。以前は溜めなかったので、パイプが一杯になると書き手（dpkg-deb -b
  の tar）が止まり、tar にファイル名を書く親も止まって、親が wait に来ず子も走らなかった（Felicity Pro の変換が
  dpkg-deb -b で止まった。build `e12f17bbb74d`。Cylinder は小さくてパイプに収まった）。ログ `fork: resuming the parked
  child N (M KB of its pipe kept meanwhile…)`。
  そのパイプにポンプ（前の子がスプールした分を書き込むスレッド）がまだ書いているときは後回しにしない（データは親を
  待たずに来る）: dpkg-deb の展開（1 つ目の子が .deb のメンバーをパイプに書き、2 つ目の子が展開する）で 2 つ目の子を
  後回しにしたら、Cylinder の展開で dpkg-deb が止まった（build `19da834fb32e`、子は exit 0 で終わったのに親が wait から
  戻らず。原因は未解明 → 戻ったときの行 `fork: the parked child N is over` を足した）。
- **短いコマンドの起動の費用**: build `091036d0615d` の実機（346 個の平均）で、プロセスの開始からチェックインまで約 15 ms、
  hooks の終わりまで約 21 ms、main までが約 169 ms（＝プログラムの読み込みと tweak の準備に約 150 ms）。ellekit・substrate など
  5 つのライブラリ・injector・2 回目の GOT 書き換えを全部のプロセスでしていた → TweakInject のどれかのフィルタがこのプロセスに
  合うときだけ読み込む（`ek_any_tweak_matches`。injector も同じフィルタなので、合わなければ何も読まなかった）。`start:` 行の
  ms は request・check-in・hooks・loaded（プログラム）・tweaks・main と、イメージ数・clone から map した segment 数。実機未確認。
- **予備のプロセス（spare）**（今は止めている。`spareTarget` が 0）: 実機では次の拡張の request が始まるたび約 50 ms で予備が
  消え（build `fb93f5aad9f5`・`091036d0615d`）、spawn のたびに無駄な起動が 2 つ増えただけだった。原因は未解明。以下は仕組みの説明。 短いコマンド 1 つの費用の大半は拡張プロセスの起動（roothide Patcher の patch.sh は約 200 個の
  コマンドを 1 つ 0.14 秒ほどで動かし、小さな tweak でも 29 秒かかった。build `a7029b94e8c1`）。カーネルは起動済みの拡張を
  1 つ（30 秒以内に spawn があれば 2 つ）チェックインで待たせておき（返事をしないまま）、新しいプロセス（exec も）はそれを
  引き取ってすぐ返事をもらう（`EKKernel.m` の `adoptSpareFor:`）。拡張プロセスは `EKLaunchSlot` で表し、FrontBoard の
  終了の observer・中断のブロックは slot の今の持ち主を見る。NSExtension は同じ識別子に同じオブジェクトを返すので、
  中断・取り消しのブロックは全プロセスで共通 → request の UUID から slot を引く（`_slotsByRequest`、`requestGone:`）。以前は最後に
  起動したものの block が全部の終わりを受け、コマンドが終わるたびに予備が消えていた（build `fb93f5aad9f5`: 予備が 1 回も使われず、
  `a spare process went away` が並んだ。そのビルドで起動からチェックインまでは平均 21〜36 ms と短く、残りはチェックインの後）。
  ゲストの `start:` 行に、プロセスの開始からの ms（request・check-in・hooks・main）を出す。100 回ごとにログ `kernel: last 100 launches: N from spares, M cold
  (check-in after X ms on average)`。実機未確認。
- **root で動かす**: Sileo・Zebra は apt/dpkg を `posix_spawnattr_set_persona_uid_np(0)` で起動する。ゲストが persona の設定を
  控えて spawn に載せ、カーネルは呼び出し元が root か、保存した entitlements に `com.apple.private.persona-mgmt` があれば
  子の uid/gid を 0 にする（脱獄環境と同じ条件）。
  実際のファイルは全部アプリ（mobile）のものなので、効くのは所有者のビットだけ。本物の root はそれを無視するが、ここでは
  u+w の無いディレクトリなどで root も止まる（NewTerm の依存の gettext-localizations で dpkg が「unable to open
  '/usr/share/locale/C.UTF-8/LC_CTYPE.dpkg-new': Permission denied」）。→ 実効 uid が root のプロセスの open・mkdir・
  unlink・rename などが EACCES になったら、親ディレクトリ（と open する本人）に要るビットをその間だけ足してやり直す
  （`EKFiles.c` の `ek_unlock`、ログ `files: root went past the permissions of …` を 1 回）。実機未確認。

### 4.3 パスとアプリの互換
- jbroot のプログラムに渡す環境は roothide の名前空間（PATH=/usr/bin…, HOME=/var/root, TMPDIR=/tmp）。libroothide は絶対パスに
  必ず JBROOT を足す（`/rootfs/X` だけは実パス）ので、実パスを PATH に入れると二重になる。cwd だけは実パス。
- シバンのスクリプトはカーネルが解釈し、jbroot のインタプリタにはスクリプトを jbroot 名前空間のパス（外なら `/rootfs/…`）で渡す。
- **シーン以前のアプリ**（Sileo・Zebra など scene delegate の無いもの）: 拡張の中だと UIKit が拡張扱いし、シーンが
  つながる前に didFinishLaunching を呼ぶので `UIApplication.windows` が空になる。LiveContainer の TweakLoader と同じく
  `_wantsApplicationBehaviorAsExtension`=YES、表示時に窓をシーンへ付ける、statusBarFrame をシーンから（`EKAppSupport.m`）。
- **アプリの SDK**: dyld が報告する SDK は拡張（iOS 27）のものなので、アプリの LC_BUILD_VERSION の SDK を
  `dyld_program_sdk_at_least` などで返す（古い SDK のアプリに新しい UI が出て、存在しないキーを読んで落ちるのを防ぐ）。
- **URL でアプリを開く**: url をアプリのデータコンテナの `Library/Caches/org.aquaappl.escapist.openurl.plist` に置き、
  Darwin 通知 `EK_NOTE_OPEN_URL`+bundle id で知らせる。ゲストはアプリが前面に来たら scene:openURLContexts: /
  application:openURL:options: で渡す。
- **コマンドライン**: argv は `_NSGetArgv` に入れ、Foundation にも `-[NSProcessInfo setArguments:]` で渡す（Foundation は拡張の
  起動時の引数を覚えていて、`[NSProcessInfo processInfo].arguments` で読むプログラムには何も渡らなかった。plutil が
  「No file names specified」で exit 1 になり、roothide Patcher が止まった。LiveContainer と同じ）。iOS 27 では
  setArguments: の後も拡張の引数を返した（build `7c5a77cda34c`）ので、値が違えば processInfo の実際のクラスの
  `-arguments` をゲストの argv を返す実装に差し替える（それでも違えば `arguments:` をログ）。
  NSUserDefaults の引数ドメイン（`-key value`）も拡張の引数から作られていた（plutil の `-convert xml1` が
  「You must supply an argument to -」、build `33cf10e196b6`）ので、ゲストの argv から作り直して
  `setVolatileDomain:forName:NSArgumentDomain` で入れる（効かなければ registerDefaults:）。
- **roothide Patcher で変換した rootless のプログラム**: Patcher は load command だけ直し、コードの `/var/jb/…` は
  そのまま残して、Mach-O の隣に `<ファイル>.roothidepatch`（rootless-compat の AutoPatches.dylib へのリンク）を置く。
  本物の roothide では systemhook が PatchLoader（`usr/lib/roothidepatch.dylib`）を全プロセスに読み込み、それが印の
  あるイメージごとに AutoPatches を読んで /var/jb を jbroot に向ける（コードを書き換えるので JIT が要る）。Escapist は
  JIT が無いので自分でデータだけ直す（`EKRootless.c`）: 印のあるイメージの定数 NSString（`__cfstring`）のうち `/var/jb`
  で始まるものを jbroot の実パスに付け替え（ログ `rootless: <名前>: N /var/jb string(s) moved`）、GOT で見える C の
  呼び出しは `EKFiles` が `/var/jb` を jbroot に読み替える。共有キャッシュへ直接渡る C 文字列は直せない。
  TweakSettings が `/var/jb/Library/PreferenceLoader/Preferences` を読めず、Cylinder が一覧に出なかった（build `77301c903d06`）
  → build `7f2e01ec2dab` で出た。
- **libroot**: rootless の多く（Cylinder など）は libroot の dyn API で `@rpath/libroot.dylib` を dlopen し、無ければ
  （roothide には無い）接頭辞 `/var/jb` で実行時にパスを組み立てる（上の 2 つでは見えない）。Cylinder の設定は
  `/var/jb/Library/Cylinder` を NSFileManager で読んで効果が 0 個だった。→ jbroot に libroot.dylib が無いとき、その
  dlopen に Escapist が答える（`EKRootless.c` の `ek_libroot_*`。handle は印で、dlsym・dlclose がそれを知っている）:
  jbroot の接頭辞は実際の jbroot、root の接頭辞は ""。ログ `rootless: … asked for; Escapist's libroot answers`。
- **tweak の設定（NSUserDefaults）の共有**: LiveContainer の NSUserDefaults のフックは全部のドメインをそのアプリの
  データコンテナに置くので、TweakSettings（Cylinder の設定画面）が書いた `com.ryannair05.cylinder` を SpringBoard が
  読めない。→ アプリ自身の bundle id と `group.*` 以外のドメインは共有の `rootfs/var/mobile`（脱獄環境の /var/mobile と
  同じ）に置く（`lcSharedPreferencesHome`、third_party/livecontainer の VENDOR.md）。
- **NSTask**: iOS の SDK では使えない扱いだが中身（NSConcreteTask）はあり、TweakSettings の Actions（respring・uicache・
  ldrestart・reboot）が `/var/jb/bin/sh` を NSTask で起動する。NSTask の中の posix_spawn は共有キャッシュの中なので GOT では
  変えられない → `EKTask.m` が launch・waitUntilExit・isRunning・terminationStatus などを差し替え、Escapist の spawn
  （`ek_task_spawn`）で起動する（ログ `task: …`）。tweaksettings-utility は親のパスが `/var/jb/Applications/TweakSettings.app/…`
  かを proc_pidpath で見るので、Patcher で変換したプログラム（`ek_rootless_program`）には jbroot のパスを `/var/jb/…` で返す。
  `reboot` はカーネルのビルトイン（userspace の再起動）。実機未確認。
- **アイコンのバッジ**: ゲストの `-[UIApplication setApplicationIconBadgeNumber:]`・`-[UNUserNotificationCenter setBadgeCount:…]`
  は iOS の SpringBoard に行くので、`EKBadge.m` が差し替えてカーネルへ（`EK_OP_BADGE`）。カーネルは `State/badges.plist` に覚え、
  アプリ一覧（`EK_OP_APPS` の `badge`）で SpringBoard へ。SpringBoard は `badgeNumberOrStringForIcon:` で返し、変わったアイコンに
  `noteBadgeDidChange`。ログ `badge: …`。実機未確認。
- **バックグラウンド再生**: Escapist が画面から外れると iOS は Escapist ごとゲスト（拡張）を止める。ゲストが now playing で
  再生中（state 1 か rate > 0）と報告していて Escapist がバックグラウンドの間、Escapist 自身が無音の AVAudioSession
  （playback・mixWithOthers、音量 0 のループ）を鳴らして動き続ける（`EKNowPlaying.m` の `EKBackgroundAudio`、ログ
  `background audio: …`）。now playing を使わないアプリの音は数えない。実機未確認。
- **rootless パッケージ（ローダーの設定のスイッチ「rootless パッケージ」、既定はオフ）**: roothide の Sileo は rootless
  （iphoneos-arm64）のパッケージを「roothide 向けでない」と出して RootHide Patcher に手で回させる。スイッチがオン
  （jbroot の `EK_ROOTLESS_MODE_FLAG` = `/var/lib/escapist/rootless-mode` がある）の間:
  - apt・Sileo が `var/lib/apt/lists`（`sileolists`）に `…_Packages` を rename で置いたら（EKFiles の rename・renameat・
    renamex_np・renameatx_np）、同じ索引に roothide 版の無い rootless のパッケージを iphoneos-arm64e として載せ直し、
    `Pre-Depends: rootless-compat (>= 0.9), com.roothide.patcher` を足し、`X-Escapist-Rootless: yes` の印を付ける
    （`Sources/Shared/EKRootlessIndex.c`。Procursus のものと ellekit・oldabi は外す。Patcher が断るため）。
    「roothide 版がある」と見るのは同じ索引に iphoneos-arm64e か all の項目があるときだけ。以前は rootful（iphoneos-arm）の
    項目も数えていたので、Havoc・Chariz のように rootful と rootless の両方を載せる tweak（Cylinder・Felicity Pro）が
    変換されず、Sileo が「Not Updated」を出した（build `a8bfdd74c783`）。roothide の Sileo は「入手」の時点で
    `checkRootHide`（Package の Architecture が iphoneos-arm64e、または all でリポの preferredArch が合う）を見て、
    違えば `supports::roothide` のタグがあるときだけ .deb を落として `checkRootlessV2` に回し、無ければその場で
    「Not Updated」を出す（.deb は見ない）。スイッチがオンなら起動時にカーネルが索引を変換し直す
    （`ek_rootless_index_rewrite_all`、ログ `rootless packages: N more package(s)…`）。Sileo は起動時に索引を読むので、
    変わったら Sileo を開き直す。
  - dpkg を .deb 付きで起動するとき（`ek_spawn_rpc`、apt の exec もローダーの取り込みも）、`dpkg-deb -f … Architecture` が
    iphoneos-arm64 なら、その場で Patcher の `patch.sh <deb> <出力> AutoPatches`（Patcher アプリと同じ）で変換し、dpkg には
    `/var/cache/escapist/rootless/…_iphoneos-arm64e.deb` を渡す（`LiveProcess/EKRootlessDebs.c`、ログ `rootless: …`）。
    patch.sh の作業場所 `/var/mobile/RootHidePatcher`（と `/var/tmp/com.roothide.patcher-Inbox`）は Patcher アプリが初回起動で
    作るので、変換の前に作る（Patcher を入れたことのない環境では、Pre-Depends で同じ apt の実行の中で Patcher が入った直後に
    mktemp が「No such file or directory」で失敗した。build `ca8783e1b1b7`、ntfy）。
    Architecture は dpkg-deb の stdout だけから読む（stderr も混ぜていたので、control に警告が出る Felicity Pro では警告の行を
    Architecture と読み、変換せずに dpkg へ渡して「package architecture (iphoneos-arm64) does not match」になった。build `2872c5e39854`）。
  - roothide の Sileo は索引だけでなく、ダウンロードした .deb 自身も `DownloadManager.checkRootlessV2` で調べる
    （`dpkg-deb -R` で展開して `DEBIAN/control` の `Architecture:` を読む。iphoneos-arm64 なら「Not Updated … Convert」）。
    索引を変えただけではこれが出た（build `a667e1f494b2`、felicitypro）→ アプリ（bundle id のあるゲスト）が dpkg-deb を
    展開・情報の操作（-R・-e・-x・-f・-I・-c など）でダウンロードした .deb（先頭が `!<arch>`）に使うとき、その場で
    Patcher で変換して元のファイルと置き換える（Sileo は mobile なので patch.sh は persona uid 0 で起動、
    `ek_task_spawn_root`）。Sileo には roothide 版に見え、そのまま入る。変換で起動するプログラムには環境変数
    `EK_ROOTLESS_CONVERTING=1` を付け、二重に変換しない。ログ `rootless: … is now the roothide package`。
  スイッチを切り替えたら「Sileo・Zebra をスイッチャーで閉じて開き直して」と出し、スイッチの下の説明にも「アプリ（Sileo・Zebra）の
  再起動が必要」と書く（索引は起動時に読むため）。Sileo の「roothide Patcher で変換して」の警告にスイッチの案内を足すのは
  やめた（2026-12-06、ユーザーの判断）。
  スイッチを切り替えると、ローダーがダウンロード済みの索引を全部変換／印の所だけ元に戻す（更新しなくてよい）。
  build `2872c5e39854` で Sileo から Cylinder（Chariz の rootless 版）が変換されて入り、動いた（実機）。
- **respring はアプリも終わらせる**（iOS と同じ。ローダーは残す）。頼んだアプリ（LumenBoard）は終わらされる前提で
  「Respringing…」のまま待つため（SpringBoard は再起動していたのに止まって見えた。build `9d48b6e44697`）。
- **署名で set-id が消えていた**: ZSign が書き直すとファイルの xattr（`EKMeta` の所有者・set-id）が消えるので、署名の前に
  読んで後で戻す（`EKSigner signFile:`）。postinst の `chmod +s` の後、初回起動時の署名で setuid が消え、
  tweaksettings-utility が mobile のまま動いて respring を断った（exit 77「the more you get, the less you are.」）。
- **respring の頼み方**: テーマ管理や tweak の設定は `-[FBSSystemService sendActions:withResult:]` に `SBSRelaunchAction` を
  渡して iOS の FrontBoard に SpringBoard の再起動を頼む（LumenBoard は SpringBoard 側の tweak から）。これは iOS に行くので
  何も起きず、LumenBoard の Apply が「Respringing…」で止まった（build `a1613fe16f72`）→ `EKRespring.m` が全ゲスト（自前の
  SpringBoard も）でこのメソッドを差し替え、Relaunch / RestartRenderServer のアクションなら `sbreload`（カーネルのビルトイン）
  を起動する。ログ `respring: …`。実機未確認。
- **プライバシーの説明文**（NS*UsageDescription）は LiveProcess 拡張とアプリ本体の両方の Info.plist に要る（無いと TCC で abort）。

### 4.4 ホーム画面（`Sources/SpringBoard`）
- ホーム画面の中身は **iOS の SpringBoardHome**（SBHIconManager・SBRootFolderController・App ライブラリ・フォルダ・編集）を
  そのまま動かす。自前なのは SpringBoard.framework 側の役だけで、名前も iOS と同じ: `SpringBoard`・
  `SBApplicationController`/`SBApplication`（アイコンのデータソース）・`SBApplicationIcon : SBLeafIcon`・`SBIconController`
  （SBHIconManager の持ち主・delegate）・`SBHomeScreenViewController`。SpringBoard 向け tweak が本物のクラスに効く。
- **iOS の SpringBoard にしか無い `-[SpringBoard …]`**: tweak は確かめずに呼ぶ（BoldersReborn がフォルダを開くと
  `addActiveOrientationObserver:` を呼び、unrecognized selector で SpringBoard が落ちてセーフモード。build `fb93f5aad9f5`）。
  向きの observer（add/remove、`activeInterfaceOrientation` は縦）などよく呼ばれるものは実装し、それ以外は `forwardInvocation:` で
  0/nil を返してログに 1 回（`a tweak called -[SpringBoard X], which only iOS's SpringBoard has`）。respondsToSelector: は NO のまま。
- SpringBoardHome は `Sources/SpringBoardStubs` の .tbd でリンクする（tweak より先に読み込まれる）。読み込みは LC の
  `bypass_os_variant_has_internal_content` で包む（SpringBoardUI の +load 対策、main.m）。
- Escapist（ローダー）の項目は path が空なので、アイコンはアプリ一覧の `iconBundle`（Escapist.app）から読む（`SBApplication iconBundle`）。
- アイコンの配置は `~/Library/SpringBoard/IconState.plist`。アイコン画像はアプリ自身のアセット（ダークの外観があればそれ）。
- **アプリのアイコン**はアプリ自身の画像（ライト／ダークのアセット）。iOS のカスタマイズ（PosterUI のピッカーの
  ダーク・クリア・色合い）は**放棄した**（2026-12-05、ユーザーの判断）: IconServices に描かせる方式は、Escapist の
  アプリについては空白のプレースホルダーしか返さず（外観付きのアイコンは iOS のアイコンエージェントが作るもので、
  Escapist のアプリを読めない）、build `164cc20d9d30`（ISIcon を SpringBoardHome に渡す）・`4cbeee7134d1`・`d467d14477fb`
  （データソースで描く）の全部でアイコンが空白になった。`ISImageBagIcon` は SpringBoard が落ちた。自前の色計算はしない。
- **テーマのアイコン**: アイコンのテーマ tweak は IconServices をフックするが、自前の SpringBoard はアプリ自身の画像で描くので
  効かない（LumenBoard で Felicity Pro を適用しても変わらなかった。build `a1613fe16f72`）→ LumenBoard が書く
  `var/mobile/Library/LumenBoard/IconMap.plist`（小文字の bundle id → Light / Dark / Tinted の画像、jailbreak パス）に
  そのアプリがあればその画像を使う（`SBThemeIcon`、ダークは Dark か Light）。ログ `theme icons: …`。実機未確認。
- **編集 › カスタマイズ**は、SpringBoardHome の編集メニュー（`-[SBRootFolderView editMenu]`）の "customize" の項目だけを
  UIKit のメニューに置き換える（`SBAppearanceMenu.m`）: 自動／ライト／ダーク（SpringBoard の窓の
  `overrideUserInterfaceStyle`、`EKSBAppearance`）、大きいアイコン、壁紙を暗くする（ピッカーの左右のボタンと同じ delegate）。
  前のピッカーで保存したスタイル（`EKSBIconStyle`）は起動時に消す。
- 大きいアイコン・壁紙を暗く（delegate: `iconManagerToggleHomeScreenWallpaperDimming:`（壁紙を暗く）・`iconManagerWantsIconSizeToggled:`
  （アイコンを大きく → `setListLayoutProviderLayoutOptions:animated:` に `0x18`。iOS の SpringBoard と同じく、iPhone では
  0x08 LargeDefaultSizedIcons と 0x10 LargeNonDefaultSizedIcons の両方。名前を消すのは 0x10 の方
  （`showsLabelsForScreenType:iconLocation:layoutOptions:`）。0x08 だけだと大きいアイコンが名前に重なった）。
  起動時は iOS と同じく `setIconModel:` の前に設定し、変わったら `iconManagerListLayoutProviderDidChange:` で
  App ライブラリにも新しい layout provider を渡す。
- **App ライブラリ**: iOS の分類は proactive の App Directory が iOS のアプリについて返すもので、Escapist のアプリは入らない
  → 各アプリの `LSApplicationCategoryType` で分類した map を作り（`updateLibraryCategories`、
  `addApplicationIdentifier:forCategoryIdentifier:`。これがカテゴリを map の順序付きリストにも入れる）、
  `LSApplicationCategoryType` を持たないアプリ（App Store のアプリの多く）は App Store の公開 lookup
  （`itunes.apple.com/lookup?bundleId=…`、primaryGenreId。iOS の分類と同じ出どころ）で引き、
  `~/Library/SpringBoard/AppStoreCategories.plist` に覚える（見つからないものは 1 週間後に聞き直す。ログ `App Store categories`）。
  `SBHLibraryCategoryMapProvider` の **source を自前に**する（`EKSBLibraryCategorySource`。`requestLibraryCategoryMapWith…
  completion:` で自前の map を返す）。アプリが変わったら `requestLibraryCategoryMapRefreshWithOptions:reason:` で provider に
  更新させ、1.5 秒後にライブラリの map が違えば `_updateLibraryCategoryMap:` で直接渡す。2 秒後に `App Library state:` で
  provider / ライブラリの map のカテゴリ数と visible なアイコン数をログに出す。
  経緯: iOS の source（`…DefaultSource`、proactive の App Directory に聞く）のままだと、`overrideCategoryMapForTesting:` で
  渡しても provider の map が 0 のままで空だった（build `14b18fd94beb`、visible なアイコンは 11）。
- **大きさ（縮小しない）**: ホーム画面は iOS と同じく画面全体を覆い、ナビゲーションバーはその下端に重なる（バーはホーム画面の
  上では背景なし）。SpringBoardHome はドックを root folder の下端に置くので、SpringBoardHome 自身のレイアウトを変えて
  バーの分の場所を作る（`SBHomeLayout.m`、`-[SBHDefaultIconListLayoutProvider makeLayoutForIconLocation:]` の結果を
  この端末の画面の種類の `SBIconLocationRoot…` だけ直す）:
  - ドック: `rootFolderVisualConfiguration` の `dockViewHeight` を増やし、platter のあるドックは `dockBackgroundViewInsets`、
    無いドックは `dockListViewInsets` の bottom を同じだけ増やす（platter がバーの上で終わる）。
  - ページ: SpringBoardHome は行の間隔をページの高さから、ウィジェットの大きさを画面の種類から決めるので、ページが低く
    なるだけだと行が詰まってウィジェットの名前が下の行に重なる（build `252d42181e35`）。→ `portraitLayoutInsets` の
    上下を同じだけ減らし、行の間隔を iOS のままにする（下は名前の分、上はステータスバー + 8 を残す）。減らしきれない分は
    行が詰まり、ログ（`layout SBIconLocationRoot: …`）に出る。
  以前は画面全体で並べてバーの上に縮小表示していたが、フォルダや App ライブラリの左右に余白が出た。
- **編集モードの×（close box）**: SpringBoardHome は `-iconCloseBoxTapped:` → delegate の
  `iconManager:wantsUninstallForIcon:location:` を呼ぶが、誰も答えておらず何も起きなかった → `SBIconController` が答える:
  ウィジェット・スタックは「Remove Widget?」（`WGConfirmWidgetRemoval`）、アプリは iOS と同じく Delete App / Remove from Home
  Screen（`addIconToIgnoredList:options:completion:`、App ライブラリに残る）/ Cancel。Delete App は確認の後カーネルの
  `EK_OP_UNINSTALL`: dpkg の `*.list` にあるアプリ（パッケージのもの）は断って Sileo・Zebra で消すよう出す（dpkg の記録が
  狂うため）。それ以外（取り込んだ .ipa）はプロセスを止め、アプリとデータコンテナを消す。Escapist（ローダー）は消せない。実機未確認。
- **壁紙を編集**（編集モードの SpringBoardHome のボタン）: delegate の `iconManagerWantsHomeScreenWallpaperEditorViewControllerPresented:`
  で shell に `wallpaper` を頼む → shell が写真ピッカーを出し、`rootfs/var/mobile/Library/SpringBoard/Wallpaper.jpg` に保存して
  Darwin 通知 `EK_NOTE_WALLPAPER` → SpringBoard が壁紙を読み直す（respring しない。ローダーの Wallpaper… も同じ）。
  以前はこの delegate を実装しておらず、ボタンが何もしなかった。
- **壁紙を選んだ後の「Move and Scale」**（`EKWallpaperEditorViewController`、ホスト）: 以前は選んだ写真を真ん中で自動で
  切り取っていた。画面いっぱい（aspect fill）から最大 4 倍まで、ドラッグとピンチで位置と大きさを決め、画面に見えている部分を
  画面の解像度で `Wallpaper.jpg` にする（大きい写真は先に画面の 3 倍の画素まで縮める）。ログ `wallpaper: moved and scaled …`。
  iOS 純正のエディタ（PhotosPosterUI の写真のポスター編集）は使えない: PosterBoard が FrontBoard の編集シーンでホストする
  ポスター拡張としてしか動かず（PosterKit の `PREditor` はそのシーンから作られる）、写真も Photos の private な entitlement で
  読む。アプリの中にはどちらも無い → 自前の画面（§2 の「偽物は作らない」の例外。2026-12-08、ユーザーの指示）。実機未確認。
- **ステータスバー**（`SBStatusBar.m`）: iOS の SpringBoard と同じく、自前の SpringBoard が UIKit の `UIStatusBar_Modern` を作る
  （tweak がフックする `_UIStatusBarStringView` などが効く）。バーの layer を remote の CAContext に入れ、context id を
  `EK_OP_SHELL` の `statusbar-context` でシェルへ（SpringBoard からのものだけ受ける。カーネルが `caller` を付ける）。シェルは
  CALayerHost で全部の上（ホーム画面・アプリ・ローダー・スイッチャー）に出し、iOS のバーを隠す。中身は UIKit が全アプリに配る値
  （UIStatusBarServer、§2 の例外）をバー自身が読む（1 秒ごとに `forceUpdateData:`）。データ（時刻）が来てから context を渡すので、
  空のバーが iOS のバーの代わりになることはない（10 秒来なければ iOS のバーのまま、ログ `status bar: no data came …`）。
  シェルは前面のアプリが頼んだ色（client settings の statusBarStyle。Default はライト／ダークに従う）と iOS のバーの高さを
  Darwin 通知 `EK_NOTE_STATUSBAR` の state で知らせ、SpringBoard は `_UIStatusBar` の `foregroundColor` に入れる。非表示
  （アプリが隠す・編集中）はシェルが CALayerHost を隠す。SpringBoard が終わると iOS のバーに戻る。作っている途中で SpringBoard が
  落ちたら、次の起動ではバーを作らない（`Library/SpringBoard/StatusBarStarting`）。ログ `status bar: …`。実機未確認。
- iOS 本物の SpringBoard・chronod のサービス（`com.apple.springboard*`・`com.apple.chrono*`）は引かない（EKServices で拒否）。

### 4.5 ウィジェット

スタック編集を終了したら、その表示要求のタイマーを無効にする。閉じた直後に代替シートが開いたり、前回のタイマーが次の表示要求の起動記録を消したりするのを防ぐ。
- 各アプリの WidgetKit 拡張を iOS と同じく**別プロセス**で動かし、アプリ自身の SwiftUI で描く（本物のウィジェット。作者の
  SwitzachWidgetProbe（github.com/Aquaappl/switzachwidgetprobe）を元に Escapist 用に直したもの）。
- ホスト `EscapistWidgetHost`（`SpringBoard.app/WidgetHost/`、.app ではないので普通のプロセスとして起動）が拡張を dlopen →
  Swift のメタデータから Widget/TimelineProvider → UIHostingController → CAContext。SpringBoard が拡張ごとに posix_spawn で起動し、
  パイプで JSON をやり取りする。SpringBoard 側は SBWidgetIcon/SBHWidget の中身を CALayerHost で表示（ギャラリー・スタック・
  Edit Widget）。ウィジェット拡張の一覧は保存し、保存したパスが無くなっていたら作り直す。
- App Group は `rootfs/var/mobile/Containers/Shared/AppGroup/<group>`、suite defaults はアプリのデータコンテナ。
  ログは `var/mobile/Library/Caches/Widgets/runtime.txt`（ローダーの Logs に入る）。
- **タップ**: アクセシビリティにボタン／リンクがあればそれを押す（画面座標と生の座標の両方で探す）。無ければ本物のタッチ
  （UITouch + IOHIDEvent、UI テストと同じやり方）を SwiftUI に送る。Link の URL は UIApplication/UIScene/NSExtensionContext の
  openURL を差し替えて SpringBoard へ（`op:open`）→ §4.3 の URL の渡し方でアプリへ。
- **追加画面**は SpringBoardHome の純正のシート（`SBHAddWidgetSheetViewController`）。純正は一覧を
  `-[SBHAddWidgetSheetConfigurationManager applicationWidgetCollectionsForEditingViewController:withAllowedSizeClasses:allowingNonStackableItems:]`
  で作り、中身は chronod（`CHSWidgetExtensionProvider`）が知っているもの → Escapist のアプリは入らないので、この
  メソッドをフックして、ホストが一覧にしたウィジェットごとに `CHSWidgetDescriptor`
  （`initWithExtensionBundleIdentifier:containerBundleIdentifier:kind:supportedFamilies:intentType:` + mutableCopy で
  表示名・説明。family のマスクは 1<<family、small=2・medium=4・large=8）を作り、アプリごとに
  `SBHApplicationWidgetCollection` にして足す（`WGNativeSheetInstall`、WGGallery.m）。プレビューは SBWidgetIcon なので
  ホーム画面と同じフック（`_makeCustomViewControllerForWidgetIcon…`）で描かれる。まだ一覧を出していないホスト（ホーム画面に
  そのアプリのウィジェットが無い）は、シートを出す前に起動して一覧を待つ（最大 3 秒、`WGAfterHostsListed`。build
  `806839cb253e` では待たずに開いて「提案」しか出なかった。ログ `Add Widget sheet (SpringBoardHome's): N app(s) …`）。
  「提案」の行と上のギャラリー（iOS のウィジェットの提案。Escapist のウィジェットは入らない）は出さない
  （`_shouldShowSuggestionsListItem`・`_shouldShowGallery`・`_canShowGallery` を NO、`_suggestedItems`・
  `suggestedItemsForGalleryLayoutSize:` を空に）。iOS 27 では NO にしても「提案」の行が残り、押すと SpringBoard が
  SIGTRAP で落ちた（build `5de85dfaf2b3`）→ 行のタップ（`collectionView:didSelectItemAtIndexPath:` で item identifier が
  `kSBHAddWidgetSheetGallerySuggestionsItemIdentifier`）は無視し、`_presentGalleryCell` も何もしない。iOS 27 のシートの
  suggestion 関係のメソッド名を 1 回ログに出す（`Add Widget sheet: suggestion methods:`）。build `6d7ff705ec3d` では
  iOS 26.1 と同じ名前（`_shouldShowSuggestionsListItem` もある）だった。行の正体は、元の
  `applicationWidgetCollections…` が返す一覧に入っている「提案」（Siri のアプリの提案ウィジェット `SBHAppPredictionsElement`）
  で、ページを開くと SpringBoardHome 自身のウィジェットの描画が失敗して SIGTRAP（build `6d7ff705ec3d`）→ 元の一覧
  （chronod の拡張と SpringBoardHome 自身のもの）は使わず、Escapist のアプリだけにする（外したものはログ
  `Add Widget sheet: left out SpringBoardHome's own entries:` に 1 回）。提案を開くと SpringBoardHome
  自身のウィジェットの view controller が `setObject:forKey: object cannot be nil` で落ち、SpringBoard が落ちてセーフ
  モードになった → `_makeCustomViewControllerForWidgetIcon…` の元の実装の例外は空の view controller で受ける。
  アプリのページは色を `-[CHSWidgetDescriptor mostInterestingColor]` → `_loadColorsFromExtensionForBundleIdentifier:…` で
  拡張の Info.plist（`NSWidgetBackgroundColorName`・`NSAccentColorName`）とアセットから取るが、拡張の場所を LaunchServices
  に聞くので Escapist のアプリでは URL が nil になり BaseBoard が `url != nil` で落ちた（build `c65a82205afd`、セーフモード）
  → Escapist の拡張は同じ値を拡張のバンドルから読む（`sbh_appName` も同様に Escapist のアプリ名）。それ以外は元の実装を例外で守って呼ぶ。
  追加（`addWidgetSheetViewController:didSelectWidgetIconView:`）とドロップの後に IconState を保存する。純正が例外や
  0.8 秒たっても出ないときは自前の `WGGallery` を出す。
- **スタックの編集**は SpringBoardHome の純正のカード（`-[SBIconView presentStackConfigurationCard]` → `SBHStackConfigurationInteraction`、
  メニューが閉じてから）。中のウィジェットは SBWidgetIcon なのでホーム画面と同じフックで描かれる。確定
  （`stackConfigurationViewController:didCommitStackConfiguration:`）と終了の後に IconState を保存。0.8 秒で
  `currentStackConfigurationInteraction` が無いか例外なら自前のシート（`WGStackEditor`、並べ替え・削除）。開いている間に
  SpringBoard が落ちたら（`WGNativeStackCardOpening` が残る）次の起動では自前のシート（ログ `Edit Stack: SpringBoardHome's card …`。実機未確認）。
- **Edit Widget**（`WGWidgetEditor`）は自前のまま: 純正（`SBHWidgetConfigurationInteraction`）は INIntent と chronod / WidgetKit の
  設定 UI（iOS のプロセス）で編集するので、Escapist のウィジェットには使えない。
- 色は SpringBoardHome の値だけ（外観の tintColor・glass、`+[SBHWidgetIconStyleConfiguration _buildColorMatrixFilterForColor:]`）。
- 描画プロセスが続けて落ちると、そのウィジェットは「Drawing is stopped after repeated crashes」を出して止まる。
- **Intents 拡張**（SiriKit で設定するウィジェットの既定値・Edit Widget の選択肢）はウィジェットのホストに dlopen して
  聞く。同じライブラリ（Firebase など）を両方の拡張に静的リンクしたアプリでは、Intents 拡張のコードがウィジェット側の
  同名の型に当たって落ちる（ToDo アプリ: `Could not cast value of type 'FirebaseAuth.Auth' to 'FirebaseAuth.Auth'`）。
  → 読み込んだ後、生成された intent クラス以外で既に別のイメージにあるクラスが 16 を超えたら呼ばない
  （`WGSharedClasses`、ログ `Intents extension defaults: not asked`）。iOS と同じく別プロセスで聞くのが本来の形（未実装）。

### 4.6 シェルとローダー
- SpringBoard はビルド番号が同じでも Info.plist の識別子・実行ファイル名と Mach-O の先頭を確認する。再展開は別ディレクトリで行い、確認後に交換する。
  起動要求の重複と古い再試行を抑え、展開・起動失敗時はローダーを表示する。終了が 3 回続くと自動再起動を止める。60 秒以上動いた回は過去の終了回数をリセットしてから数える。実機未確認。
- 複数選択時は各ファイルの完了結果だけを表示する。dpkg と apt-get install -f の終了結果を両方確認し、片方でも失敗したらインストールを確認できなかった旨を表示する。
- 画面の下に 52pt のナビゲーションバー（`EK_NAV_BAR_HEIGHT`）。アプリはバーの上で終わる。ホーム画面（SpringBoard の
  シーン）は画面全体で、バーはその上に背景なしで重なる（アプリ・スイッチャーの上では黒）。ドックは SpringBoard 側で
  バーの上に上げる（§4.4）。
  - ◀ 戻る: 前面アプリに Darwin 通知 `EK_NOTE_BACK`。ゲストの EKAppSupport が上のシート／アラートを閉じるか、一番深い
    UINavigationController を 1 画面戻し、`EK_NOTE_BACK_HANDLED` で答える。0.4 秒答えがなければホームへ。
  - ステータスバーは自前の SpringBoard のもの（§4.4。出せないときは iOS 本物＝Escapist の窓のもの）。前面のアプリが頼んだ
    文字色・非表示（シーンの client settings の `statusBarStyle`・`statusBarHidden`、FrontBoard の observer と前面の間 0.5 秒
    ごとの読み取り）に従う。ホーム画面・ローダー・スイッチャーでは白。ログ `scene: <id> status bar: style N, shown/hidden`
    （アプリごとに 1 回）。
  - ● ホーム（アプリは止めない）。▢ スイッチャー（アプリを閉じるのはスイッチャーで上にスワイプ）。
  - **スイッチャー**（`EKSwitcherView`）: iOS のスイッチャーは SpringBoard.framework の一部（`SBFluidSwitcherViewController`
    ほか約 400 クラス、本物の SpringBoard のシーン管理に依存）で動かせないので、**見た目と動きを iPhone の純正に似せて
    自前で書いた**（2026-12-06、ユーザーの指示。§2 の「偽物は作らない」の例外）。カードの山: いちばん最近のアプリが
    中央、古いものほど左に重なり、左へ行くほど間隔が狭くなる（1 歩目はカード幅の 0.62、以後 0.78 倍ずつ）、奥のカードは
    少し小さく暗い。カードはアプリの画面の 0.64 倍、角は画面の角の半径（`_displayCornerRadius`）を同じ倍率で。各カードの
    上にアプリのアイコン（アプリ自身のバンドルの画像）と名前。横のスワイプで山を動かしてカードの位置で止まる、上に
    スワイプで閉じる（速さか距離）、タップでカードがアプリの大きさまで広がって開く。アプリの上から開くとアプリの画面が
    カードに縮み、ホーム画面から開くとカードが下から上がる。背景はホーム画面をぼかして暗くしたもの。スイッチャーの間は
    前面のアプリは無し（iOS と同じ）、◀・▢ は開く前のアプリへ戻る、● とカードの外のタップはホームへ。前面を外れた
    アプリの画面はそのときに写して覚える（隠れた view は写らないため）。
- ローダー（ホーム画面の Escapist アイコンから開く）は **Dopamine の UI そのもの**（`third_party/dopamine`、MIT）:
  テーマの背景・ヘッダ・アクションメニュー（設定 / SpringBoard を再起動 / Userspace を再起動＝全プログラムを
  起動し直す / クレジット）・下の大きいボタン。ボタンは「証明書を取り込む」→「インストール」→「インストール済み」。
  インストール中はボタンが広がって Dopamine のログ表示が出る。歌詞風の表示には段階の見出しだけ（bootstrap を
  ダウンロード中 / 展開中 / プログラムに署名中 / セットアップ中 / パッケージのソースを更新中 / 依存パッケージを
  インストール中 / 仕上げ中。`DOJailbreaker.m` の `EKInstallPhaseFor` が EKInstaller の行の先頭で決める。
  EKInstaller の文言を変えたらここも直す）、EKInstaller の全行は詳細ログ（デバッグ表示）と共有ログへ。失敗したら
  最後の行と要約を歌詞風にも出す。終わるとフェードして respring・ホームへ。失敗は Dopamine のエラー画面（共有できるログ）。
  トップのメニューは 設定 / SpringBoard を再起動 / Userspace を再起動 / .deb / .ipa / .tipa をインストール / クレジット
  （インストールはクレジットの上。2026-12-06 に設定から移した。ユーザーの指示）。
  設定（Dopamine の PSListController の画面）: Tweak Injection・rootless パッケージ・詳細ログ、署名用の証明書・壁紙・ログ・
  アンインストール、テーマ。
  .deb の取り込み（`EKInstaller importPath:`）は Sileo・Zebra と同じく apt で入れる（`apt-get install -y --allow-downgrades
  --reinstall /var/cache/escapist/<名前>.deb`、root。依存を先に解決する）。apt の出力が「Depends: X but it is not installable」など
  依存が手に入らないと言うときは、そこで止めて X の名前と「Sileo・Zebra でそれを持つソースを足して」を出す（`EKMissingDependencies`。
  以前は `dpkg -i` + `apt-get -f` に進み、入れたものを apt がすぐ外していた: BoldersReborn、build `a7029b94e8c1`）。それ以外で apt が
  受け付けないときだけ `dpkg -i` + `apt-get install -f`。失敗した apt・dpkg の出力は kernel.log にも残す（`import: apt-get | …`、最後の 40 行）。その前に `dpkg --configure -a`
  （途中で切れたインストールがあると apt が全部断るため）。取り込みは 1 つずつ順番なので、1 つが止まると後のものは
  入らない（build `19da834fb32e` で Cylinder が止まり、TweakSettings が入らなかった）。dpkg・メンテナの
  スクリプト・uicache などのビルトインはパッケージマネージャから入れたときと同じ。違いは、jbroot 全体をその場で署名する
  こと（パッケージマネージャ経由はプログラムの起動時・dlopen 時に署名）と、`usr/lib/TweakInject` が変わったら
  SpringBoard を再起動すること（Sileo が respring を勧めるのと同じ）。Dopamine の裏方（脱獄・環境）は `Sources/Escapist/UI/Loader` の同名の代わりが Escapist から
  答える（「脱獄済み」＝ bootstrap がインストール済み）。Dopamine が exit/reboot する所は UI を作り直す（`DOSceneDelegate relaunch`）。
  Dopamine は SpringBoard 再起動・Userspace 再起動の前に UI を黒くフェードする（自分が殺される前提）ので、Escapist では
  その後に UI を作り直す（`DOEnvironmentManager`。以前はローダーを開き直すと真っ黒だった）。
  ログ（`EKLogViewController`）も Dopamine のパネル（ヘッダ・戻る・下に「共有」だけ。コピーは無し）で、設定から push する。
  iOS 26 以降の UIKit に合わせた Dopamine の直し（`VENDOR.md`）: パネルの位置は子を入れている view の bounds から
  中央に決め、カスタム遷移とレイアウトのたびに付け直す（`self.view.frame` 基準だと設定画面が中央からずれた）。
  ボタンの文字は configuration が clipping で切るので縮めて収める（`DOActionMenuButton layoutSubviews`）。見出し・
  クレジットの名前も縮める。ライセンスの本文は下に余白。

### 4.7 フォールバック・代替にしている所（アプリの中という制限でどうしようもないもの）

| 何を | どうしている | なぜ |
|---|---|---|
| キーチェーンのアクセスグループ | アプリが名指ししたグループで -34018 になったら、グループを外してやり直す（拡張の既定のグループ。全アプリで共有、`EKKeychain.m`） | 拡張はアプリのチームのグループを持てない |
| コード署名の要件（libxpc/NSXPC の code signing・team・platform・lightweight） | 相手がゲストなら満たしたことにする。entitlement の要件だけは保存した元の entitlements で判定。csops・SecCodeCopyGuestWithAttributes は仮想 pid/トークンを実 pid に戻す。1 回ログ（`identity:`、EKServices.m） | ゲストは全部同じユーザー証明書の拡張なので、本物の要件は通りようがない（filad の「peer rejected」） |
| tweak の読み込み | ellekit の injector を読み込んだ後、TweakInject のうちフィルタ（Bundles・Classes・Executables・CoreFoundationVersion）が合うのに読み込まれていないものを Escapist が同じ規則で dlopen（`EKTweaks.m`、ログ `tweaks: ellekit's injector left out …`）。各プロセスで `tweaks: loaded …; not for this process: …` を 1 行 | 保険。Cylinder が読み込まれなかった本当の原因は重複した rpath（§4.2）で、直した後は injector 自身が読み込んだ。injector が別の理由で読み損ねたときにログで分かり、読み込める |
| MSHookFunction（tweak のコード書き換え） | GOT 書き換えで代替（EKTweaks/EKRebind）。共有キャッシュの中の呼び出しは変えられない | JIT なしでは実行中のコードを書き換えられない |
| launchctl・uicache・sbreload・ldrestart・killall・reboot | カーネルが答える（EKBuiltins） | iOS の launchd・LaunchServices には届かない（届かせてはいけない） |
| コードの mmap | 失敗したら拡張の tmp に clone して map（§4.2） | 拡張のコンテナの外は PROT_EXEC で mmap できない |
| Patcher で変換した rootless のプログラムの /var/jb | 定数 NSString を jbroot に付け替え、C の呼び出しは EKFiles で読み替え（`EKRootless.c`） | 本物の AutoPatches はコードを書き換える（JIT が要る） |
| libroot | jbroot に libroot.dylib が無いとき、その dlopen に Escapist の libroot が答える（`EKRootless.c`） | roothide には libroot が無く、libroot の代わりの値 `/var/jb` はアプリの中では存在しない |
| アプリの SDK | アプリの LC_BUILD_VERSION の値を返す | dyld は拡張の SDK を報告する |
| シーン以前のアプリ | アプリとして振る舞わせ、窓を後からシーンへ付ける | 拡張の中では UIKit が拡張扱いする |
| URL でアプリを開く | データコンテナの plist + Darwin 通知 | FrontBoard で URL を渡せない |
| App ライブラリの分類 | provider の source を自前にして `LSApplicationCategoryType`（無ければ App Store の lookup の分類）から作った map を返す | iOS の分類サービスは Escapist のアプリを知らない |
| アイコンのスタイル | ライト／ダークだけ（窓の interface style）。クリア・色合いは無し | IconServices は Escapist のアプリの外観付きアイコンを作れない |
| 壁紙を編集 | 写真ピッカーで選んだ画像を自前の Move and Scale で合わせて壁紙にする | iOS の壁紙エディタ（PosterBoard・PhotosPosterUI）は PosterBoard の編集シーンと Photos の entitlement が要る |
| ステータスバーの中身 | UIKit が全アプリに配る値（UIStatusBarServer）を自前の SpringBoard のバーが読む | 時刻以外（電波・Wi-Fi・電池）はアプリが自分では集められない |
| ホーム画面とナビゲーションバー | ホーム画面は画面全体、バーは下端に重ね、SpringBoardHome のレイアウトでドックを上げてページの上下の余白を減らす（`SBHomeLayout.m`） | 画面の下端は Escapist のバーが使う。縮小表示はフォルダ・App ライブラリに余白が出た |
| ウィジェットのタップ | アクセシビリティ → 合成タッチの順 | ウィジェットにタッチを届ける iOS の経路（chronod）は使えない |
| Intents 拡張の既定値・選択肢 | ウィジェットのホストに読み込んで聞く。クラスを多く共有する拡張には聞かない（`WGSharedClasses`） | 別プロセスで聞く仕組みが未実装。同じプロセスだと静的リンクした型がぶつかって落ちる |
| 実装していない SpringBoard の delegate メッセージ・tweak が呼ぶ `-[SpringBoard …]` | 0/nil で答えてログに 1 回（`EKSBAnswering`・`SpringBoard forwardInvocation:`） | SpringBoardHome は本物の SpringBoard にしか無いメソッドを呼ぶ |
| App ライブラリで落ちたとき | 次回の起動では App ライブラリを外す | 落ち続けてホーム画面が出なくなるのを防ぐ |
| 戻るボタン | 0.4 秒答えがなければホームへ | アプリが戻る操作を持たないことがある |
| アプリスイッチャー | 純正に似せた自前のカードの山（`EKSwitcherView`、ユーザーの指示） | iOS のスイッチャーは SpringBoard.framework の中にあり、本物の SpringBoard でしか動かない |
| 実パスのシンボリックリンク | 起動時に古いデータコンテナの UUID を今のものに書き換える（`EKPaths repairMovedContainerLinks`） | アップデートでコンテナの UUID が変わり、パッケージが作った実パスのリンクが切れる（awk が見つからない） |
| NSTask | launch などを差し替えて Escapist の spawn で起動（`EKTask.m`） | NSTask の中の posix_spawn は共有キャッシュの中で、GOT 書き換えが届かない |
| バックグラウンド再生 | ゲストが再生中で Escapist がバックグラウンドの間、Escapist が無音の audio session を鳴らす | ゲストは Escapist の拡張なので、Escapist が止まると一緒に止まる |
| アイコンのバッジ | ゲストのバッジ設定をカーネル経由で SpringBoard へ（`EKBadge.m`） | iOS のバッジの経路は iOS の SpringBoard に行く |
| Delete App | 取り込んだ .ipa だけカーネルが消す。パッケージのアプリは Sileo・Zebra へ | dpkg の記録と食い違わないように |
| rootless パッケージ | 索引で roothide 版として見せ、dpkg の前に Patcher の patch.sh で変換（スイッチでオン） | 本物の roothide でも Patcher で手で変換する。Sileo は rootless のパッケージを入れさせない |
| entitlements の保存 | sigdb と xattr の二重 | アップデートでパスが変わると sigdb の記録が失われることがあった |

### 4.8 ログ（ローダーの Logs）

kernel.log の経過秒数は単調時計で測り、短い書き込みや割り込みが起きても残りを追記する。
- 置き場所: `Library/Escapist/Logs/`（`kernel.log`＝カーネル、`guest.log`＝全ゲストの ek_log と os_log/NSLog/syslog の写しと
  クラッシュ、`app-<bundle id>.log`・`daemon-*.log`＝stdout/stderr）、ウィジェットは `rootfs/var/mobile/Library/Caches/Widgets/`
  の `runtime.txt`・`hosts-stderr.txt`。Logs を開くと `EKDiagnostics` が全部まとめて `diagnostics.txt` にする。
- まとめ方（読むのを速くするため）: 先頭に **problems**（全ログからクラッシュ・シグナル・Escapist 自身の失敗行）。長いパスは
  `$JB`（jbroot）・`$E`（Library/Escapist）・`~`（データコンテナ）に置き換え、先頭に対応表。アプリの stderr の NSLog 行は
  guest.log にあるので省く。続けて同じ行は回数で書く。objc の重複クラス警告はイメージの組ごとに 1 行。
- 書き方: プロセスの起動・終了はカーネルが 1 行ずつ（`spawn ← 親: argv`、`exit N (秒)`／`killed by signal N (名前) after 秒`）。
  チェックインは 1.5 秒を超えたときだけ。ゲストの `start:` 行に tweak の injector も書く。os_log/NSLog は 1 行・480 バイトまで
  （改行は ` | `）。`EK_LOG_QUIET=1` の環境のプロセス（Logs 自身のチェック）は普段の行を出さない（失敗とシグナルは出す）。
- ゲストが SIGABRT・SIGTRAP・SIGILL で落ちたときは、全イメージの `__crash_info`（libdispatch の「BUG IN CLIENT OF LIBDISPATCH」、
  Swift の fatal error など）を `crash info (<イメージ>): …` で出す（EKCrash.m。apt-get が libdispatch で SIGTRAP、理由が出なかった）。
- 先頭近くに **storage**（データコンテナの使用量。Library/Escapist・jbroot・jbroot/var・var/mobile/Library・Library・
  Applications・ゲストのアプリのデータコンテナを大きい順に）。iOS の設定の「書類とデータ」が大きいとき（1.77 GB）の調べ用。
- **掃除**: ログは起動時に 1 ファイル 4MB を超えたら最後の 512KB に縮める（`EKTrimLogs`）。カーネルは起動時に、apt が落とした
  .deb（`var/cache/apt/archives`）・ローダーの取り込みと rootless の変換の .deb（`var/cache/escapist`・`…/rootless`。消して
  いなかった）・途中で止まった Patcher の作業フォルダ（`var/mobile/RootHidePatcher/*.deb.old.*`・`.new.*`）・インストール済みなら
  インストーラの `Library/Escapist/Downloads` を消す
  （`EKCleanCaches`、ログ `kernel: removed N leftover package file(s)`）。拡張のコンテナの `tmp/ek-exec` のコードの clone は
  書き換え・再署名のたびに新しくでき、古いものが元のデータを抱えたまま残っていた → カーネルの起動ごとに最初のゲストが、
  その起動より前に作られた clone を消す（`ek_dyld_prune_clones`、`EK_INFO_BOOT`、印は `.boot`。この起動で作った clone は
  消さないので同時に起動したゲストでも安全）。ログ `dyld: removed N code clone(s)…`。build `f24d2d231fb0` の実機: パッケージ 15 個 128.7 MB と clone 139 個を消し、
  1.77 GB → 1.39 GB。残りの大半は取り込んだアプリ（YouTube 355 MB・Spotify 270 MB など、jbroot/Applications 計 841 MB）。
- ログを足すときは「1 回の確認で原因まで分かる」ことを優先する: 状態（数・有無）を 1 行で、繰り返す処理は 1 回だけ。


### 4.9 方針: iOS 純正のコードを増やす（2026-12-17、ユーザーの判断）
tiann/iDroid（Android で書き換えない iOS を動かす。seccomp で全システムコールを横取りし ikernel が XNU の代わり）と同じ形は
iPhone では作れない: seccomp に当たるものが無く、JIT なしでは共有キャッシュの中の呼び出しを書き換えられない、別のバージョンの
共有キャッシュは端末のものとぶつかる、描画と IOKit は本物の iOS が持つ、iDroid の要件は RAM 8 GB（13 mini は 4 GB）。
→ JIT なしのまま、**端末自身の共有キャッシュにある純正のコード**（SpringBoard.framework・SpringBoardFoundation・FrontBoard
など。署名も要らずそのまま実行できる）を、自前のものの代わりにできるだけ使う。順に:
0. 調べる: Logs を開くと、純正のフレームワークを 1 つずつ別のプロセス（`EscapistWidgetHost --probe-framework`）で読み込み、
   読み込めたか・クラス数・主なクラスの有無を「iOS's SpringBoard code in a process of its own」に出す（落ちてもそのプロセスだけ）。
1. SpringBoard.framework 無しで使えるもの（SpringBoardFoundation の壁紙の view など）から置き換える。
2. SpringBoard.framework を自前の SpringBoard に読み込む。自前の `SpringBoard`・`SBApplicationController`・`SBIconController`・
   `SBHomeScreenViewController` は同じ名前の純正のクラスとぶつかるので、純正のクラスに合わせて自前の側を作り直す。
3. 純正のスイッチャー（`SBFluidSwitcherViewController`）・Today・Spotlight（`SBTodayViewController`・
   `SBSpotlightMultiplexingViewController`）に、自前のもの（`EKSwitcherView` など）を置き換える。
4. 最終的には純正の `SBSystemAppMain` を動かし、それが頼る FrontBoard・BackBoard・RunningBoard のサービスを Escapist の
   launchd が答える（iDroid の ikernel を Mach サービスの層でやる形）。
今動いているもの（Cylinder・Sileo・ウィジェットなど）を壊さないよう、一段ずつ実機で確かめる。

---

## 5. 現在の状態（2026-12-05 時点）

最新は `Aquaappl/aaa` の `slop` ブランチ。iOS 純正のコードを増やす方針にした（§4.9）。まず Logs で純正のフレームワークが読み込めるかを調べる。壁紙に Move and Scale を、ステータスバーを自前の SpringBoard の UIKit のバー（tweak が効く）にした（§4.4、実機未確認）。rootless の tweak を Sileo・Zebra から roothide のように入れられるスイッチをローダーに足した（§4.3、実機未確認）。Patcher が遅い（lumenboard で 37 秒）→ tweak の準備を合うときだけにし、予備のプロセスは止めた（§4.2）。BoldersReborn（依存の ichitaso の IconOrder を入れたら入った）でフォルダを開くと落ちた → `-[SpringBoard addActiveOrientationObserver:]` など（§4.4）。予備のプロセスが使われていなかったのを直した（§4.2）。BoldersReborn の取り込みが失敗した（apt-get exit 100 の理由がログに無く、dpkg -i の後 apt-get -f が外し、apt-get が libdispatch で SIGTRAP）→ apt の出力をログに、依存が無ければ止めて名前を出す、crash info を出す（実機未確認）。起動済みの予備の拡張プロセスで spawn を速くした（§4.2、Patcher が遅い対策。実機未確認）。ステータスバーを前面アプリに従わせ、バッジ・編集モードの×・バックグラウンド再生を足した（実機未確認）。
壁紙の選択を iOS 純正（PosterBoard のギャラリー）にするのは §2（iOS 本体に触れない）に当たるので保留。TweakSettings の Actions（NSTask、§4.3）と、スタックの編集を純正のカード（§4.5）にした（実機未確認）。スイッチャーを純正に似せて書き直した（§4.6。実機で動いた）。build `77301c903d06` で Patcher で変換した TweakSettings に
Cylinder が出なかった（`/var/jb` のパスが jbroot に向かない）→ `EKRootless.c`（§4.3）。build `7f2e01ec2dab` で一覧に出たが、効果が 0 個（libroot の代わりの `/var/jb`）
→ Escapist の libroot と、tweak の設定を SpringBoard と共有（§4.3）。build `1adb9d6261ff` で libroot は効いた（TweakSettings で
`Escapist's libroot answers`）が、ホーム画面でアニメーションが出ない。SpringBoard に Cylinder.dylib が読み込まれた形跡が無い
（`rootless: Cylinder.dylib` の行が無い）→ injector が外した tweak を Escapist が読み込む（§4.7）。Logs に tweak の一覧の行と、
共有の設定（`tweak settings (shared preferences)`）を足した。build `0cb37412062d`: 設定は共有の場所に書かれていた（効果 Card）。injector も
Escapist も Cylinder.dylib を dlopen できなかった（`duplicate LC_RPATH`）→ 署名の前に重複した rpath を外す（§4.2）。build `7ea1eeaa98ea` で **Cylinder のアニメーションが動いた**（実機。SpringBoard で
`tweaks: loaded Cylinder.dylib`、読み込んだのは ellekit の injector 自身。injector が「外した」ように見えたのも rpath の失敗だった）。公開に向けて `LICENSE`（AGPL-3.0）と `README.md` を足した。
公開は `Aquaappl/aaa` の `slop` に、今の木を 1 コミットにした新しい履歴で行った（旧リポの履歴にあったセッションリンク・
メールアドレス・他の ROM から取った SpringBoard.tar・third_party/nyxian は持ち込んでいない）。build `19da834fb32e` でローダーからの Cylinder の取り込みが dpkg-deb の展開で止まった
→ ポンプが書いているパイプでは fork の子を後回しにしないようにした。build `1f5708d2436a` で追加画面の「提案」が消えた（実機）。ローダーの .deb の取り込みを apt に
した。build `6d7ff705ec3d` で Patcher が動いた（実機）。追加画面の「提案」は元の一覧から来ていたので外した。
build `5de85dfaf2b3` で純正の追加画面からの追加は動いた（実機）。「提案」の行がまだ出て、押すと落ちる
のを無視するようにし、fork の子の後回し（Patcher の dpkg-deb）を入れた。
build `c65a82205afd` の後、純正の追加画面でアプリを押すと落ちた（`url != nil`）のを直した。
build `806839cb253e` の後、純正の追加画面が空（提案だけ）で、提案を押すと落ちたのを直した。
build `ddba6ed9a1fa` の後、ウィジェットの追加画面を SpringBoardHome の純正にした。
build `33cf10e196b6` の後、NSUserDefaults の引数ドメインをゲストの argv から作るようにした。
build `7c5a77cda34c` の後、Logs が終わらない（`find -L`）のと plutil の引数を直した。
build `de9698e36fd2` の後、アップデートで切れるリンクを起動時に直すようにした（Patcher の
「Please install awk」）。build `72d88289edf4` の後、ローダーの見た目（設定画面のずれ・文字の見切れ・ログ画面・
インストール中の段階表示）を直した（実機未確認）。それ以前: build `d1b20557ad66` を実機で確認: アイコンが戻り、カスタマイズ（ライト／ダーク・大きいアイコン・
壁紙を暗く）も動いた。Fila は filad に「peer accepted」までつながった。Chrome はまだ起動時に SIGTRAP、roothide Patcher は
plutil が exit 1 → `-[NSProcessInfo arguments]` がゲストの argv になっていなかったのを直した。Chrome 用にアドレス空間の
ログを足した（実機未確認）。

### 実機で動いているもの
- tweak: roothide Patcher で変換した rootless の Cylinder Reborn（TweakSettings での設定、SpringBoard でのアニメーション）。
- インストール（Stripe 1900）、Zebra・Sileo の起動とパッケージのインストール（root での dpkg）。
- 復号済み .ipa のサイドロード（YouTube・Spotify・Chrome・タイマー・ToDo アプリなどを入れて使用）。
- ホーム画面（SpringBoardHome）、フォルダ、編集モード、ウィジェットのギャラリーと表示。
- ウィジェットのタップ（YouTube のリンク、タイマーの開始ボタン）。ToDo アプリでの追加（プライバシーの説明文を足した後）。
- アップデート後の起動（署名の記録をパス相対にし、毎回新しいコピーに署名するようにした後）。

### 既知のバグ・未解決
1. アイコンはアプリ自身の画像に戻った。カスタマイズ（ライト／ダーク・大きいアイコン・壁紙を暗く）も動く（build `d1b20557ad66`）。
2. roothide Patcher（`com.roothide.patcher`）: plutil が exit 1 だったのは `NSProcessInfo` の引数（§4.3 コマンドライン）で直した。
   その後（build `72d88289edf4`・`de9698e36fd2`）は patch.sh が「Please install awk.」で止まった（root では動いている:
   `as uid 0`）。gawk は入っていて、アップデート前（`d1b20557ad66`）は通っていた → アップデートでデータコンテナの UUID が
   変わり、update-alternatives などが実パスで作ったリンク（`/usr/bin/awk` → alternatives → 古いコンテナ）が切れていた。
   起動時にカーネルが古いコンテナを指すリンクを今のコンテナに付け替える（`EKPaths repairMovedContainerLinks`、
   `Library/Escapist/.container` に今の UUID を覚え、変わったときだけ jbroot を走査。実機未確認）。Logs の
   「inside the jbroot」に awk のリンクと、awk・vi・alternatives の切れたリンクを出す（`find -L` は /rootfs のリンクを
   たどって終わらず、Logs が回ったままになったのでやめた。チェックの時間切れは 45 秒）。
   build `7c5a77cda34c` で awk は越えた（リンクの付け替えが効いた）。次は plutil が「No file names specified」→
   §4.3 コマンドラインの `-arguments` の差し替え。build `33cf10e196b6` で引数は届いたが、`-convert` の値を
   NSUserDefaults から読むところで止まった → 引数ドメインも作り直した。build `ddba6ed9a1fa` で plutil を含む書き換えは
   全部通り、最後の `dpkg-deb -Zzstd -b` で止まる（終わらない）。**原因は fork のエミュレーション**: dpkg-deb は
   ① tar を fork+exec（stdin は親が後でファイル名を書くパイプ、stdout は②へのパイプ）、② 圧縮する子を fork（exec
   しない。tar の出力を読む）、③ 親がファイル名を tar に書く、の順。EKFork は fork の子をその場で最後まで走らせて
   から親に戻るので、②が tar の出力を待ち、tar は③のファイル名を待ち、③の親は②が終わるのを待って止まる。
   → exec しない子が空のパイプの read で待ちそうになったら後回しにして親を先に進める仕組みを入れた（§4.2。
   ログ `fork: child N waits for an empty pipe` / `fork: resuming the parked child N`）。build `6d7ff705ec3d` で
   **Patcher が最後まで動いた**（Cylinder の変換。dpkg-deb -b の 2 つの子が後回し→再開され exit 0）。
3. **フォルダや App ライブラリを開いたときに左右に余白が出る** → 縮小表示をやめた（§4.4）。実機で確認すること:
   ドックがバーの上にあるか、ウィジェットの名前が下の行に重ならないか（ログの `layout SBIconLocationRoot:` で
   「could not come out of the insets」が出ていれば行が詰まっている）、フォルダ・App ライブラリが画面幅いっぱいか。
4. App ライブラリの分類は App Store の lookup で直った（build `4cbeee7134d1`、7 個中 4 個。Zebra・Sileo・Escapist は「その他」）。
5. ウィジェットの追加画面を SpringBoardHome の純正（`SBHAddWidgetSheetViewController`）にした（§4.5、build `5de85dfaf2b3` で
   アプリのページ・追加まで動いた。「提案」は build `1f5708d2436a` で消えた）。
   自前の `WGGallery` は純正が出せなかったときの代わりとして残してある（ログ `Add Widget sheet … not shown`）。
6. **ウィジェットのドラッグ・並べ替えがおかしい**（2026-12-06、ユーザーの判断で保留）。ドラッグ・並べ替え・スタック・サイズ変更は元から SpringBoardHome の
   純正のコード（SBIconDragManager など）で、自前なのは描画（CALayerHost）と保存だけ。`Sources/SpringBoard/Widgets/WGHome.m` に調査用のログ（drop/drag のフック）を
   入れてあるが、まだ解析していない。
7. **Chrome が起動しない**（起動時の初期化で SIGTRAP。PartitionAlloc のアドレス空間の予約が拡張の制限に当たっている疑い）。
   → LiveProcess に `com.apple.developer.kernel.extended-virtual-addressing`（と increased-memory-limit。LiveContainer も使う）を
   足した。証明書が許さなければ SideStore が外すので効かない。build `d1b20557ad66` でも、dlopen 中の初期化子（PartitionAlloc の
   プールの予約と思われる）で SIGTRAP。アプリの起動時に `address space: largest reservation N GiB; extended-virtual-addressing
   granted/not granted` を 1 行出すようにした。PartitionAlloc は予約に失敗すると縮めて 1 回やり直し、だめなら PA_CHECK で止まる。
   entitlement が付かないなら、拡張の中では直しようがない。build `72d88289edf4` の実機ログ: `largest reservation 4 GiB;
   extended-virtual-addressing not granted`（証明書か SideStore が外した）→ 今の配布方法では Chrome は動かせない。
8. Fila は filad につながる（build `d1b20557ad66`、peer accepted）。`/var/containers/Bundle/Application` の一覧は iOS が拒否する
   （アプリの外。仕方ない）。Irisin は実機での確認がまだ。
9. jbroot の `/bin/df` の自己リンクは再インストールで直った（今は bootstrap のまま `/rootfs/bin/df` を指す。iOS に df が無いので
   `df: not found` は正常）。

### 試して戻したもの（同じ失敗をしないために）
`65c559e`・`6853e6f` で次をまとめて入れたところ、ウィジェットが落ち続け、レイアウトやローダーが崩れたので全部戻した。
入れ直すなら**一つずつ**、実機で確かめながら。
- IconServices（ISIcon）でアイコンを描かせる → SpringBoard が毎回落ちた（上のバグ 1）。
- `setScreenType:listLayoutProviderLayoutOptions:animated:` と名前で探したビットでアイコンを大きく。
- SpringBoardHome の画面の種類から、同じ列・行数でバーの上に収まるものを選ぶ（縮小表示の代わり）。この端末では種類 32 が選ばれた。
- App Store の公開 lookup（`itunes.apple.com/lookup?bundleId=`）の primaryGenreId で App ライブラリを分類。
- ローダーの画面を Dopamine（opa334, MIT）の UI 部品で作り直す（→ 2026-12-05 に単独で入れ直した。§4.6）。

---

## 6. 作業のルール

### コードとコミット
- **1 回の push は 1 コミットにまとめる**（push ごとに CI が走って時間がかかるため。ユーザーの指示）。メッセージには「なぜ」を書く。
- **コミットメッセージ・コード・コメントに Claude のセッションリンク（`claude.ai/code/session_…`）を入れない。**
  コミットに `Claude-Session:` 行は付けない。
- フォールバックを足すときは、アプリの中という制限でどうしようもない所に限り、コメントに理由を書き、§4.7 に追記する。
- vendoring したコードはライセンス表記を残し、変更は各 `VENDOR.md` に記録する。
- include パスは全部 `USER_HEADER_SEARCH_PATHS`（`-iquote`）。`-I` にすると ZSign の `util.h` が `<util.h>` を乗っ取る。
- iOS SDK に無いもの: libproc.h（LC の `Tweaks/libproc.h` + `Sources/LiveProcess/EKProcInfo.h`）、servers/bootstrap.h。
  xpc_connection_create_mach_service などは unavailable 指定なので dlsym で取る。

### ビルドと確認
- push の前に必ず `scripts/check.sh` を通す（clang + iOS SDK のヘッダで文法チェック）。SDK は
  `git clone --filter=blob:none --sparse https://github.com/xybp888/iOS-SDKs` で `iPhoneOS27.0.sdk` だけ sparse checkout し、
  `SDK=<そのパス> scripts/check.sh`。
- `slop` ブランチに push すると、このリポだけで完結する `.github/workflows/build.yml`（macOS ランナー、GITHUB_TOKEN だけ。
  ほかのリポや secret は使わない）が `scripts/build.sh` で未署名の .ipa / .tipa を作り（バージョンは `0.1.<run 番号>`、
  `EK_VERSION`・`EK_BUILD`）、このリポのリリース `build-<コミットの12桁>`（安定版・latest）に置き、AltStore / SideStore の
  ソース（`altstore` ブランチの `apps.json`、`scripts/altstore_source.py`。権限はビルドした Info.plist のプライバシーの説明文と
  木の entitlements から。新しい順に 20 個）に足す。ソースの URL は
  `https://raw.githubusercontent.com/Aquaappl/aaa/altstore/apps.json`。アイコンは `EK_ICON_URL`（そのコミットのアプリのアイコンの raw URL）。失敗すると `build-<12桁>-failed`（prerelease、本文と `errors.txt` にエラー）。
  GitHub 側の一時的なエラーで落ちたときは、その run を re-run する。
- **CI が通ったのを確かめてからユーザーに渡す。**
- アプリにはビルド ID が出て、ログの先頭にも入る。ログを受け取ったら、まずビルド ID を確かめる（SideStore が古い ipa を
  入れ直すことがある）。
- 実機での確認の回数を減らすため、1 回でできるだけ多く直し、ログ（ローダーの Logs。開くと全部まとめて集める）で
  1 回でできるだけ多くを取る。.ips（設定 → プライバシーとセキュリティ → 解析と改善）も手がかりになる。
- ユーザーとのやり取りは日本語。

### 参考にできるもの（必要なら `../refs/` に `git clone --depth 1`）
- LiveContainer（github.com/LiveContainer/LiveContainer）: 署名・証明書の取り込み・拡張の中でアプリを動かす方法。
- roothide Bootstrap（github.com/roothide/Bootstrap）: jbroot の仕様、Zebra・Sileo の入手先。
- OwnGoal Stripe（github.com/owngoal-dev/owngoal-stripe）: bootstrap の中身。
- iOS 26.1 の SpringBoard・SpringBoardHome の逆コンパイル（github.com/EthanArbuckle/iPhone18-3_26.1_23B85_Restore、
  巨大なので `git clone --depth 1 --filter=blob:none --sparse` で `System/Library/PrivateFrameworks/SpringBoardHome.framework`
  と `SpringBoard.framework/SpringBoard` だけ）。本物の SpringBoard が SpringBoardHome をどう呼ぶかの一次資料
  （`SBHomeScreenController.mm` など）。実装の写しではなく、呼び方を合わせるために読む。
- KAGURA（github.com/amania-Jailbreak/KAGURA、AGPL、2026-12-03 に放棄）: 同じ目的の別プロジェクト。考え方だけ参考にする
  （SpringBoard.framework の代わりを tweak に見せて古い tweak を読み込ませる `KGSpringBoardCompat`、tweak ごとの
  オン・オフと落ちた tweak を次回外す `KGTweakPolicy`、.tendies 壁紙など）。
