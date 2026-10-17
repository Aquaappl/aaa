# linux-support: 設計メモ (PoC: busybox)

## 目的
iOS サンドボックス内の単一プロセスで、Linux (aarch64) ユーザーランドを動かす。
プロセス実行 (exec) は OS に拒否されるため、**プロセスではなくスレッド**として実行し、
Linux システムコールをユーザー空間で解釈する (iSH 方式の aarch64 版)。

## 検証済みの前提
- posix_spawn による子プロセス実行は EPERM (Sileo → dpkg が動かない理由)
- dlopen による in-process 実行は可能 (Sileo 本体が動作中)
- fakefs (パスマッピング) は動作中。/var/jb に Procursus bootstrap をマップ済み
- busybox-static 1.36.1-r31 (Alpine, aarch64) を入手済み:
  - ELF64, e_type=EXEC (2), machine=aarch64 (183), fully static (INTERP なし)
  - 5つの PT_LOAD (va=0x400000, filesz=0x10ad48 など), 合計 ~1.1MB
  - raw `svc #0` が 246 箇所。`mov x8, #N` の組み合わせは 138 種類 (= Linux syscall table)

## アーキテクチャ

```
Terminal.app (ゲスト UI)
   │  (文字列入力 / 出力表示)
   ▼
SBHLinuxRuntime
   ├── ELF Loader:  PT_LOAD を mmap して配置, entry に飛ぶ
   ├── Syscall Shim: svc #0 をトラップして Linux→Darwin 変換
   │     open/openat/read/write/mmap/brk/close/exit/getcwd/...
   │     - ファイル系 → fakefs の実パスへ (Procursus/alpine rootfs)
   │     - fork/execve → スレッド生成/インプロセス継続 (プロセスは作らない)
   │     - 未対応 syscall は ENOSYS を返し、ログに記録
   └── VPIDTable: 仮想PID ↔ スレッドの管理
```

## svc #0 のトラップ方式 (要検証)

aarch64 の `svc #0` は例外 (EXC_SOFTWARE / EXC_ARM_SOFTWARE) を発生させる。
- iOS はタスク単位の例外ポートを持てる (task_set_exception_ports)
- 既存のホストは EXC_MASK_BREAKPOINT の例外ポートを既に使っている
- **EXC_MASK_SOFTWARE** (または EXC_MASK_ALL 相当) を追加して利用する
- 例外ハンドラ内で:
  1. PC の直前命令が `svc #0` であることを確認
  2. x8 = Linux syscall 番号, x0-x5 = 引数
  3. shim 実行して x0 に戻り値
  4. PC を svc の次の命令へ進める (例外を「消化」)
- これでバイナリを**そのまま実行**できる (命令エミュレーション不要 = 実用速度)

リスク:
- Apple Silicon 上の iOS は svc 例外を EL0 で拾えるか (macOS は拾える)
- 例外コストが高い (syscall 1 回あたり数 µs) → 体感は問題ないはず
- 信号処理 (SIGSEGV 等) も別途 shim が必要

## PoC の成功条件
1. busybox が `svc #0` 例外ポートで動く
2. `ls /` がディレクトリ一覧を返す
3. `sh -c "echo hello"` が動く
4. (発展) write/read が Terminal UI に出る

## rootfs
- Alpine aarch64 minirootfs (~3MB) を fakefs に展開
- /bin/busybox, /bin/sh → symlink
- /proc, /dev は shim が仮想化

## ライセンス
- busybox: GPL-2.0 → 同梱する場合ソース提供義務あり
- Alpine: 各パッケージのライセンスに従う
- 本プロジェクトは既に Apache-2.0 (LiveContainer 由来) を継承中

## PoC 解析結果 (busybox-static 1.36.1-r31, aarch64)
- ELF64 EXEC, fully static (INTERP なし), entry 0x404400, 5 PT_LOAD
- raw `svc #0` 246 箇所, `mov x8, #N` の組み合わせ = **122 種類** の syscall
- 権威ある aarch64 (asm-generic) 番号表を Alpine linux-headers 6.6 から抽出済み:
  `~/Library/Developer/sbhost-busybox/syscall-table.txt` (338 entries)

### busybox が使う syscall (実装必須リスト)
core: getcwd17 dup23 dup324 fcntl25 inotify_init1_26 ioctl29 flock32 unlinkat35
      chdir49 fchdir50 chroot51 fchmodat53 fchownat54 openat56 close57 pipe2_59
      getdents64_61 lseek62 read63 write64 writev66 readlinkat78 newfstatat79
      fstat80 utimensat88 capget90 capset91 exit93 exit_group94 set_tid_address96
      futex98 nanosleep101 clock_gettime113 clock_nanosleep115 kill129 tkill130
      tgkill131 rt_sigsuspend133 rt_sigaction134 rt_sigprocmask135 rt_sigreturn139
      setregid143 setreuid145 setfsgid152 setpgid154 getsid156 setsid157 uname160
      setdomainname162 setrlimit164 getrusage165 umask166 adjtimex171 getpid172
      getppid173 getuid174 geteuid175 getgid176 getegid177 gettid178
mem: brk214 munmap215 clone220 mmap222 mprotect226 madvise233
ipc: msgget186 msgctl187 semget190 semctl191 semop193 shmget194 shmctl195
     shmat196 shmdt197
net: socket198 connect203 sendto206 recvfrom207
other: fallocate47 sync81 timerfd_settime86 acct89 wait4_260 prlimit64_261
       getrandom278 memfd_create279 statx291

## Terminal ゲスト UI（実装計画）
SBHTerminalViewController: ゲスト（Sileo と同じ窓管理）として、
- 上部にテキストビュー（等幅フォント、黒背景、緑文字）
- 下部に 1 行入力フィールド
- リターンで SBHLinuxRuntime launch:argv: を実行（sh -c "<入力>"）
- onOutput ブロックでビューに追記
- ホームバー/スイッチャーと共存（同じオーバーレイ機構を再利用）
アイコン: ホームの SBIconListView に SBHTerminalIcon（ダミーアプリ）を追加 — Settings と同じ経路。
