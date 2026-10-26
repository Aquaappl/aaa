# KAGURA

[English](README.md) | [日本語](README-jp.md)

KAGURAは、非脱獄のiOS端末でrootless形式のユーザー空間と
パッケージ管理環境を提供する、実験的なiOSアプリです。

アプリのサンドボックス内で動作し、システムの変更や、
システムのSpringBoardへのコード注入は行いません。

## 概要

- ゲストアプリを起動するSpringBoard風のホーム画面。
- サンドボックス内でパッケージを管理するSileo・apt・dpkgの統合。
- SnowBoardやCylinderなど、一部のTweak・テーマへの互換対応。
- コマンドラインツールやスクリプトを動かすプロセス内実行ブリッジ。

## 開発状況

iOS 27以降を対象に開発中です。機能・互換性は未完成で、
安定性にも課題があります。

このソース配布版の同梱バイナリは未署名です。実行には利用者自身の
開発用署名IDが必要で、署名除去後の実機動作は未検証です。

## ライセンス

[GNU AGPL v3.0 only](LICENSE)。同梱コンポーネントについては
[第三者ライセンス表記](THIRD_PARTY_NOTICES.md)を参照してください。

Copyright (C) 2026 amania.
