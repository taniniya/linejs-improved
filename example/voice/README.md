# /voice 読み上げBot（試験機能）

VOICEVOXで合成した声を、グループ通話で読み上げる試験用Botです。
linejs-improved フォークのグループ通話送信（実機確認済み）を使います。
本番ブリッジには未投入の試験機能です。

## 前提

- VOICEVOX ENGINE が起動していること（既定 `http://127.0.0.1:50021`）
- ログイン済みセッションファイル（既定 `~/linejs-improved/live-storage.json`）
- Botアカウントが対象グループに入っていること

## 起動

```sh
cd ~/linejs-improved
~/node24/bin/node example/voice/voice-bot.mjs
# 自己テスト（LINE接続なし、合成とパケット化のみ）
~/node24/bin/node example/voice/voice-bot.mjs --selftest "こんにちは"
~/node24/bin/node example/voice/voice-bot.mjs --list-speakers
# 録音パイプラインの自己テスト（LINE接続なし）
~/node24/bin/node example/voice/voice-bot.mjs --selftest-record
```

## コマンド（許可グループ内のみ）

| コマンド | 動作 |
| --- | --- |
| `/voice <テキスト>` | VOICEVOXで合成し、グループ通話に参加して読み上げ（上限200文字、キューあり） |
| `/set` | 話者一覧を番号付きで表示。一覧メッセージへ**返信で番号**を打つと切り替え |
| `/set <番号>` | 番号で直接切り替え |
| `/voicestop` | キューを消して通話から退出 |
| `/record` | グループ通話に参加して録音開始（録音中に再送で停止） |
| `/recordstop` | 録音停止し、音声ファイル（m4a）をチャットに送信 |

- 話者設定はユーザーごとに保持され、`voice-settings.json` に保存されます
  （既定は ずんだもん（ノーマル））。`/set` の一覧には現在の選択が表示されます。
- 再生後45秒コマンドがなければ通話から退出します。連続コマンドは
  通話に入ったまま順番に読み上げます。
- 通話が始まっていないグループでは、Botが通話を開始して参加します。

## 環境変数

| 変数 | 既定 | 意味 |
| --- | --- | --- |
| `VOICEVOX_URL` | `http://127.0.0.1:50021` | VOICEVOX ENGINE のURL |
| `VOICE_ALLOWED_CHATS` | CWzW5f の chatMid | 許可グループ（カンマ区切り） |
| `VOICE_STORAGE_FILE` | `~/linejs-improved/live-storage.json` | セッションファイル |
| `VOICE_SETTINGS_FILE` | `~/linejs-improved/voice-settings.json` | 話者設定の保存先 |
| `VOICE_MAX_CHARS` | `200` | 読み上げ上限文字数 |
| `VOICE_IDLE_LEAVE_MS` | `45000` | 再生後の退出までの待ち時間 |
| `RECORD_MAX_MS` | `1800000` | 録音上限（30分、自動停止して送信） |

## 内部条件（実機確認済みの組み合わせ）

- `mediaKeyMode: "audio-secret-sender"`、EAS2ペア形式
  （`packetizeNativeGroupOpusPairs`）、timestamp step 1920、40msペーシング
- Opus: 48kHz mono / superwideband / signal music / 32kbps / VBR /
  application audio（VOIPモードだとガサガサになるため）
- VOICEVOXのWAV（24kHz）を48kHzへリサンプルし、前後に無音を付けます

## 録音の仕様

- 受信メディアをSSRCごとにデコードし、RTPタイムスタンプで整列して
  1トラックにミックスします。欠落区間は無音になります。
- Bot自身の `/voice` 再生音はサーバーから戻ってこないため、
  録音には入りません（相手の声のみ）。
- 停止時に m4a（ffmpegで変換、失敗時はWAV）を音声メッセージとして
  送信し、受信パケット数・デコード数・復号成功/失敗のPT別内訳を
  チャットに報告します。
