# LINEJS Improved

**LINEJS（[evex-dev/linejs](https://github.com/evex-dev/linejs)）の改良フォークです。**
公式アプリの相手に**グループ通話の音声が実際に届く**ようにし、再生音質の
「ガサガサ」も解消しました。2026-12-30 に実機（公式アプリ）で聴取確認済みです。

> An improved fork of [LINEJS](https://github.com/evex-dev/linejs) that makes
> group-call audio sending actually audible in the official LINE app, and fixes
> rough playback audio quality (Opus `AUDIO` application mode). Verified live on
> 2026-12-30. See [改善点](#改善点--whats-improved) for details.

- Upstream: [evex-dev/linejs](https://github.com/evex-dev/linejs)（公式ドキュメント: https://linejs.evex.land ）
- このフォーク: https://github.com/taniniya/linejs-improved
- ライセンス: [MIT](https://github.com/taniniya/linejs-improved/blob/main/LICENSE)（Copyright (c) 2024-2026 Evex Developers。upstream のクレジットとライセンス表記を保持しています）
- ベース: upstream v3.6.14（`35b2658`）+ 下記の改良コミット

---

## 改善点 / What's improved

### 1. グループ通話の音声送信が成立した

upstream の条件（`packetizeNativeGroupOpusPairs()` による EAS2 化など）だけでは、
公式アプリ側で無音になるケースがありました。公式アプリの送信パケット形状と
突き合わせて、以下をネイティブ形状に寄せました。

| 修正                                      | 内容                                                                                                                      |
| ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| RTCP feedback の周期化 + sender SSRC 是正 | グループ通話で RTCP feedback（FMT11 / FMT12）を 200ms 周期で送り、sender SSRC を xsrc（送信ストリーム側）に是正           |
| ALI の動的化                              | RTP 拡張 ALI（audio level indication）を固定値ではなく実測の音声レベルに追従                                              |
| participate に `display_name` 追加        | グループ参加（participate）の `ue_extra_info` に `display_name` を含める（`PlanetTransport` の `displayName` オプション） |
| probe 削除 + SC keepalive                 | グループ通話では pinhole probe を送らず、SC keepalive を 10 秒間隔で送る                                                  |

あわせて、送信パケット列を合成リレーに対して生成しネイティブ形状と比較する
検証スクリプト `scripts/verify-group-call-shape.ts` を追加しています
（ネットワーク・アカウント不要）。

```sh
pnpm exec tsx scripts/verify-group-call-shape.ts --strict
```

### 2. Opus `AUDIO` モードで再生音質を改善（ガサガサ解消）

従来は Opus エンコーダの application が `VOIP`（音声通話向け処理）に
固定されており、音楽やトーンを流すとガサガサに荒れていました。

- `CodecFactory.newEncoder()` に `application: "voip" | "audio" | "lowdelay"`
  オプションを追加（デフォルトは互換性のため `"voip"`）。
- `CallSession.sendStream` と通話サンプル（`example/call/call_on_command.ts`）は
  再生用に `"audio"` を使用します。
- 実測（トーンメロディ）: 従来設定（24kbps / voice / CBR / VOIP）で SNR 約14dB、
  32kbps / SWB では VOIP 約18dB に対して **AUDIO 約38dB**。

音楽・合成トーンを送る場合は `application: "audio"` を指定してください。
人の声を送る場合は従来どおり `"voip"` が向いています。

### 3. E2EE 鍵バックアップ API の調査進展

E2EE 鍵まわりの調査で、鍵バックアップ系 API の正しいパスが
`/S4` ではなく **`/EKBS4`** であることを確定しました
（`packages/linejs/base/service/e2eekeybackup/mod.ts` の `requestPath`）。
実アカウントで `getE2EEKeyBackupInfo` / `getE2EEKeyBackupCertificates` の
成功を確認しています。その後のパッチで、鍵 blob の診断
（`inspectBackupBlob`）、V1 鍵移行（`restoreE2EEKeyBackup`）、
Lifetime 鍵バックアップの作成・復元、削除まで実装しました
（実アカウントでの移行完走は未確認。
[既知の制限](#既知の制限--known-limitations) 参照）。

### 4. PT127 FEC・4 修正の切り分け・複数アカウント・追加機能

- **PT127 FEC 伴走ストリーム**: グループ通話で既定有効
  （`PlanetTransportOpts.pt127Fec` で無効化・方式選択可）。
  XOR 方式（直近 N パケット、1 個欠落しても復元可）と
  冗長コピー方式を実装し、受信側でも欠落音声の復元を試みます。
  ペイロード形式は推測（`GuessedPt127Fec*`）で、ネイティブ相手が
  受け入れるかは実機未確認です。
- **グループ通話 4 修正の切り分け**: `groupNativeShapeFixes` で
  4 修正を個別にオン/オフできます（既定は全部入り）。
  `scripts/verify-group-call-shape.ts --ablation` で、各修正を
  切ったときの形状変化を一覧できます。
- **複数アカウント管理**: `createAccountManager` でアカウントごとに
  トークン・証明書・E2EE 鍵・deviceId を名前空間分離し、
  追加・削除・改名・切替・同時ログイン保持ができます。
  CLI は `line account list/add/use/current/rename/remove`。
- **追加機能**: リアクション取消、メンション・装飾付き送信、
  グループ招待 URL 取得・URL 参加、招待の取消・承認・拒否、
  アイコン変更、セッション健全性チェックと期限切れイベント、
  接続状態イベント、削除・リアクション・既読・メンバー増減イベント。

---

## 検証状況 / Verification

- **2026-12-30、グループ通話送信を実機で聴取確認済み。**
  このフォークの Bot がグループ通話に参加してトーンメロディを送信し、
  公式アプリ側で音が聞こえることを確認しました。
- **音質改善も同日に聴取確認済み。** Opus `AUDIO` モード化の後、
  ガサガサが解消して「結構いい」状態になりました。
- 自動テスト: 474 件通過（改良パッチ適用時点）。Opus の
  `application` については「AUDIO が VOIP よりトーン再現で 10dB 以上良い」
  ことを検証するテストを追加しています。
- パケット形状検証（`scripts/verify-group-call-shape.ts`）: 14/14 項目が
  ネイティブ形状と一致。ただし PT127 項目は推測ペイロードでの一致で、
  ネイティブ形式そのものとの一致ではありません（下記）。

---

## 使い方 / Usage

基本的な API は upstream と同じです。公式ドキュメント
https://linejs.evex.land と通話ドキュメント
https://linejs.evex.land/docs/call を参照してください。
このフォーク固有の注意は「通話まわりの条件」です。

### インストール

このフォークは npm には公開していません。clone してローカルでビルドしてください。
Node.js 22.18+（または 24.11+）と pnpm が必要です。

```sh
git clone https://github.com/taniniya/linejs-improved.git
cd linejs-improved
pnpm install
pnpm run build
```

upstream 版（改良なし）で十分な場合は、公式パッケージが使えます。

```sh
npm install @evex-dev/linejs
```

### 通話サンプル（最速で試す）

`!call` と送ると発信して WAV を再生するサンプルが入っています。
1:1 でもグループでも動きます。

```sh
LINE_AUTH_TOKEN_FILE=/path/to/auth-token.txt \
LINE_DEVICE=ANDROID \
node example/call/call_on_command.ts ./voice.wav
```

### /voice 読み上げBot（試験機能）

VOICEVOXの声をグループ通話で読み上げる試験用Botが `example/voice/` にあります。
`/voice <テキスト>` で読み上げ、`/set` で話者一覧を出して返信の番号で切り替えられます。
詳細は [example/voice/README.md](example/voice/README.md) を参照してください。

### 通話まわりの条件（重要）

条件を外すと「接続はできるのに相手に無音」になりやすいので、まずこの表どおりに
してください。

| 項目               | 1:1 通話                             | グループ通話                                                                         |
| ------------------ | ------------------------------------ | ------------------------------------------------------------------------------------ |
| デバイス           | `ANDROID`（プライマリ）推奨          | `ANDROID`（プライマリ）推奨。検証時は `DESKTOPWIN` セッションでも送信成立を確認      |
| `mediaKeyMode`     | `"audio-reverse-stage"`              | `"audio-secret-sender"`                                                              |
| ペイロード         | Opus フレームに prefix `00` を付ける | `packetizeNativeGroupOpusPairs()` で EAS2 化（prefix `00` 付き 20ms フレームを入力） |
| フレーム           | 48kHz / mono / 20ms                  | 48kHz / mono / 20ms × 2 を 40ms パケット化                                           |
| RTP timestamp step | `960`（20ms ペーシング）             | `1920`（40ms ペーシング）                                                            |
| Opus application   | 音楽・トーン再生は `"audio"`         | 音楽・トーン再生は `"audio"`                                                         |
| `displayName`      | —                                    | `PlanetTransport` に自分の表示名を渡す（participate に載ります）                     |

### グループ通話に参加して音声を送る最小例

公式ドキュメント（https://linejs.evex.land/docs/call ）のグループ通話フローに
このフォークの条件を合わせたものです。完全な動作例は
`example/call/call_on_command.ts` を参照してください。

```ts
import { loginWithAuthToken } from "@evex-dev/linejs";
import { packetizeNativeGroupOpusPairs, PlanetTransport } from "@evex-dev/linejs/call";

const client = await loginWithAuthToken(process.env.LINE_AUTH_TOKEN!, {
	device: "ANDROID",
});
const localMid = client.base.profile?.mid;
if (!localMid) throw new Error("profile is not ready");

const chatMid = process.env.LINE_GROUP_CHAT_MID!;
const state = await client.call.getGroupCall(chatMid).catch(() => undefined);
const online = Boolean((state as { online?: boolean } | undefined)?.online);

const route = await client.call.acquireGroupRoute({
	chatMid,
	mediaType: "AUDIO",
	isInitialHost: !online,
	capabilities: ["AUDIO", "VIDEO"],
} as never);

const transport = new PlanetTransport({
	localMid,
	mediaKeyMode: "audio-secret-sender", // グループはこれ
	displayName: client.base.profile?.displayName, // participate に載る
});

await transport.connect({ route });
const joined = await transport.joinGroupDetailed({ roomId: chatMid });
if (!joined.mediaReady) {
	throw new Error("group call joined, but media was not established");
}

// oneToOneStylePackets: prefix 00 付き 20ms Opus フレームの配列
// （エンコーダは application: "audio" 推奨。frameActivity は各フレームの
//   非無音フラグで、CELT のときに必要）
const groupPackets = packetizeNativeGroupOpusPairs(oneToOneStylePackets, {
	frameActivity,
});
for (const packet of groupPackets) {
	await transport.send(packet, { timestampStep: 1920 });
	await sleep(40); // 40ms ペーシング
}
await transport.close();
```

### 提供パッケージ

upstream と同じ構成です。

- `client`（`@evex-dev/linejs`）— LINE SelfBot クライアント
- `base`（`@evex-dev/linejs/base`）— API クライアント
- `call`（`@evex-dev/linejs/call`）— 通話の制御・メディア（PLANET / SRTP / RTP / Opus）
- `thrift`（`@evex-dev/linejs/thrift`）— Thrift 読み書き
- `storage`（`@evex-dev/linejs/storage`）— ストレージ（Memory / File）
- `cli`（`@evex-dev/linejs-cli`）— `line` CLI と MCP サーバー
- `types`（`@evex-dev/linejs-types`）— LINE の型・列挙

---

## 既知の制限 / Known limitations

誇張しないために、未解決のものを明記します。

- **PT127 FEC のペイロード形式は推測。** 伴走ストリーム自体は実装済み
  （XOR / 冗長コピー、受信復元あり）ですが、公式アプリの PT127
  ペイロード仕様は未確定（キャプチャでは SRTP 暗号化済みバイト列しか
  見えない）ため、形式は発明したものです。ネイティブ相手が受け入れるか
  無視するか、SSRC 関係・seq 空間・送信周期は実機未確認です。
- **決め手パッチは未分離。** グループ通話送信は上記 4 修正の「全部入り」で
  成功を確認したもので、どれが決め手か（単独で十分か）は切り分けていません。
  個別オン/オフ（`groupNativeShapeFixes`）と `--ablation` 検証は用意したので、
  実機で 1 つずつ切る検証が次です。
- **E2EE 鍵移行は実アカウント未確認。** `/EKBS4` のパスと情報取得 API の
  成功、鍵 blob 診断、V1 / Lifetime の移行フロー実装までは済んでいますが、
  実アカウントでの移行完走は未確認です。パスワード factor 導出、
  証明書 urlHashList から SGX 証明書への解決、Lifetime 復元の
  transport・応答形状は推測としてコード内に明記しています。
  誤 PIN で永久ロックの危険があるため、複数候補の試行は
  明示 opt-in（`allowMultipleRestoreAttempts`）必須です。
- **複数アカウントの同時ログインは実機未検証。** 分離とキャッシュは
  モックストレージで検証済みですが、2 アカウント同時接続・通話は
  未確認です。
- 検証は主に 1 アカウント構成・1 グループでの実機確認です。
  全デバイス・全条件での動作を保証するものではありません。

---

## 注意書き / Disclaimer

- これは LINE 公式とは無関係の**非公式**ライブラリの非公式フォークです。
- 利用は**自己責任**でお願いします。LINE の利用規約に反する使い方をすると、
  アカウント制限・停止の対象になる可能性があります。規約を確認のうえ、
  自分のアカウント・自分の責任の範囲で使ってください。
- 認証トークン、ストレージ、個人の MID、通話ルートや鍵素材は公開しないでください。

---

## 開発 / Development

```sh
pnpm install
pnpm run build
pnpm run check
pnpm test
# グループ通話のパケット形状検証（アカウント不要）
pnpm exec tsx scripts/verify-group-call-shape.ts --strict
```

## AI使用について / AI-assisted development

このプロジェクトの調査・実装・検証・ドキュメント作成は、AIアシスタント
（Muse）の支援を受けて開発しています。実機検証と最終判断は人間が行っています。

> Development of this project (investigation, implementation, verification,
> and documentation) is AI-assisted (Muse). Live-device verification and
> final decisions are done by a human.

## クレジット / Credits

- Upstream: [evex-dev/linejs](https://github.com/evex-dev/linejs)
  - Owner & Developer: [Piloking](https://github.com/piloking)
  - Developer: [EdamAme-x](https://github.com/EdamAme-x)
  - Developer: [MocA-Love](https://github.com/MocA-Love)
  - Developer: [Hafusun](https://github.com/hafusun)
- 参考: [DeachSword/CHRLINE](https://github.com/DeachSword/CHRLINE) ほか upstream README の References 参照
- このフォークの改良: taniniya（グループ通話送信・音質改善・E2EE 調査）
- パッチ提供: 黑蘿 アメジスト（PT127 FEC・E2EE 鍵バックアップ復元・マルチアカウント管理ほか。ありがとうございます！）

ライセンスは MIT です。詳細は [LICENSE](https://github.com/taniniya/linejs-improved/blob/main/LICENSE) を参照してください。
