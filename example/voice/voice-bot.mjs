// 試験用: /voice 読み上げBot (VOICEVOX -> グループ通話)
// linejs-improved フォークの試験機能。本番ブリッジには未投入。
//
// 使い方 (taniserver):
//   cd ~/linejs-improved && ~/node24/bin/node example/voice/voice-bot.mjs
//   自己テスト (LINE接続なし): node example/voice/voice-bot.mjs --selftest "こんにちは"
//
// コマンド (許可グループ内):
//   /voice <テキスト>   VOICEVOXで合成してグループ通話で読み上げ
//   /set                話者一覧を番号付きで表示。そのメッセージへ返信で番号を打つと切替
//   /set <番号>         番号で直接切替
//   /voicestop          キューを消して通話から退出
//
// 環境変数:
//   VOICEVOX_URL          既定 http://127.0.0.1:50021
//   VOICE_ALLOWED_CHATS   許可chatMidカンマ区切り (既定 CWzW5f)
//   VOICE_STORAGE_FILE    セッションファイル (既定 ~/linejs-improved/live-storage.json)
//   VOICE_SETTINGS_FILE   話者設定の保存先 (既定 ~/linejs-improved/voice-settings.json)
//   VOICE_MAX_CHARS       読み上げ上限文字数 (既定 200)
//   VOICE_IDLE_LEAVE_MS   再生後この時間コマンドがなければ退出 (既定 45000)
import fs from "node:fs";
import path from "node:path";
import { BaseClient } from "@evex-dev/linejs/base";
import { FileStorage } from "@evex-dev/linejs/storage";
import { Client } from "@evex-dev/linejs";
import {
  PlanetTransport,
  decodeWavSync,
  opusCodecFactory,
  packetizeNativeGroupOpusPairs,
  resampleLinear,
} from "@evex-dev/linejs/call";

const VOICEVOX_URL = process.env.VOICEVOX_URL || "http://127.0.0.1:50021";
const ALLOWED_CHATS = new Set(
  (process.env.VOICE_ALLOWED_CHATS || "cbe9820bac2138daec817c14bcb3bdaf1")
    .split(",").map((s) => s.trim()).filter(Boolean),
);
const STORAGE_FILE = process.env.VOICE_STORAGE_FILE ||
  path.join(process.env.HOME, "linejs-improved/live-storage.json");
const SETTINGS_FILE = process.env.VOICE_SETTINGS_FILE ||
  path.join(process.env.HOME, "linejs-improved/voice-settings.json");
const MAX_CHARS = Number(process.env.VOICE_MAX_CHARS || 200);
const IDLE_LEAVE_MS = Number(process.env.VOICE_IDLE_LEAVE_MS || 45000);
const DEFAULT_SPEAKER = { id: 3, name: "ずんだもん（ノーマル）" };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function log(msg) {
  console.log(`[${new Date().toLocaleString("sv-SE", { timeZone: "Asia/Tokyo" })}] ${msg}`);
}

// ---- 話者設定 (ユーザーごと、ファイル保持) ----
function loadSettings() {
  try { return JSON.parse(fs.readFileSync(SETTINGS_FILE, "utf8")); }
  catch { return { users: {} }; }
}
function saveSettings(s) {
  fs.writeFileSync(SETTINGS_FILE, JSON.stringify(s, null, 2), { mode: 0o600 });
}
const settings = loadSettings();
function speakerFor(userMid) {
  return settings.users[userMid] || DEFAULT_SPEAKER;
}

// ---- VOICEVOX ----
let speakerCache = null;
async function listSpeakers() {
  if (speakerCache) return speakerCache;
  const res = await fetch(`${VOICEVOX_URL}/speakers`);
  if (!res.ok) throw new Error(`VOICEVOX /speakers ${res.status}`);
  const data = await res.json();
  const flat = [];
  for (const sp of data) {
    // /set 一覧はノーマル系のみ（多すぎるため）。ノーマルが無い話者は先頭のtalkスタイル
    const talk = (sp.styles || []).filter((st) => !st.type || st.type.includes("talk"));
    const st = talk.find((t) => t.name === "ノーマル") || talk[0];
    if (!st) continue;
    flat.push({
      id: st.id,
      name: st.name === "ノーマル" ? sp.name : `${sp.name}（${st.name}）`,
    });
  }
  speakerCache = flat;
  return flat;
}

async function synthesize(text, speakerId) {
  const q = await fetch(
    `${VOICEVOX_URL}/audio_query?text=${encodeURIComponent(text)}&speaker=${speakerId}`,
    { method: "POST" },
  );
  if (!q.ok) throw new Error(`VOICEVOX /audio_query ${q.status}`);
  const query = await q.json();
  const s = await fetch(`${VOICEVOX_URL}/synthesis?speaker=${speakerId}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(query),
  });
  if (!s.ok) throw new Error(`VOICEVOX /synthesis ${s.status}`);
  return Buffer.from(await s.arrayBuffer());
}

// WAV -> 48kHz mono Int16 (前後に無音パディング)
function wavToPcm48k(wavBuf) {
  const wav = decodeWavSync(wavBuf);
  let samples = wav.samples;
  if (wav.channels > 1) {
    const mono = new Int16Array(Math.floor(samples.length / wav.channels));
    for (let i = 0; i < mono.length; i++) {
      let sum = 0;
      for (let c = 0; c < wav.channels; c++) sum += samples[i * wav.channels + c];
      mono[i] = Math.round(sum / wav.channels);
    }
    samples = mono;
  }
  if (wav.sampleRate !== 48000) {
    samples = resampleLinear(samples, wav.sampleRate, 48000, 1);
  }
  const pad = Math.floor(48000 * 0.4);
  // EAS2ペア化のため総サンプル数を40ms(1920)の倍数に揃える
  const total = Math.ceil((pad + samples.length + pad) / 1920) * 1920;
  const out = new Int16Array(total);
  out.set(samples, pad);
  return out;
}

let codecs = null;
async function pcmToGroupPackets(pcm) {
  codecs ??= await opusCodecFactory();
  const enc = codecs.newEncoder({
    sampleRate: 48000, channels: 1, frameDurationMs: 20,
    bandwidth: "superwideband", signal: "music",
    bitrate: 32000, vbr: true, application: "audio",
  });
  const packets = [], activity = [];
  for (let off = 0; off < pcm.length; off += 960) {
    const chunk = new Int16Array(960);
    chunk.set(pcm.subarray(off, off + 960));
    activity.push(chunk.some((v) => v !== 0));
    const pkt = enc.encode({ samples: chunk, sampleRate: 48000, channels: 1 });
    if (pkt) packets.push(Buffer.concat([Buffer.from([0]), Buffer.from(pkt)]));
  }
  enc.close?.();
  return packetizeNativeGroupOpusPairs(packets, { frameActivity: activity });
}

// ---- 自己テスト ----
if (process.argv[2] === "--selftest" || process.argv[2] === "--list-speakers") {
  const speakers = await listSpeakers();
  log(`VOICEVOX speakers: ${speakers.length} styles`);
  if (process.argv[2] === "--list-speakers") {
    speakers.forEach((s, i) => console.log(`${i + 1}. ${s.name} (id=${s.id})`));
    process.exit(0);
  }
  const text = process.argv[3] || "こんにちは、読み上げテストです。";
  const speakerId = Number(process.argv[4] || DEFAULT_SPEAKER.id);
  const t0 = Date.now();
  const wav = await synthesize(text, speakerId);
  const pcm = wavToPcm48k(wav);
  const packets = await pcmToGroupPackets(pcm);
  log(`synth ok: wav=${wav.length}B pcm=${(pcm.length / 48000).toFixed(2)}s packets=${packets.length} (${Date.now() - t0}ms)`);
  process.exit(0);
}

// ---- LINE接続 ----
const storage = new FileStorage(STORAGE_FILE);
const base = new BaseClient({ device: "DESKTOPWIN", storage, legy: { encrypted: false } });
const token = await storage.get(".auth");
await base.loginProcess.login({ authToken: token });
const client = new Client(base);
const prof = await base.talk.getProfile();
log(`voice-bot logged in as ${prof.displayName}, allowed chats: ${[...ALLOWED_CHATS].join(",")}`);
// 許可グループへの招待が未承諾なら承諾する (テストグループ用)
for (const chatMid of ALLOWED_CHATS) {
  try {
    await base.talk.acceptChatInvitation({ request: { reqSeq: 0, chatMid } });
    log(`accepted invitation to ${chatMid}`);
  } catch {}
}

async function sendText(chatMid, text, relatedMessageId) {
  const sent = await base.talk.sendMessage({
    to: chatMid, text,
    ...(relatedMessageId ? { relatedMessageId } : {}),
  });
  return sent;
}

// ---- 通話セッション管理 ----
let session = null; // { chatMid, transport, idleTimer }
const queue = [];
let processing = false;

async function ensureSession(chatMid) {
  if (session?.chatMid === chatMid) {
    clearTimeout(session.idleTimer);
    return session;
  }
  await closeSession();
  const state = await client.call.getGroupCall(chatMid);
  const online = state?.online === true;
  const route = await client.call.acquireGroupRoute({
    chatMid, mediaType: "AUDIO", isInitialHost: !online,
    capabilities: ["AUDIO", "VIDEO"],
  });
  const transport = new PlanetTransport({
    localMid: prof.mid, mediaKeyMode: "audio-secret-sender",
  });
  await transport.connect({ route });
  const joined = await transport.joinGroupDetailed({ roomId: chatMid });
  if (!joined.mediaReady) {
    try { await transport.close(); } catch {}
    throw new Error("通話メディアが確立しなかった");
  }
  session = { chatMid, transport, idleTimer: null };
  const s = session;
  (async () => {
    try {
      for await (const _media of transport.receiveDetailed()) {}
    } catch {}
  })();
  log(`joined group call ${chatMid} (online was ${online})`);
  return session;
}

async function closeSession() {
  if (!session) return;
  clearTimeout(session.idleTimer);
  const s = session;
  session = null;
  try { await s.transport.close(); } catch {}
  log(`left group call ${s.chatMid}`);
}

function scheduleIdleLeave() {
  if (!session) return;
  clearTimeout(session.idleTimer);
  session.idleTimer = setTimeout(() => { void closeSession(); }, IDLE_LEAVE_MS);
}

async function playPackets(transport, packets) {
  let sent = 0;
  let t0 = Date.now();
  for (const pkt of packets) {
    await transport.send(pkt, { timestampStep: 1920 });
    sent++;
    let wait = t0 + sent * 40 - Date.now();
    if (wait < -80) { t0 += -wait; wait = t0 + sent * 40 - Date.now(); }
    if (wait > 0) await sleep(wait);
  }
}

async function processQueue() {
  if (processing) return;
  processing = true;
  try {
    while (queue.length) {
      const item = queue.shift();
      try {
        const speaker = speakerFor(item.userMid);
        log(`/voice synth speaker=${speaker.id} chars=${item.text.length}`);
        const wav = await synthesize(item.text, speaker.id);
        const packets = await pcmToGroupPackets(wavToPcm48k(wav));
        const s = await ensureSession(item.chatMid);
        log(`/voice play ${packets.length} packets in ${item.chatMid}`);
        await playPackets(s.transport, packets);
        scheduleIdleLeave();
      } catch (e) {
        log(`/voice failed: ${e.message || e}`);
        await sendText(item.chatMid, `読み上げ失敗: ${String(e.message || e).slice(0, 100)}`)
          .catch(() => {});
        await closeSession();
      }
    }
  } finally {
    processing = false;
  }
}

// ---- /set ----
const pendingLists = new Map(); // sentMessageId -> { chatMid, entries, expiresAt }

async function handleSet(chatMid, userMid) {
  const speakers = await listSpeakers();
  const current = speakerFor(userMid);
  const lines = speakers.map((s, i) =>
    `${i + 1}. ${s.name}${s.id === current.id ? " ← 現在" : ""}`);
  const header =
    `VOICEVOX話者一覧（全${speakers.length}件）\n` +
    `現在の選択: ${current.name}${speakers.some((sp) => sp.id === current.id) ? "" : "（一覧外のスタイル、そのまま使えます）"}\n` +
    `この一覧のメッセージに返信で番号を打つと切り替わります（/set 番号 でも可）\n`;
  const CHUNK = 64;
  for (let i = 0; i < lines.length; i += CHUNK) {
    const body = (i === 0 ? header : "") + lines.slice(i, i + CHUNK).join("\n");
    const sent = await sendText(chatMid, body);
    if (sent?.id) {
      pendingLists.set(String(sent.id), {
        chatMid, entries: speakers, expiresAt: Date.now() + 30 * 60 * 1000,
      });
    }
  }
}

async function applySpeaker(chatMid, userMid, num, entries) {
  const picked = entries[num - 1];
  if (!picked) {
    await sendText(chatMid, `番号は1〜${entries.length}で指定してね`);
    return;
  }
  settings.users[userMid] = picked;
  saveSettings(settings);
  log(`/set user=${userMid} speaker=${picked.id} ${picked.name}`);
  await sendText(chatMid, `話者を「${picked.name}」に切り替えたよ。/voice で試してね`);
}

// ---- メッセージ処理 ----
client.on("message", (message) => {
  void handleMessage(message).catch((e) =>
    log(`handle error: ${e.message || e}`));
});
client.listen({ talk: true, square: false });
log("voice-bot listening (/voice, /set, /voicestop)");
async function handleMessage(message) {
  if (message.isMyMessage) return;
  const raw = message.raw;
  const chatMid = (message.to.type === "GROUP" || message.to.type === "ROOM")
    ? message.to.id : null;
  if (!chatMid || !ALLOWED_CHATS.has(chatMid)) return;
  const text = (message.text || "").trim();
  const userMid = message.from.id;
  if (!text) return;

  // /set 一覧への返信で番号
  const relatedId = raw.relatedMessageId ? String(raw.relatedMessageId) : null;
  if (relatedId && /^\d{1,3}$/.test(text)) {
    const pending = pendingLists.get(relatedId);
    if (pending && pending.chatMid === chatMid && pending.expiresAt > Date.now()) {
      await applySpeaker(chatMid, userMid, Number(text), pending.entries);
      return;
    }
  }

  if (text === "/set") {
    await handleSet(chatMid, userMid);
    return;
  }
  const setNum = text.match(/^\/set\s+(\d{1,3})$/);
  if (setNum) {
    await applySpeaker(chatMid, userMid, Number(setNum[1]), await listSpeakers());
    return;
  }
  if (text === "/voicestop") {
    queue.length = 0;
    await closeSession();
    await sendText(chatMid, "読み上げを止めて通話から退出したよ");
    return;
  }
  const voice = text.match(/^\/voice(?:\s+([\s\S]+))?$/);
  if (voice) {
    const body = (voice[1] || "").trim();
    if (!body) {
      await sendText(chatMid,
        `使い方: /voice しゃべらせたいこと（${MAX_CHARS}文字まで）\n` +
        `話者変更: /set（現在: ${speakerFor(userMid).name}）`);
      return;
    }
    if (body.length > MAX_CHARS) {
      await sendText(chatMid, `長すぎるよ（${body.length}文字、上限${MAX_CHARS}文字）`);
      return;
    }
    queue.push({ chatMid, userMid, text: body });
    if (queue.length > 1 || processing) {
      await sendText(chatMid, `キューに入れたよ（待ち${queue.length}件）`);
    }
    void processQueue();
  }
}

process.on("SIGTERM", () => { void closeSession().finally(() => process.exit(0)); });
process.on("SIGINT", () => { void closeSession().finally(() => process.exit(0)); });
