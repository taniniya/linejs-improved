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
//   /record             グループ通話に参加して録音開始 (録音中に再送で停止)
//   /recordstop         録音停止して音声ファイル (m4a) をチャットに送信
//
// 録音の仕様:
//   受信メディアをSSRCごとにデコードし、RTPタイムスタンプで整列して
//   1トラックにミックスする。欠落区間は無音。Bot自身の /voice 再生音は
//   サーバーから戻ってこないため録音には入らない (相手の声のみ)。
//
// 環境変数:
//   VOICEVOX_URL          既定 http://127.0.0.1:50021
//   VOICE_ALLOWED_CHATS   許可chatMidカンマ区切り (既定 CWzW5f)
//   VOICE_STORAGE_FILE    セッションファイル (既定 ~/linejs-improved/live-storage.json)
//   VOICE_SETTINGS_FILE   話者設定の保存先 (既定 ~/linejs-improved/voice-settings.json)
//   VOICE_MAX_CHARS       読み上げ上限文字数 (既定 200)
//   VOICE_IDLE_LEAVE_MS   再生後この時間コマンドがなければ退出 (既定 45000)
//   RECORD_MAX_MS         録音上限ミリ秒 (既定 1800000 = 30分、自動停止して送信)
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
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
const RECORD_MAX_MS = Number(process.env.RECORD_MAX_MS || 30 * 60 * 1000);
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

// ---- 録音 ----
// 受信payloadは [prefix 1B][Opus]。公式アプリからはEAS2ペア形式
// [prefix][TOC 0x7b=config15 code3][0x82/0x02][40ms分] で届く
// (実測: PT120, ts step 1920)。config>=16 の場合はSADを除いて
// 標準code-3パケットに戻す。
function depacketize(payload) {
  const p = Buffer.from(payload);
  if (p.length < 3) return null;
  const toc = p[1];
  if ((toc & 3) === 3 && (p[2] === 0x02 || p[2] === 0x82)) {
    const config = toc >> 3;
    if (config >= 16 && p.length > 4) {
      return Buffer.concat([p.subarray(1, 3), p.subarray(4)]);
    }
    return p.subarray(1);
  }
  return p.subarray(1);
}

class Recorder {
  constructor(chatMid, startedBy) {
    this.chatMid = chatMid;
    this.startedBy = startedBy;
    this.startedAt = Date.now();
    this.frames = []; // { pos: サンプル位置, samples: Int16Array }
    this.ssrcs = new Map(); // ssrc -> { dec, firstTs, basePos }
    this.packets = 0;
    this.decoded = 0;
    this.errors = 0;
    this.pts = {};
    this.frameLens = {};
    this.tsDeltas = {};
    this.seqDeltas = {};
    this.heads = {};
    this.dump = [];
  }
  async init() {
    codecs ??= await opusCodecFactory();
  }
  push(media) {
    this.packets++;
    this.pts[media.payloadType] = (this.pts[media.payloadType] || 0) + 1;
    const head = [...Buffer.from(media.payload).subarray(0, 3)]
      .map((b) => b.toString(16).padStart(2, "0")).join(" ");
    this.heads[head] = (this.heads[head] || 0) + 1;
    if (process.env.RECORD_DUMP) {
      this.dump.push({
        atMs: Date.now() - this.startedAt, pt: media.payloadType,
        seq: media.seq, ts: media.timestamp, ssrc: media.ssrc,
        payload: Buffer.from(media.payload).toString("base64"),
      });
    }
    const opus = depacketize(media.payload);
    if (!opus) { this.errors++; return; }
    let st = this.ssrcs.get(media.ssrc);
    if (!st) {
      st = {
        dec: codecs.newDecoder({ sampleRate: 48000, channels: 1 }),
        firstTs: media.timestamp,
        // 最初のフレームは録音開始からの経過位置に置く
        basePos: Math.floor((Date.now() - this.startedAt) * 48),
      };
      this.ssrcs.set(media.ssrc, st);
    }
    if (st.lastTs !== undefined) {
      const d = (media.timestamp - st.lastTs) | 0;
      this.tsDeltas[d] = (this.tsDeltas[d] || 0) + 1;
      const ds = (media.seq - st.lastSeq) & 0xffff;
      this.seqDeltas[ds] = (this.seqDeltas[ds] || 0) + 1;
    }
    st.lastTs = media.timestamp;
    st.lastSeq = media.seq;
    let frame;
    try {
      frame = st.dec.decode(opus);
    } catch {
      this.errors++;
      return;
    }
    if (!frame?.samples?.length) { this.errors++; return; }
    // RTPタイムスタンプ (48kHz) で整列。u32ラップは符号付き差分で吸収。
    const delta = (media.timestamp - st.firstTs) | 0;
    const pos = st.basePos + delta;
    if (pos < 0 || pos > (RECORD_MAX_MS / 1000) * 48000) return;
    this.frameLens[frame.samples.length] =
      (this.frameLens[frame.samples.length] || 0) + 1;
    this.frames.push({ pos, samples: Int16Array.from(frame.samples) });
    this.decoded++;
  }
  finish() {
    for (const st of this.ssrcs.values()) st.dec.close?.();
    const elapsedMs = Date.now() - this.startedAt;
    let total = Math.floor(elapsedMs * 48);
    for (const f of this.frames) total = Math.max(total, f.pos + f.samples.length);
    total = Math.min(total, Math.ceil(RECORD_MAX_MS / 1000) * 48000);
    const mix = new Float32Array(total);
    for (const f of this.frames) {
      const n = Math.min(f.samples.length, total - f.pos);
      for (let i = 0; i < n; i++) mix[f.pos + i] += f.samples[i];
    }
    const pcm = new Int16Array(total);
    let peak = 0, clip = 0, sumSq = 0, zc = 0;
    for (let i = 0; i < total; i++) {
      const v = Math.max(-32768, Math.min(32767, Math.round(mix[i])));
      pcm[i] = v;
      if (Math.abs(v) > peak) peak = Math.abs(v);
      if (Math.abs(mix[i]) > 32767) clip++;
      sumSq += v * v;
      if (i && (v >= 0) !== (pcm[i - 1] >= 0)) zc++;
    }
    // 同一SSRC内でフレームが重なっていないか (整列バグ検出)
    let overlap = 0;
    const sorted = [...this.frames].sort((a, b) => a.pos - b.pos);
    for (let i = 1; i < sorted.length; i++) {
      if (sorted[i].pos < sorted[i - 1].pos + sorted[i - 1].samples.length) overlap++;
    }
    this.diag = {
      frameLens: this.frameLens, tsDeltas: this.tsDeltas,
      seqDeltas: this.seqDeltas, heads: this.heads,
      overlap, clip, rms: Math.round(Math.sqrt(sumSq / Math.max(total, 1))),
      zcPerSec: Math.round(zc / Math.max(total / 48000, 0.01)),
    };
    if (process.env.RECORD_DUMP && this.dump.length) {
      const dumpPath = path.join(process.env.HOME, "linejs-improved/record-dump.jsonl");
      fs.writeFileSync(dumpPath,
        this.dump.map((d) => JSON.stringify(d)).join("\n") + "\n", { mode: 0o600 });
    }
    return { pcm, durationMs: Math.round((total / 48000) * 1000), peak };
  }
}

function pcmToWav(pcm) {
  const wav = Buffer.alloc(44 + pcm.length * 2);
  wav.write("RIFF", 0); wav.writeUInt32LE(36 + pcm.length * 2, 4);
  wav.write("WAVE", 8); wav.write("fmt ", 12);
  wav.writeUInt32LE(16, 16); wav.writeUInt16LE(1, 20); wav.writeUInt16LE(1, 22);
  wav.writeUInt32LE(48000, 24); wav.writeUInt32LE(96000, 28);
  wav.writeUInt16LE(2, 32); wav.writeUInt16LE(16, 34);
  wav.write("data", 36); wav.writeUInt32LE(pcm.length * 2, 40);
  for (let i = 0; i < pcm.length; i++) wav.writeInt16LE(pcm[i], 44 + i * 2);
  return wav;
}

function wavToM4a(wavBuf) {
  return new Promise((resolve, reject) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "voice-record-"));
    const wavPath = path.join(dir, "in.wav");
    const m4aPath = path.join(dir, "out.m4a");
    fs.writeFileSync(wavPath, wavBuf);
    execFile("ffmpeg",
      ["-y", "-i", wavPath, "-c:a", "aac", "-b:a", "64k", "-ac", "1", m4aPath],
      { timeout: 120000 },
      (err) => {
        try {
          if (err) return reject(err);
          resolve(fs.readFileSync(m4aPath));
        } catch (e) { reject(e); }
        finally { fs.rmSync(dir, { recursive: true, force: true }); }
      });
  });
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

// ---- 録音自己テスト (LINE接続なし) ----
// 合成音をEAS2ペア形式と公式アプリ形式 (prefix 0x90 + 20ms単フレーム) の
// 両方で Recorder に流し、ミックス結果の長さと音量を確認する。
if (process.argv[2] === "--selftest-record") {
  const wav = await synthesize("録音テストです。聞こえますか。", DEFAULT_SPEAKER.id);
  const pcm = wavToPcm48k(wav);
  for (const mode of ["eas2", "native"]) {
    const recorder = new Recorder("selftest", "selftest");
    await recorder.init();
    if (mode === "eas2") {
      const packets = await pcmToGroupPackets(pcm);
      packets.forEach((payload, i) => recorder.push({
        payload, payloadType: 111, seq: i, timestamp: i * 1920, ssrc: 1, marker: false,
      }));
    } else {
      codecs ??= await opusCodecFactory();
      const enc = codecs.newEncoder({
        sampleRate: 48000, channels: 1, frameDurationMs: 20,
        bandwidth: "superwideband", signal: "music",
        bitrate: 32000, vbr: true, application: "audio",
      });
      let i = 0;
      for (let off = 0; off < pcm.length; off += 960, i++) {
        const chunk = new Int16Array(960);
        chunk.set(pcm.subarray(off, off + 960));
        const pkt = enc.encode({ samples: chunk, sampleRate: 48000, channels: 1 });
        if (pkt) {
          recorder.push({
            payload: Buffer.concat([Buffer.from([0x90]), Buffer.from(pkt)]),
            payloadType: 111, seq: i, timestamp: i * 960, ssrc: 2, marker: false,
          });
        }
      }
      enc.close?.();
    }
    const { pcm: out, durationMs, peak } = recorder.finish();
    const m4a = await wavToM4a(pcmToWav(out));
    log(`record selftest ${mode}: packets=${recorder.packets} decoded=${recorder.decoded} ` +
      `errors=${recorder.errors} duration=${(durationMs / 1000).toFixed(2)}s peak=${peak} m4a=${m4a.length}B`);
    if (recorder.decoded === 0 || peak === 0) process.exit(1);
  }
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
let session = null; // { chatMid, transport, idleTimer, recorder, recvStats }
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
  // 受信品質の内訳 (PTごと) を数える。media_decrypt_fail の正体切り分け用。
  const recvStats = { ok: {}, fail: {}, rtcpSkip: 0 };
  const transport = new PlanetTransport({
    localMid: prof.mid, mediaKeyMode: "audio-secret-sender",
    debug: (e) => {
      if (e.type === "media_recv") {
        recvStats.ok[e.payloadType] = (recvStats.ok[e.payloadType] || 0) + 1;
      } else if (e.type === "media_decrypt_fail") {
        const pt = e.rtpPayloadType ?? "?";
        recvStats.fail[pt] = (recvStats.fail[pt] || 0) + 1;
      } else if (e.type === "media_rtcp_skip") {
        recvStats.rtcpSkip++;
      }
    },
  });
  await transport.connect({ route });
  const joined = await transport.joinGroupDetailed({ roomId: chatMid });
  if (!joined.mediaReady) {
    try { await transport.close(); } catch {}
    throw new Error("通話メディアが確立しなかった");
  }
  session = { chatMid, transport, idleTimer: null, recorder: null, recvStats };
  const s = session;
  (async () => {
    try {
      for await (const media of transport.receiveDetailed()) {
        s.recorder?.push(media);
      }
    } catch {}
    // 通話が切れたら録音中でもファイルを送って片付ける
    if (s.recorder) void stopRecording(s, "通話が終了したため").catch(() => {});
  })();
  log(`joined group call ${chatMid} (online was ${online})`);
  return session;
}

async function closeSession() {
  if (!session) return;
  clearTimeout(session.idleTimer);
  const s = session;
  session = null;
  if (s.recorder) await stopRecording(s, "退出のため").catch(() => {});
  try { await s.transport.close(); } catch {}
  log(`left group call ${s.chatMid}`);
}

function scheduleIdleLeave() {
  if (!session || session.recorder) return;
  clearTimeout(session.idleTimer);
  session.idleTimer = setTimeout(() => { void closeSession(); }, IDLE_LEAVE_MS);
}

async function sendAudioFile(chatMid, buf, filename, mime, durationMs) {
  try {
    await base.obs.uploadMediaByE2EE({
      to: chatMid, data: new Blob([buf], { type: mime }),
      oType: "audio", filename, durationMs,
    });
  } catch (e) {
    // 平文グループ (公式アカウント入り) ではE2EEアップロードが落ちるため平文で送る
    log(`audio E2EE send failed, falling back to plain: ${String(e.message || e).slice(0, 120)}`);
    await base.obs.uploadObjTalk(
      chatMid, "audio", new Blob([buf], { type: mime }),
      undefined, filename, durationMs,
    );
  }
}

let recordTimer = null;
async function startRecording(chatMid, userMid) {
  const s = await ensureSession(chatMid);
  if (s.recorder) return false;
  const recorder = new Recorder(chatMid, userMid);
  await recorder.init();
  s.recorder = recorder;
  clearTimeout(s.idleTimer);
  recordTimer = setTimeout(() => {
    void stopRecording(s, `上限${Math.round(RECORD_MAX_MS / 60000)}分に達したため`)
      .catch((e) => log(`record auto-stop failed: ${e.message || e}`));
  }, RECORD_MAX_MS);
  log(`/record start in ${chatMid} by ${userMid}`);
  return true;
}

async function stopRecording(s, reason = "") {
  const recorder = s.recorder;
  if (!recorder) return false;
  s.recorder = null;
  clearTimeout(recordTimer);
  const { pcm, durationMs, peak } = recorder.finish();
  const sec = (durationMs / 1000).toFixed(1);
  const stats =
    `受信${recorder.packets}パケット/デコード${recorder.decoded}` +
    `/エラー${recorder.errors}/話者${recorder.ssrcs.size}人` +
    `/PT${JSON.stringify(recorder.pts)}` +
    `/復号成功${JSON.stringify(s.recvStats.ok)}` +
    `/復号失敗${JSON.stringify(s.recvStats.fail)}` +
    `/RTCPスキップ${s.recvStats.rtcpSkip}`;
  log(`/record stop (${reason}) ${sec}s peak=${peak} ${stats}`);
  log(`/record diag ${JSON.stringify(recorder.diag)}`);
  scheduleIdleLeave();
  if (recorder.decoded === 0) {
    await sendText(s.chatMid,
      `録音を止めたけど、音声パケットが1つもデコードできなかった（${sec}秒）。${stats}`);
    return true;
  }
  const stamp = new Date(recorder.startedAt)
    .toLocaleString("sv-SE", { timeZone: "Asia/Tokyo" })
    .replace(/[-: ]/g, "").slice(0, 14);
  const wav = pcmToWav(pcm);
  let buf = wav, filename = `record-${stamp}.wav`, mime = "audio/wav";
  try {
    buf = await wavToM4a(wav);
    filename = `record-${stamp}.m4a`;
    mime = "audio/mp4";
  } catch (e) {
    log(`ffmpeg m4a conversion failed, sending wav: ${e.message || e}`);
  }
  await sendAudioFile(s.chatMid, buf, filename, mime, durationMs);
  await sendText(s.chatMid,
    `録音おわり${reason ? `（${reason}）` : ""}: ${sec}秒、${filename} を送ったよ。${stats}`);
  return true;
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
log("voice-bot listening (/voice, /set, /voicestop, /record, /recordstop)");
// 自動往復テスト用: RECORD_AUTOTEST_CHAT=<chatMid> RECORD_AUTOTEST_SEC=<秒>
// 起動直後にそのグループ通話で録音を開始し、指定秒後に停止して送信する。
if (process.env.RECORD_AUTOTEST_CHAT) {
  const chatMid = process.env.RECORD_AUTOTEST_CHAT;
  const sec = Number(process.env.RECORD_AUTOTEST_SEC || 15);
  setTimeout(() => {
    void (async () => {
      try {
        await startRecording(chatMid, "autotest");
        log(`autotest recording ${sec}s in ${chatMid}`);
        await sleep(sec * 1000);
        if (session?.recorder) await stopRecording(session, "autotest");
      } catch (e) {
        log(`autotest failed: ${e.message || e}`);
      }
    })();
  }, 1000);
}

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
  if (text === "/record" || text === "/recordstop") {
    const recording = session?.chatMid === chatMid && session.recorder;
    if (text === "/recordstop" || recording) {
      if (!recording) {
        await sendText(chatMid, "いま録音してないよ。/record で開始");
        return;
      }
      await stopRecording(session);
      return;
    }
    try {
      await startRecording(chatMid, userMid);
      await sendText(chatMid,
        `録音開始したよ（上限${Math.round(RECORD_MAX_MS / 60000)}分）。` +
        `止めるときは /recordstop か /record をもう一度。Botの読み上げ音は録音に入らないよ`);
    } catch (e) {
      log(`/record start failed: ${e.message || e}`);
      await sendText(chatMid, `録音開始に失敗: ${String(e.message || e).slice(0, 100)}`);
    }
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
