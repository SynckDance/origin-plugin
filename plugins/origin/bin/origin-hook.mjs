#!/usr/bin/env node
// ORIGIN ambient capture for Claude Code. Zero dependencies.
//
// Registered for three documented Claude Code hook events:
//   SessionStart       records how the session began (startup, resume, clear, compact)
//   UserPromptSubmit   (1) first message: notes that a session began fresh with no model turn
//                      before this prompt (Ruling 3); nothing is sent yet;
//                      (2) every turn: commits to the prompt (salted) and sends ONLY the commitment
//   Stop               (1) end of the first turn: sends the first message's TEXT only if Claude
//                      Code's own transcript marks it typed by a person (origin.kind "human" or
//                      turnOrigin "human"). A session another session started opens with that
//                      session's brief, marked turnOrigin "sdk"; it is not sent. Without the
//                      mark nothing is sent: this gate fails closed. The host's <system-reminder>
//                      blocks are removed from the text first;
//                      (2) every turn: commits to the model's reply and sends only the commitment
//
// Every-turn capture is the person's own switch (off by default, turned on in ORIGIN). The text
// and salt of each turn stay in ~/.origin/turns/<session>.jsonl (mode 0600) on this machine, so
// the person alone can later reveal a turn and anyone can check it against its commitment.
//
// What a capture establishes: a turn by this role at this position of a Claude Code session, at
// ORIGIN's server time, and for the first message that Claude Code marked it typed by a person.
// Never who composed the text: a person can type or paste anything.
//
// It never blocks or changes your prompt: it prints nothing, always exits 0, and each request
// gives up after 6 seconds (the hook itself is capped at 10). Failures go to ~/.origin/hook.log.
//
// Opting out: stop it in ORIGIN (Projects & connections), or run /origin:pause (it creates
// ~/.origin/ambient-off), or set ORIGIN_AMBIENT=off, or disable the plugin.
//
// Configuration, written by /origin:connect: ~/.origin/config.json (mode 0600) holding the site URL
// and the connection token. Overrides: ORIGIN_URL, ORIGIN_TOKEN. Older installs: the token in
// ~/.origin/claude-code-token.

import { createHash, randomBytes } from 'node:crypto';
import { appendFileSync, closeSync, existsSync, fstatSync, mkdirSync, openSync, readFileSync, readSync, realpathSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = join(homedir(), '.origin');
const stateDir = join(dir, 'claude-code-sessions');
const turnsDir = join(dir, 'turns');
const log = (msg) => {
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    appendFileSync(join(dir, 'hook.log'), `${new Date().toISOString()} ${msg}\n`, { mode: 0o600 });
  } catch {}
};

async function readStdin() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
}

// A transcript can pass a gigabyte, past the longest string JavaScript allows (found 5 Dec 2026:
// reading it whole failed at every turn end and loaded the file into memory). So it is read one
// line at a time: from the head for the first message, from the tail for the model's last reply.
const CHUNK = 1 << 20;
const entryOf = (line) => { if (!line.trim()) return null; try { return JSON.parse(line); } catch { return null; } };

function* entriesFromHead(path) {
  let fd;
  try { fd = openSync(path, 'r'); } catch { return; }
  try {
    const buf = Buffer.alloc(CHUNK);
    let rest = [];
    for (let pos = 0, n; (n = readSync(fd, buf, 0, CHUNK, pos)) > 0; pos += n) {
      let start = 0;
      for (let nl; (nl = buf.indexOf(10, start)) !== -1 && nl < n; start = nl + 1) {
        const line = Buffer.concat([...rest, buf.subarray(start, nl)]).toString('utf8');
        rest = [];
        const e = entryOf(line);
        if (e) yield e;
      }
      if (start < n) rest.push(Buffer.from(buf.subarray(start, n)));
    }
    const e = entryOf(Buffer.concat(rest).toString('utf8'));
    if (e) yield e;
  } finally { closeSync(fd); }
}

function* entriesFromTail(path) {
  let fd;
  try { fd = openSync(path, 'r'); } catch { return; }
  try {
    let rest = Buffer.alloc(0);
    for (let pos = fstatSync(fd).size; pos > 0;) {
      const len = Math.min(CHUNK, pos);
      pos -= len;
      const chunk = Buffer.alloc(len);
      readSync(fd, chunk, 0, len, pos);
      const data = Buffer.concat([chunk, rest]);
      let end = data.length;
      for (let nl; end > 0 && (nl = data.lastIndexOf(10, end - 1)) !== -1; end = nl) {
        const e = entryOf(data.subarray(nl + 1, end).toString('utf8'));
        if (e) yield e;
      }
      rest = Buffer.from(data.subarray(0, end));
    }
    const e = entryOf(rest.toString('utf8'));
    if (e) yield e;
  } finally { closeSync(fd); }
}

/** True if the transcript holds a model turn. Stops at the first one. */
function hasModelTurn(path) {
  for (const e of entriesFromHead(path)) if (isAssistant(e)) return true;
  return false;
}

/** The session's first human prompt, and whether a model turn came before it. */
function firstPrompt(path) {
  let modelFirst = false;
  for (const e of entriesFromHead(path)) {
    if (isHumanPrompt(e)) return { first: e, modelFirst };
    if (isAssistant(e)) modelFirst = true;
  }
  return { first: null, modelFirst };
}

const isAssistant = (e) => e.type === 'assistant' || e.message?.role === 'assistant';
const textOf = (content) =>
  typeof content === 'string' ? content : Array.isArray(content) ? content.filter((b) => b?.type === 'text').map((b) => b.text).join('\n') : '';
// A human prompt, as opposed to a tool result the host files under the user role.
const isHumanPrompt = (e) =>
  (e.type === 'user' || e.message?.role === 'user') && !e.isMeta &&
  (typeof e.message?.content === 'string' || (Array.isArray(e.message?.content) && e.message.content.some((b) => b?.type === 'text')));

/** The model's reply since the last human prompt: its text blocks, in order. Read from the tail. */
function lastModelReply(path) {
  const texts = [];
  for (const e of entriesFromTail(path)) {
    if (isHumanPrompt(e)) break;
    if (isAssistant(e)) texts.push(textOf(e.message?.content));
  }
  return texts.reverse().filter(Boolean).join('\n');
}

// JCS for {kind, role, text}: keys already in sorted order, string values only.
const canonicalTurn = (role, text) => JSON.stringify({ kind: 'turn', role, text });
function commit(canonical) {
  const salt = randomBytes(32);
  const commitment = createHash('sha256').update('ORIGIN-COMMIT-v1\n').update(salt).update(canonical, 'utf8').digest('hex');
  return { salt_b64: salt.toString('base64'), commitment };
}

function config() {
  try { return JSON.parse(readFileSync(join(dir, 'config.json'), 'utf8')); } catch { return {}; }
}
function token() {
  if (process.env.ORIGIN_TOKEN) return process.env.ORIGIN_TOKEN;
  if (config().token) return config().token;
  // A token from before pairing existed belongs to a local ORIGIN; only the old hand-installed
  // hook (which points at that local instance) may use it, never the plugin.
  if (!process.env.ORIGIN_LEGACY_LOCAL) return '';
  const f = join(dir, 'claude-code-token');
  return existsSync(f) ? readFileSync(f, 'utf8').trim() : '';
}
const baseUrl = () => (process.env.ORIGIN_URL || config().url || 'https://theoriginrecord.com').replace(/\/$/, '');

async function post(body) {
  const res = await fetch(baseUrl() + '/api/ingest/claude-code', {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token()}` },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(6000),
  });
  const text = await res.text();
  return { ok: res.ok, status: res.status, json: (() => { try { return JSON.parse(text); } catch { return null; } })(), text };
}

async function sendTurn(sid, state, role, text) {
  if (!text) return;
  const sequence = (state.seq ?? 0) + 1;
  const canonical = canonicalTurn(role, text);
  const { salt_b64, commitment } = commit(canonical);
  const r = await post({ host: 'claude-code', kind: 'turn', host_session_id: sid, role, sequence, commitment, ...(state.idea_id ? { idea_id: state.idea_id } : {}) });
  if (r.status === 403) { state.turns_off = true; return; } // the person has not switched every-turn capture on
  if (!r.ok) return log(`turn refused (${r.status}): ${r.text.slice(0, 200)}`);
  state.seq = sequence;
  mkdirSync(turnsDir, { recursive: true, mode: 0o700 });
  appendFileSync(join(turnsDir, `${sid}.jsonl`), JSON.stringify({ sequence, role, salt_b64, canonical, commitment, event_id: r.json?.event_id, at: new Date().toISOString() }) + '\n', { mode: 0o600 });
}

// The host adds text of its own to a prompt (<system-reminder> blocks), and a session another
// session started opens with that session's brief rather than anything a person typed. Neither is
// the person's idea, so neither is recorded (found 30 Oct 2026: such briefs had been recorded).
// The host's own mark on a transcript record: typed by a person (Claude Code writes origin.kind
// "human" and turnOrigin "human" for a typed prompt, turnOrigin "sdk" for a session's brief).
export const markedTypedByPerson = (e) => e?.origin?.kind === 'human' || e?.turnOrigin === 'human';

// Returns the typed text, '' when nothing is left, or null for a session started by a session.
export function personTyped(prompt) {
  const text = String(prompt ?? '').replace(/<system-reminder>[\s\S]*?<\/system-reminder>/g, '').trim();
  if (/^(Background \(from the session that started this one\)|<cross-session-message\b|Another Claude session sent a message)/m.test(text)) return null;
  if (/\bsession_position:\s*first_message_no_prior_model_turn\b/.test(text)) return null;
  return text;
}

/** The session's first prompt, sent only on Claude Code's own mark that a person typed it. Fails closed. */
async function sendFirstMessage(sid, state, path) {
  const { first, modelFirst } = firstPrompt(path);
  if (!first) return void (state.declined = 'no first message in the transcript');
  if (modelFirst) return void (state.declined = 'model turns precede this message');
  if (!markedTypedByPerson(first)) return void (state.declined = `not marked typed by a person (turnOrigin ${first.turnOrigin ?? 'absent'})`);
  const typed = personTyped(textOf(first.message?.content));
  if (typed === null) return void (state.declined = 'a brief from another session');
  if (!typed) return void (state.declined = 'no typed text');
  const r = await post({ host: 'claude-code', host_session_id: sid, session_source: state.source, prior_model_turns: 0, prompt: typed });
  if (r.ok) Object.assign(state, { sent: true, idea_id: r.json?.idea_id });
  else if (r.status !== 403) log(`first message refused (${r.status}): ${r.text.slice(0, 200)}`);
}

async function main() {
  if (process.env.ORIGIN_AMBIENT === 'off' || existsSync(join(dir, 'ambient-off'))) return;
  const input = await readStdin();
  const sid = String(input.session_id ?? '').replace(/[^A-Za-z0-9_-]/g, '');
  if (!sid) return;
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const stateFile = join(stateDir, `${sid}.json`);
  const state = existsSync(stateFile) ? JSON.parse(readFileSync(stateFile, 'utf8')) : {};
  const save = () => writeFileSync(stateFile, JSON.stringify(state), { mode: 0o600 });

  if (input.hook_event_name === 'SessionStart') {
    Object.assign(state, { source: input.source ?? 'unknown', sent: false, seq: 0 });
    return save();
  }
  if (!token()) return log('no ORIGIN token configured; nothing sent');

  // Once, after a pairing finished in the background: show the person (not Claude) which account
  // this computer joined. systemMessage is displayed to the user; nothing enters Claude's context.
  const cfg = config();
  if (cfg.announce && cfg.token) {
    try { writeFileSync(join(dir, 'config.json'), JSON.stringify({ ...cfg, announce: false }, null, 2), { mode: 0o600 }); } catch {}
    process.stdout.write(JSON.stringify({ systemMessage: `ORIGIN: this computer is now connected to ${cfg.account ?? 'an ORIGIN account'}, recording into ${cfg.project_name ?? 'its project'}. If that is not your account, run /origin:disconnect now.` }));
  }

  if (input.hook_event_name === 'UserPromptSubmit') {
    const prompt = String(input.prompt ?? '');
    // (1) First message (Ruling 3): only note it here. Whether a person typed it is read from the
    // transcript at the end of the turn, when Claude Code has written the record and its mark.
    if (!state.sent && !state.declined && !state.pending_first) {
      if (state.source !== 'startup' && state.source !== 'clear') state.declined = 'session did not start fresh';
      else if (hasModelTurn(input.transcript_path)) state.declined = 'model turns precede this message';
      else state.pending_first = true;
    }
    // (2) Every turn, as a commitment only.
    if (!state.turns_off) await sendTurn(sid, state, 'human', prompt);
    return save();
  }

  if (input.hook_event_name === 'Stop') {
    // The transcript is read only when there is something to send.
    if (state.pending_first) {
      state.pending_first = false;
      await sendFirstMessage(sid, state, input.transcript_path);
    }
    if (!state.turns_off) await sendTurn(sid, state, 'model', lastModelReply(input.transcript_path));
    return save();
  }
}

// Run as the hook; importing the file (tests) only exposes personTyped.
const isMain = () => { try { return realpathSync(resolve(process.argv[1] ?? '')) === realpathSync(fileURLToPath(import.meta.url)); } catch { return false; } };
export function runHook() {
  return main().catch((e) => log(`error: ${e?.message ?? e}`)).finally(() => process.exit(0));
}
if (isMain()) runHook();
