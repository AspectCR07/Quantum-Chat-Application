"use strict";
const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
};
const count = (n) => n.toLocaleString("en");
const percent = (x) => (100 * x).toFixed(1) + "%";

const WHY = {
  qber: "Too many errors on the quantum channel. Someone may be listening.",
  short_key: "Too noisy to make a safe key from this many qubits.",
  uncorrected: "The two keys could not be made identical.",
  timeout: "The other side stopped responding.",
  protocol: "The other side sent something unexpected.",
};
const STAGES = {
  start: "Sending qubits",
  sift: "Comparing bases",
  correct: "Correcting errors",
  sent: "Waiting for confirmation",
};

const token = location.hash.slice(1);
const items = new Map();
const circuits = new Map();
let state = { phase: "offline", blocks: [] };
let selected = null; // null follows the newest message
let socket = null;

function send(message) {
  if (socket && socket.readyState === WebSocket.OPEN) socket.send(JSON.stringify(message));
}

function connect() {
  socket = new WebSocket(`ws://${location.host}/ui`);
  socket.onopen = () => socket.send(JSON.stringify({ token }));
  socket.onmessage = (event) => receive(JSON.parse(event.data));
  socket.onclose = (event) => {
    if (event.code === 4401) {
      state = { ...state, phase: "locked" };
    } else {
      state = { ...state, phase: "offline" };
      setTimeout(connect, 1500);
    }
    showState();
  };
}

function receive(msg) {
  if (msg.t === "state") {
    state = msg;
    showError("");
    showState();
  } else if (msg.t === "history") {
    items.clear();
    circuits.clear();
    selected = null;
    $("log").replaceChildren();
    for (const item of msg.items) items.set(item.id, item);
    for (const item of msg.items) showItem(item);
    showEmpty();
    showInspector();
  } else if (msg.t === "item") {
    const isNew = !items.has(msg.item.id);
    items.set(msg.item.id, msg.item);
    if (isNew) selected = null;
    showItem(msg.item);
    showEmpty();
    markSelected();
    showInspector();
  } else if (msg.t === "circuit") {
    circuits.set(msg.id, msg.image);
    showInspector();
  } else if (msg.t === "error") {
    showError(msg.text);
  }
}

function showError(text) {
  $("error").textContent = text;
  $("start-error").textContent = text;
}

/* Screens */
function showState() {
  const { phase, detail } = state;
  const hasHistory = items.size > 0;
  const inChat = phase === "ready" || (hasHistory && !["idle", "offline", "locked"].includes(phase));
  $("gate-start").hidden = phase !== "idle";
  $("chat").hidden = !inChat;
  $("gate-wait").hidden = phase === "idle" || inChat;
  document.title = state.name ? `${state.name}: Quantum Secure Chat` : "Quantum Secure Chat";

  const screens = {
    connecting: ["Connecting", detail || "Reaching the relay."],
    waiting: ["Waiting for the other person", (detail ? detail + " " : "") + "Send them this invite through a channel you already trust. Anyone who has it can join in their place."],
    handshake: ["Agreeing on keys", "This takes a moment."],
    failed: ["The session was closed", detail],
    offline: ["Client not running", "Start it again from your terminal. This page reconnects by itself."],
    locked: ["This link has expired", "Open the newest link printed in your terminal."],
  };
  if (screens[phase]) [$("wait-title").textContent, $("wait-text").textContent] = screens[phase];
  $("wait-invite").hidden = phase !== "waiting";
  $("wait-actions").hidden = !["failed", "connecting"].includes(phase);
  $("invite-out").textContent = state.invite || "";

  $("me").textContent = `You are ${state.name || ""}`;
  $("peer").textContent = state.peer || "Not connected";
  const link = {
    ready: "Connected, end-to-end encrypted",
    waiting: detail || "Waiting for the other person",
    connecting: detail || "Connecting",
    handshake: "Agreeing on keys",
    failed: detail,
  };
  $("link").textContent = link[phase] || "";
  $("safety-code").textContent = state.safety || "";
  $("safety-toggle").disabled = !state.safety;
  if (!state.safety) toggleSafety(false);
  $("send").disabled = phase !== "ready";
  let again = $("again");
  if (phase === "failed" && inChat && !again) {
    again = el("button", "", "Reconnect");
    again.id = "again";
    again.onclick = () => send({ cmd: "reconnect" });
    $("safety-toggle").before(again);
  } else if (phase !== "failed" && again) {
    again.remove();
  }

  const block = $("block");
  if (block.options.length !== (state.blocks || []).length) {
    block.replaceChildren(...state.blocks.map((n) => new Option(count(n), n)));
  }
  if (state.block) block.value = state.block;
  showInspector();
}

function toggleSafety(open) {
  $("safety").hidden = !open;
  $("safety-toggle").setAttribute("aria-expanded", String(open));
}

/* Messages */
function showEmpty() {
  const log = $("log");
  const note = log.querySelector(".empty");
  if (items.size && note) note.remove();
  if (!items.size && !note) {
    log.append(el("li", "empty muted", "No messages yet. Sending one runs a new BB84 key exchange just for it."));
  }
}

function describe(item) {
  const r = item.report;
  if (item.status === "exchanging") return (r && STAGES[r.stage]) || "Waiting to send";
  if (item.status === "unconfirmed") return "Sent, but delivery was not confirmed.";
  if (item.status === "blocked") {
    const why = r && r.abort ? WHY[r.abort] : "Not connected.";
    return (item.mine ? "Not sent. " : "Stopped. ") + why;
  }
  return `${item.mine ? "Delivered" : "Received"} in ${count(r.ms)} ms`;
}

function showItem(item) {
  const log = $("log");
  const atEnd = log.scrollHeight - log.scrollTop - log.clientHeight < 80;
  const id = "m-" + item.id;
  const row = el("li", `msg ${item.status}${item.mine ? " mine" : ""}`);
  row.id = id;
  const placeholder = item.status === "blocked" ? "An incoming message was held back" : "Incoming message";
  row.append(el("div", "bubble", item.text || placeholder));
  const meta = el("div", "meta", describe(item) + " ");
  if (item.report) {
    const details = el("button", "link", "Key details");
    details.onclick = () => {
      selected = item.id;
      markSelected();
      showInspector();
    };
    meta.append(details);
  }
  if (item.mine && item.status === "blocked") {
    const retry = el("button", "link", "Send again");
    retry.onclick = () => send({ cmd: "retry", id: item.id });
    meta.append(retry);
  }
  row.append(meta);
  const old = document.getElementById(id);
  if (old) old.replaceWith(row);
  else log.append(row);
  if (atEnd || (!old && item.mine)) log.scrollTop = log.scrollHeight;
}

function current() {
  if (selected && items.has(selected)) return items.get(selected);
  return [...items.values()].filter((i) => i.report).pop();
}

function markSelected() {
  for (const row of document.querySelectorAll(".msg.selected")) row.classList.remove("selected");
  if (selected) document.getElementById("m-" + selected)?.classList.add("selected");
}

/* Inspector */
function photon(bit, basis, kept) {
  const cell = el("div", `photon b${basis}${kept ? "" : " dropped"}`);
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  const line = document.createElementNS(ns, "line");
  for (const [k, v] of Object.entries({ x1: 4, y1: 12, x2: 20, y2: 12 })) line.setAttribute(k, v);
  // Polarisation angle: 0 or 90 degrees in the + basis, 45 or 135 in the x basis.
  line.setAttribute("transform", `rotate(${-(bit * 90 + basis * 45)} 12 12)`);
  svg.append(line);
  cell.append(svg);
  return cell;
}

function showInspector() {
  const item = current();
  const r = item && item.report;
  for (const id of ["verdict", "ins-photons", "ins-qber", "ins-funnel", "ins-circuit"]) $(id).hidden = !r;
  if (!r) {
    $("ins-which").textContent = "Send a message to see how its key is made.";
    return;
  }
  $("ins-which").textContent = item.mine ? "For a message you sent" : `For a message from ${state.peer || "the other person"}`;

  const verdict = $("verdict");
  verdict.classList.toggle("bad", Boolean(r.abort));
  if (r.abort) verdict.textContent = `${WHY[r.abort]} No key was made and the message never left the sender.`;
  else if (item.status === "exchanging") verdict.textContent = STAGES[r.stage] || "Working";
  else if (item.status === "unconfirmed") verdict.textContent = "The connection ended before delivery was confirmed.";
  else verdict.textContent = "Both sides made the same 256-bit key, used it once and discarded it.";

  const { bits, bases, peer_bases: peers } = r.sample;
  $("ins-photons").hidden = !bits;
  if (bits) {
    $("photon-title").textContent = `First ${bits.length} qubits ${item.mine ? "you sent" : "you measured"}`;
    $("photons").setAttribute("aria-label", `${bits.length} polarised photons`);
    $("photons").replaceChildren(...bits.map((b, i) => photon(b, bases[i], !peers || peers[i] === bases[i])));
  }

  $("ins-qber").hidden = r.qber === null;
  if (r.qber !== null) {
    $("qber").textContent = `${percent(r.qber)} (${count(r.errors)} of ${count(r.tested)} test bits)`;
    $("fill").style.width = Math.min(100, (r.qber / 0.3) * 100) + "%";
    $("meter").classList.toggle("bad", r.qber > 0.11);
  }

  $("ins-funnel").hidden = r.sifted === null;
  if (r.sifted !== null) {
    const rows = [
      ["Qubits sent", r.qubits, r.qubits],
      ["Same basis on both sides", r.sifted, r.sifted],
      ["Left after the error test", r.sifted - r.tested, r.sifted - r.tested],
    ];
    if (r.corrected !== null) rows.push(["Errors corrected", r.corrected, 0]);
    if (r.leaked !== null) rows.push(["Parity bits revealed doing so", r.leaked, 0]);
    if (r.secret_bits !== null) rows.push(["Safe to extract", r.secret_bits, r.secret_bits], ["Key used", 256, 256]);
    $("funnel").replaceChildren(
      ...rows.map(([label, value, bar]) => {
        const row = el("div");
        row.append(el("dt", "", label), el("dd", "", count(value)));
        if (bar) {
          const size = el("div", "size");
          size.style.width = (100 * bar) / r.qubits + "%";
          row.append(size);
        }
        return row;
      }),
    );
  }

  $("ins-circuit").hidden = !(state.circuits && item.mine && peers);
  const image = circuits.get(item.id);
  $("circuit").hidden = Boolean(image);
  $("circuit").disabled = $("circuit").dataset.waiting === item.id;
  $("circuit").textContent = $("circuit").disabled ? "Drawing circuit" : "Show circuit for the first 8 qubits";
  $("circuit-img").hidden = !image;
  if (image && $("circuit-img").src !== image) $("circuit-img").src = image;
}

/* Actions */
$("create").onsubmit = (event) => {
  event.preventDefault();
  send({ cmd: "create", name: $("name").value });
};
$("join").onsubmit = (event) => {
  event.preventDefault();
  send({ cmd: "join", name: $("name").value, invite: $("invite-in").value });
  $("invite-in").value = "";
};
$("copy").onclick = async () => {
  await navigator.clipboard.writeText(state.invite);
  $("copy").textContent = "Invite copied";
  setTimeout(() => ($("copy").textContent = "Copy invite"), 1500);
};
$("reconnect").onclick = () => send({ cmd: "reconnect" });
for (const button of document.querySelectorAll("[data-leave]")) button.onclick = () => send({ cmd: "leave" });
$("safety-toggle").onclick = () => toggleSafety($("safety").hidden);
$("block").onchange = () => send({ cmd: "block", n: Number($("block").value) });
$("circuit").onclick = () => {
  const item = current();
  $("circuit").dataset.waiting = item.id;
  send({ cmd: "circuit", id: item.id });
  showInspector();
};
$("compose").onsubmit = (event) => {
  event.preventDefault();
  const text = $("text").value.trim();
  if (!text || state.phase !== "ready") return;
  showError("");
  send({ cmd: "send", text });
  $("text").value = "";
};
$("text").onkeydown = (event) => {
  if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
    event.preventDefault();
    $("compose").requestSubmit();
  }
};

showEmpty();
connect();
