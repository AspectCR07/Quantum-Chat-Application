"use strict";
const $ = (id) => document.getElementById(id);
const count = (n) => n.toLocaleString("en");
const token = location.hash.slice(1);
let socket = null;
let synced = false;

function connect() {
  synced = false;
  socket = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/console`);
  socket.onopen = () => socket.send(JSON.stringify({ token }));
  socket.onmessage = (event) => receive(JSON.parse(event.data));
  socket.onclose = (event) => {
    const locked = event.code === 4401;
    $("intro").textContent = locked
      ? "This link has expired. Open the newest link printed in the relay's terminal."
      : "The relay is not running. This page reconnects by itself.";
    if (!locked) setTimeout(connect, 1500);
  };
}

function receive({ state, events }) {
  if (!synced) {
    synced = true;
    $("intercept").value = state.intercept * 100;
    $("noise").value = state.noise * 100;
    $("intro").textContent =
      "You control the network between two people. Attack their quantum channel, and see everything the relay sees.";
    showSettings();
  }
  for (const key of ["rooms", "qubits", "measured", "frames"]) $(key).textContent = count(state[key]);
  for (const event of events) addEvent(event);
}

function addEvent(event) {
  const row = document.createElement("li");
  const cells =
    event.t === "photons"
      ? ["qubits", count(event.n), event.measured ? `you measured ${count(event.measured)}` : "passed untouched"]
      : [event.kind, `${count(event.size)} B`, event.head];
  cells.forEach((text, i) => {
    const cell = document.createElement("span");
    cell.textContent = text;
    if (i === 2 && event.t !== "photons") cell.className = "hex";
    row.append(cell);
  });
  if (event.t === "photons") row.className = "photons-row";
  $("feed").prepend(row);
  while ($("feed").children.length > 40) $("feed").lastChild.remove();
}

function showSettings() {
  const f = Number($("intercept").value) / 100;
  const e = Number($("noise").value) / 100;
  const qber = e + ((1 - 2 * e) * f) / 4;
  $("intercept-out").textContent = Math.round(f * 100) + "%";
  $("noise-out").textContent = (e * 100).toFixed(1) + "%";
  $("expected").textContent = (qber * 100).toFixed(1) + "%";
  $("outcome").textContent =
    qber > 0.11
      ? "Above the 11% limit. Messages will be held back."
      : qber > 0.04
        ? "Under the limit, but smaller blocks may not yield a safe key."
        : "Low enough to correct. What you learned is removed by privacy amplification.";
}

function apply() {
  showSettings();
  if (socket.readyState === WebSocket.OPEN) {
    socket.send(JSON.stringify({ intercept: $("intercept").value / 100, noise: $("noise").value / 100 }));
  }
}

$("intercept").oninput = apply;
$("noise").oninput = apply;
$("all").onclick = () => { $("intercept").value = 100; apply(); };
$("none").onclick = () => { $("intercept").value = 0; apply(); };
showSettings();
connect();
