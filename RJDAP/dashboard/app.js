"use strict";
// RJDAP dashboard: polls /api/events, rebuilds the state of the run from those
// events and draws it. Nothing here is simulated: every dot is a real datagram.

const $ = id => document.getElementById(id);
const esc = v => String(v).replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);

const TYPES = {
  WORKER_JOIN:        { code: "0x01", color: "#0d4144", short: "Join", dir: "Worker → server", use: "Asks to join the job" },
  JOIN_ACCEPT:        { code: "0x06", color: "#0d4144", short: "Join accepted", dir: "Server → worker", use: "Gives the worker its ID and first timeout" },
  HEARTBEAT:          { code: "0x02", color: "#8a9794", short: "Heartbeat", dir: "Worker → server", use: "Says the worker is alive, its current task and its mean RTT. Sent every 500 ms" },
  HEARTBEAT_ACK:      { code: "0x07", color: "#8a9794", short: "Heartbeat ack", dir: "Server → worker", use: "Echoes the timestamp so the worker can measure RTT, and sends the current timeout" },
  TASK_DISPATCH:      { code: "0x03", color: "#1d5fbf", short: "Task", dir: "Server → worker", use: "A task that fits in one datagram" },
  TASK_DISPATCH_FRAG: { code: "0x09", color: "#1d5fbf", short: "Task fragment", dir: "Server → worker", use: "One piece of a task that is larger than one datagram" },
  TASK_RESULT:        { code: "0x04", color: "#14805a", short: "Result", dir: "Worker → server", use: "The matching numbers found in the task's range" },
  ACK_RESULT:         { code: "0x05", color: "#6b4fa0", short: "Result ack", dir: "Server → worker", use: "Confirms the result, so the worker stops resending it" },
  JOB_COMPLETE:       { code: "0x08", color: "#0d4144", short: "Job complete", dir: "Server → worker", use: "Every task is accepted, so the worker can exit" },
  INVALID:            { code: "", color: "#c9252d", short: "Invalid", dir: "", use: "Failed validation" },
};
const TASK = { wait: "#dbe2e0", busy: "#1d5fbf", moved: "#d06a00", done: "#14805a", rescued: "#8a5a00" };
const SCENARIOS = [
  { name: "Baseline", loss: 0, delay: 0 },
  { name: "Worker crash", loss: 0, delay: 0, crash: true },
  { name: "10% loss", loss: 10, delay: 0 },
  { name: "150 ms delay", loss: 0, delay: 150 },
];
const LOST = "#c9252d";
let scenario = 0, tab = "live", S = fresh(), dirty = true, offline = false;

function fresh() {
  return {
    run: 0, next: 0, status: "idle", real: "idle", queue: [], head: 0, clock: 0, cfg: null, t0: 0, first: 0, last: 0,
    tasks: [], byTask: new Map(), packets: [], feed: [], ports: new Map(), slotOf: new Map(), early: new Map(), killed: new Map(),
    workers: [0, 1, 2, 3].map(() => ({ st: "off", w: 0, task: 0, done: 0, rtt: 0, tt: 200 })),
    n: { sent: 0, lost: 0, retx: 0, resent: 0, moved: 0, dup: 0, found: 0, done: 0, twice: 0 },
  };
}

// ------------------------------------------------------------------ events ---
const workerName = w => S.slotOf.has(w) ? `Worker ${S.slotOf.get(w) + 1}` : `Worker ID ${w}`;
const byId = w => S.workers[S.slotOf.get(w)];
const clock = t => ((t - S.t0) / 1000).toFixed(2) + " s";

function say(e, text, cls = "", routine = false) {
  S.feed.push({ t: e.t, text, cls, routine });
}
function remember(e) {
  if (!S.byTask.has(e.id)) S.byTask.set(e.id, []);
  S.byTask.get(e.id).push(e);
}

function apply(e, live) {
  const task = S.tasks[e.id], n = S.n;
  switch (e.k) {
    case "start":
      S.status = "running"; S.cfg = e; S.t0 = e.t;
      S.tasks = Array.from({ length: e.tasks + 1 }, () => ({ st: "wait", w: 0, a: 0, tried: [], retx: 0, resent: 0, lost: 0, dup: 0, accepted: 0 }));
      say(e, `Server started with ${e.tasks} tasks of ${e.range.toLocaleString("en")} numbers each`);
      break;
    case "proc":
      Object.assign(S.workers[e.slot], { st: "starting", task: 0, w: 0, rtt: 0, tt: 200 });
      say(e, `Worker ${e.slot + 1} process started`, "", true);
      break;
    case "joined":
      S.slotOf.set(e.w, e.slot);
      // The server's log can arrive before the worker's own "joined" line.
      Object.assign(S.workers[e.slot], { st: "up", w: e.w, task: S.early.get(e.w) || 0 });
      say(e, `Worker ${e.slot + 1} joined the job with ID ${e.w}`, "good");
      break;
    case "crash":
      S.workers[e.slot].st = "silent"; S.killed.set(S.workers[e.slot].w, e.t);
      say(e, `Worker ${e.slot + 1} was killed. The server does not know yet`, "bad");
      break;
    case "timeout": {
      const w = byId(e.w);
      if (w && w.w === e.w) { w.st = w.st === "up" ? "late" : "dead"; w.task = 0; }
      say(e, `${workerName(e.w)} was silent for 1.5 s. The server marks it unavailable`, "bad");
      break;
    }
    case "revive": {
      const w = byId(e.w);
      if (w && w.w === e.w) w.st = "up";
      say(e, `${workerName(e.w)} was heard again and is available`, "good");
      break;
    }
    case "rejected": say(e, "A join was refused because the server still counts four workers", "warn"); break;
    case "ttask": say(e, `${workerName(e.w)}: mean RTT ${e.rtt} ms, so its timeout is now ${e.tt} ms`); break;
    case "net": say(e, `Network changed to ${Math.round(e.loss * 100)}% loss and ${e.delay} ms server delay`, "warn"); break;
    case "assign": {
      task.st = "busy"; task.w = e.w; task.a = e.a; task.tried.push(e.w);
      if (!S.first) S.first = e.t;
      const w = byId(e.w);
      if (!w) S.early.set(e.w, e.id);
      else if (w.w === e.w) w.task = e.id;
      remember(e);
      say(e, `Task ${e.id} sent to ${workerName(e.w)}${e.a > 1 ? `, attempt ${e.a}` : ""}`, e.a > 1 ? "good" : "", e.a === 1);
      break;
    }
    case "retx": task.retx++; n.retx++; remember(e);
      say(e, `Task ${e.id} was not confirmed. Sent again (retry ${e.n} of 3)`, "warn"); break;
    case "requeue": {
      const w = byId(task.w);
      if (w && w.task === e.id) w.task = 0;
      task.st = "moved"; n.moved++; remember(e);
      say(e, `Task ${e.id} was taken back and will go to another worker`, "warn");
      break;
    }
    case "accept": {
      task.st = "done"; task.accepted++; n.done++; S.last = e.t;
      if (task.accepted > 1) n.twice++;
      const w = byId(e.w);
      if (w && w.w === e.w) { w.done++; if (w.task === e.id) w.task = 0; }
      if (S.early.get(e.w) === e.id) S.early.delete(e.w);
      remember(e);
      say(e, `Task ${e.id} accepted from ${workerName(e.w)}`, "good", true);
      break;
    }
    case "dup": task.dup++; n.dup++; remember(e);
      say(e, `Task ${e.id} result arrived again. Acknowledged, not counted`, "warn"); break;
    case "stale": n.dup++; task.dup++; remember(e);
      say(e, `Late result for task ${e.id} from an old attempt. Ignored`, "warn"); break;
    case "found": n.found++; say(e, `Match found: ${e.v.toLocaleString("en")} in task ${e.id}`, "good"); break;
    case "computed": remember(e); break;
    case "resent": n.resent++; task.resent++;
      say(e, `${workerName(e.by)} got no ack for task ${e.id}. Result sent again`, "warn"); break;
    case "pkt": packet(e, task, live); break;
    case "end":
      S.status = e.status;
      for (const w of S.workers) if (w.st !== "silent" && w.st !== "dead") { w.st = "off"; w.task = 0; }
      say(e, { finished: "Job complete. Workers told to exit", stopped: "Run stopped", failed: "The server stopped unexpectedly" }[e.status], e.status === "finished" ? "good" : "bad");
      break;
  }
}

function packet(e, task, live) {
  S.packets.push(e);
  S.n.sent++;
  if (e.f === "lost") { S.n.lost++; if (e.id && task) task.lost++; }
  if (e.w) S.ports.set(e.p, e.w);
  if (e.d === "down" && e.f === "ok" && e.t > S.killed.get(e.w)) e.f = "gone";   // sent to a dead process
  if (e.id && task) remember(e);
  const w = byId(e.w);
  if (w && w.w === e.w) {
    if (e.rtt !== undefined) w.rtt = e.rtt;
    if (e.tt !== undefined) w.tt = e.tt;
  }
  if (live) fly(e);
}

async function poll() {
  let again = 120;
  try {
    const r = await (await fetch(`/api/events?run=${S.run}&after=${S.next}`)).json();
    if (r.run !== S.run) { S = fresh(); S.run = r.run; flying.length = 0; picked = null; setPaused(false); }
    for (const e of r.events) S.queue.push(e);
    S.next = r.next;
    if (offline || S.real !== r.status) dirty = true;
    S.real = r.status;
    if (r.more) again = 0;
    offline = false;
  } catch (err) {
    console.error(err);
    if (!offline) dirty = true;
    offline = true; again = 1500;
  }
  setTimeout(poll, again);
}

// Playback: the run itself always goes at full speed. Slow motion only delays when
// its recorded events are shown, using their real timestamps.
let speed = 1, stopped = false, lastTick = performance.now();
const behind = () => S.queue.length - S.head;
function play() {
  const now = performance.now(), step = Math.min(200, now - lastTick);
  lastTick = now;
  if (behind() && !stopped) {
    const from = S.head;
    if (!S.clock) S.clock = S.queue[S.head].t;
    if (speed < 1) S.clock += step * (S.slotOf.size > 3 ? speed : 1);   // start-up is not slowed down
    const live = speed < 1 || behind() < 1500;
    while (behind() && (speed === 1 || S.queue[S.head].t <= S.clock)) {
      const e = S.queue[S.head++];
      S.clock = Math.max(S.clock, e.t);
      apply(e, live);
    }
    if (S.head > from) dirty = true;
  }
  if (dirty) { dirty = false; draw(); }
}
function setPaused(on) {
  stopped = on; dirty = true;
  $("pause").textContent = on ? "Continue" : "Pause";
  $("pause").setAttribute("aria-pressed", on);
}

async function post(action, body = {}) {
  try {
    await fetch(`/api/${action}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  } catch { offline = true; draw(); }
}

// --------------------------------------------------------------- live view ---
const wires = $("wires"), flying = [], nextFlight = new Map();
const calm = matchMedia("(prefers-reduced-motion: reduce)");

function fly(e) {
  if (tab !== "live" || document.hidden) return;
  if (flying.length > (e.f === "lost" ? 160 : 70)) return;   // heavy traffic: draw a sample
  // Packets of one worker can be under 1 ms apart. Space them out so their order is visible.
  const now = performance.now(), gap = speed < 1 ? 280 : 110, next = (nextFlight.get(e.p) || 0) + gap;
  const at = next > now && next < now + 1200 ? next : now;
  nextFlight.set(e.p, at);
  flying.push({ e, at });
}

function fit(canvas, width, height) {
  const k = devicePixelRatio || 1;
  if (canvas.width !== Math.round(width * k) || canvas.height !== Math.round(height * k)) {
    canvas.width = Math.round(width * k); canvas.height = Math.round(height * k);
  }
  const g = canvas.getContext("2d");
  g.setTransform(k, 0, 0, k, 0, 0);
  g.clearRect(0, 0, width, height);
  return g;
}

let lastFrame = 0;
function animate(now) {
  requestAnimationFrame(animate);
  if (stopped) { for (const f of flying) f.at += now - lastFrame; }  // hold packets in place
  lastFrame = now;
  if (tab !== "live" || !wires.offsetWidth) return;
  const box = wires.getBoundingClientRect(), g = fit(wires, box.width, box.height);
  const s = $("server").getBoundingClientRect();
  const from = { x: s.right - box.left, y: (s.top + s.bottom) / 2 - box.top };
  const ends = [...$("workers").children].map(el => {
    const r = el.getBoundingClientRect();
    return { x: r.left - box.left, y: (r.top + r.bottom) / 2 - box.top };
  });
  const point = (end, q) => {                       // position on the server-worker curve
    const u = 1 - q, c = (end.x - from.x) * .5;
    return {
      x: u ** 3 * from.x + 3 * u * u * q * (from.x + c) + 3 * u * q * q * (end.x - c) + q ** 3 * end.x,
      y: (u ** 3 + 3 * u * u * q) * from.y + (3 * u * q * q + q ** 3) * end.y,
    };
  };
  ends.forEach((end, i) => {
    const up = S.workers[i].st === "up", c = (end.x - from.x) * .5;
    g.beginPath(); g.moveTo(from.x, from.y);
    g.bezierCurveTo(from.x + c, from.y, end.x - c, end.y, end.x, end.y);
    g.lineWidth = 2; g.strokeStyle = up ? "#9aa8a5" : "#cfd7d5";
    g.setLineDash(up ? [] : [4, 5]); g.stroke(); g.setLineDash([]);
  });
  const crowded = flying.length > 14, span = calm.matches ? 1 : 750;
  g.font = '600 13px "Segoe UI", system-ui, sans-serif'; g.textAlign = "center";
  for (let i = flying.length - 1; i >= 0; i--) {
    const { e, at } = flying[i], slot = S.slotOf.get(e.w || S.ports.get(e.p));
    const age = now - at, lost = e.f === "lost";
    if (age > (lost ? 1500 : span)) { flying.splice(i, 1); continue; }
    if (age < 0 || slot === undefined) continue;    // a join waits here until its ID is known
    const q = Math.min(lost ? .5 : 1, age / span);
    const p = point(ends[slot], e.d === "down" ? q : 1 - q), type = TYPES[e.y];
    const beat = e.y.startsWith("HEARTBEAT"), cut = lost && age > span / 2;
    g.globalAlpha = cut ? Math.max(0, 1 - (age - span / 2) / 1100) : 1;
    if (cut) {
      g.strokeStyle = LOST; g.lineWidth = 3.5; g.beginPath();
      g.moveTo(p.x - 7, p.y - 7); g.lineTo(p.x + 7, p.y + 7); g.moveTo(p.x + 7, p.y - 7); g.lineTo(p.x - 7, p.y + 7); g.stroke();
    } else {
      g.fillStyle = type.color; g.beginPath(); g.arc(p.x, p.y, beat ? 4 : 7, 0, 7); g.fill();
      g.strokeStyle = "#fff"; g.lineWidth = 1.5; g.stroke();
    }
    if (!crowded && !beat && (cut || !e.g || e.g[0] === 1)) {
      g.fillStyle = cut ? LOST : type.color;
      g.fillText(e.id ? `${type.short.replace(" fragment", "")} ${e.id}` : type.short, p.x, p.y - 12);
    }
    g.globalAlpha = 1;
  }
}

const WORKER_TEXT = { off: "Not running", starting: "Starting, asking to join", silent: "Killed, server is waiting", dead: "Unavailable, task reassigned", late: "Not heard for 1.5 s" };
function drawWorkers() {
  const running = S.real === "running" && behind() < 200;      // buttons act on the run as it is now
  S.workers.forEach((w, i) => {
    const el = $("workers").children[i], gone = w.st === "silent" || w.st === "dead";
    el.className = "worker " + ({ late: "silent", starting: "off" }[w.st] || w.st);
    el.querySelector(".now").textContent = WORKER_TEXT[w.st] || (w.task ? `Working on task ${w.task}` : "Idle");
    el.querySelector(".info").textContent = w.st === "off" && !w.done ? "" : `RTT ${w.rtt} ms, timeout ${w.tt} ms`;
    el.querySelector("small").textContent = w.done ? `${w.done} done` : "";
    const b = el.querySelector("button");
    b.textContent = gone ? "Restart" : "Crash";
    b.disabled = !running || w.st === "off" || w.st === "starting";
  });
}

const map = $("map");
let grid = { cols: 1, size: 10, total: 0 };
const totalTasks = () => S.cfg ? S.cfg.tasks : +$("workload").value.split(",")[0];
function drawMap() {
  const total = totalTasks(), width = map.clientWidth || 800, gap = 2;
  const size = Math.max(7, Math.min(26, Math.floor(Math.sqrt(width * 150 / total)) - gap));
  const cols = Math.floor((width + gap) / (size + gap)), height = Math.ceil(total / cols) * (size + gap);
  grid = { cols, size: size + gap, total };
  map.style.height = height + "px";
  const g = fit(map, width, height);
  for (let id = 1; id <= total; id++) {
    const t = S.tasks[id];
    g.fillStyle = !t ? TASK.wait : t.st === "done" && t.tried.length > 1 ? TASK.rescued : TASK[t.st];
    g.fillRect((id - 1) % cols * grid.size, Math.floor((id - 1) / cols) * grid.size, size, size);
  }
}

let shownFeed = null;
function drawLive() {
  const total = totalTasks(), n = S.n;
  const count = st => S.tasks.reduce((sum, t, i) => sum + (i > 0 && t.st === st), 0);
  $("s-wait").textContent = S.cfg ? count("wait") + count("moved") : total;
  $("s-busy").textContent = count("busy");
  $("s-done").textContent = $("done").textContent = n.done;
  $("total").textContent = `of ${total} tasks accepted`;
  $("bar").style.width = 100 * n.done / total + "%";
  const seconds = (S.last ? (S.last - S.first) / 1000 : 0).toFixed(1);
  $("elapsed").textContent = { idle: "Press Start run to launch the server and four workers.", finished: `Completed in ${seconds} s`, running: `Running for ${seconds} s` }[S.status] || "Run ended before the job was complete";
  $("counts").innerHTML = [
    ["Packets sent", n.sent], ["Packets lost", n.lost], ["Tasks sent again", n.retx], ["Results sent again", n.resent],
    ["Tasks moved to another worker", n.moved], ["Repeated results ignored", n.dup], ["Matches found", `${n.found} of 16`],
    ["Tasks counted twice", n.twice, "key"],
  ].map(([a, b, c]) => `<tr class="${c || ""}"><td>${a}</td><td>${b}</td></tr>`).join("");

  const items = S.feed.filter(f => $("routine").checked || !f.routine).slice(-80).reverse();
  const html = items.map(f => `<li><time>${clock(f.t)}</time><span class="${f.cls}">${esc(f.text)}</span></li>`).join("");
  if (html !== shownFeed) $("feed").innerHTML = shownFeed = html;
  drawWorkers(); drawMap();
}

// ------------------------------------------------------------------- trace ---
const EXAMPLES = [
  ["went smoothly", t => t.st === "done" && !t.lost && !t.retx && !t.resent && t.tried.length === 1],
  ["lost a packet", t => t.st === "done" && t.lost && t.tried.length === 1],
  ["changed worker", t => t.st === "done" && t.tried.length > 1],
  ["was answered twice", t => t.st === "done" && t.dup],
];
let traceId = 1, picked = null, shownTrace = "";

function noteOf(e) {
  return {
    assign: `Assigned to ${workerName(e.w)}, attempt ${e.a}`, retx: `Not confirmed in time, retry ${e.n} of 3`,
    requeue: { "T_worker expired": "Worker silent for 1.5 s, task taken back", "MAX_DISPATCH_RETRIES exhausted": "No answer after 3 retries, task taken back" }[e.why] || `Task taken back: ${e.why}`,
    accept: "Accepted and counted", dup: "Already accepted, not counted again", stale: "Old attempt, ignored",
    computed: "Computation finished",
  }[e.k];
}
// The programs log these steps just after sending the packets that belong to them.
const LOG_LAG = { requeue: 3, assign: 2, retx: 2, computed: 2 };
const when = e => e.t - (LOG_LAG[e.k] || 0);
function drawTrace() {
  const t = S.tasks[traceId], steps = t ? (S.byTask.get(traceId) || []).slice().sort((a, b) => when(a) - when(b) || a.i - b.i) : [];
  EXAMPLES.forEach(([, test], i) => { $("examples").children[i].disabled = !S.tasks.some((x, k) => k && test(x)); });
  const key = [S.run, traceId, steps.length, t && t.st, S.slotOf.size].join();
  if (key === shownTrace) return;
  shownTrace = key;
  const svg = $("ladder");
  if (!steps.length) {
    $("trace-title").textContent = S.cfg ? `Task ${traceId} has not been sent yet` : "Run a job first";
    $("trace-text").textContent = S.cfg ? "It is waiting in the server's queue." : "Start a run on the Live run tab, then come back to see every datagram a task needed.";
    svg.innerHTML = ""; svg.setAttribute("viewBox", "0 0 900 1");
    return;
  }
  const lanes = [...new Set(t.tried)], W = 900, left = 190, right = 800;
  const laneX = w => lanes.length === 1 ? right : left + 330 + (right - left - 330) * lanes.indexOf(w) / (lanes.length - 1);
  const start = Math.min(...steps.map(e => e.t)), row = 36, top = 46, H = top + steps.length * row + 16;
  const lost = steps.filter(e => e.f === "lost").length, sent = steps.filter(e => e.k === "pkt").length;
  $("trace-title").textContent = `Task ${traceId}: ${{ done: "accepted once", busy: "in progress", moved: "waiting for another worker", wait: "waiting" }[t.st]}`;
  $("trace-text").textContent = `${sent} datagrams, ${lost} lost, ${t.tried.length} ${t.tried.length === 1 ? "attempt" : "attempts"}. Select an arrow to see its bytes.`;
  const lane = (x, name) => `<line x1="${x}" x2="${x}" y1="34" y2="${H}" stroke="#16211f" stroke-width="2"/><text x="${x}" y="22" text-anchor="middle" style="font-weight:650;font-size:15px">${name}</text>`;
  let out = "", over = lane(left, "Server") + lanes.map(w => lane(laneX(w), workerName(w))).join("");
  steps.forEach((e, i) => {
    const y = top + i * row + row / 2, stamp = `<text x="4" y="${y + 4}" style="fill:#55625f">+${(e.t - start).toFixed(0)} ms</text>`;
    if (e.k !== "pkt") {
      const atWorker = e.k === "computed", x = atWorker && lanes.includes(e.by) ? laneX(e.by) : left;
      const color = { accept: "#14805a", requeue: "#b05800", retx: "#b05800", dup: "#b05800", stale: "#b05800" }[e.k] || "#16211f";
      out += stamp;
      over += `<circle cx="${x}" cy="${y}" r="6" fill="${color}"/><text x="${atWorker ? x - 13 : x + 13}" y="${y + 4}" text-anchor="${atWorker ? "end" : "start"}" style="fill:${color};font-weight:600">${esc(noteOf(e))}</text>`;
      return;
    }
    const x = lanes.includes(e.w) ? laneX(e.w) : right, type = TYPES[e.y], isLost = e.f === "lost", gone = e.f === "gone";
    const [a, b] = e.d === "down" ? [left, x] : [x, left], dir = Math.sign(b - a), stop = isLost ? (a + b) / 2 : b;
    const color = isLost ? LOST : gone ? "#66736f" : type.color, label = `${type.short}${e.g ? ` ${e.g[0]} of ${e.g[1]}` : ""}${isLost ? ", lost" : gone ? ", worker is down" : ""}`;
    out += `<g class="hit${picked && picked.i === e.i ? " sel" : ""}" data-i="${e.i}" tabindex="0" role="button" aria-label="${label}, show bytes">
      <rect class="zone" x="0" y="${y - row / 2}" width="${W}" height="${row}"/>${stamp}
      <line x1="${a + dir * 2}" x2="${stop - dir * 8}" y1="${y + 6}" y2="${y + 6}" stroke="${color}" stroke-width="2.5" ${isLost || gone ? 'stroke-dasharray="6 4"' : ""}/>
      ${isLost ? `<path d="M${stop - 6} ${y}l12 12m0-12l-12 12" stroke="${LOST}" stroke-width="3"/>` : `<path d="M${stop - dir} ${y + 6}l${-dir * 11} -6v12z" fill="${color}"/>`}
      <text x="${a + dir * 14}" y="${y}" text-anchor="${dir > 0 ? "start" : "end"}" style="fill:${color}">${label}</text></g>`;
  });
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  svg.innerHTML = out + `<g pointer-events="none">${over}</g>`;
}
function openTrace(id) {
  traceId = Math.max(1, Math.min(totalTasks(), id || 1));
  picked = null; shownTrace = ""; $("trace-id").value = traceId; emptyDetail("trace-detail"); show("trace");
}

// ----------------------------------------------------------- packet detail ---
const FIELD_COLORS = ["#0d4144", "#5c7f2b", "#1d5fbf", "#b05800", "#6b4fa0", "#14805a", "#8a5a00", "#c9252d", "#33647d", "#a13d7a", "#55625f"];
function emptyDetail(id) {
  $(id).innerHTML = "<h2>Packet contents</h2><p>Select a packet to see its header, its payload and the raw bytes.</p>";
}
async function showPacket(e, target) {
  picked = e;
  const response = await fetch(`/api/packet?i=${e.i}`);
  if (!response.ok || picked !== e) return;
  const d = await response.json(), type = TYPES[e.y], w = e.w || S.ports.get(e.p), where = w ? workerName(w) : "a worker";
  const color = i => FIELD_COLORS[i % FIELD_COLORS.length], bytes = d.hex.match(/../g);
  $(target).innerHTML = `<h2>${esc(e.y)}</h2>
    <p>${esc(type.use)}. From ${e.d === "down" ? `the server to ${where}` : `${where} to the server`}, ${e.n} bytes, at ${clock(e.t)}.</p>
    ${e.f === "lost" ? '<p class="bad">The network dropped this packet. It never arrived.</p>' : ""}
    ${e.f === "gone" ? '<p class="bad">The network carried this packet, but the worker process was already dead.</p>' : ""}
    ${d.valid ? "" : `<p class="bad">Invalid: ${esc(d.error)}</p>`}
    <table>${d.fields.map((f, i) => `<tr><td><i style="background:${color(i)}"></i></td><td>${esc(f.name)}</td><td>${esc(f.value)}</td></tr>`).join("")}</table>
    <div class="hex">${d.fields.map((f, i) => `<span style="color:${color(i)}" title="${esc(f.name)}">${bytes.slice(f.at, f.at + f.size).join(" ")}</span>`).join(" ")}</div>`;
}

// ----------------------------------------------------------------- packets ---
let paused = false, shownRows = null;
function drawPackets() {
  if (paused) return;
  const type = $("f-type").value, id = +$("f-task").value, lost = $("f-lost").checked, hide = $("f-hb").checked;
  const list = S.packets.filter(e => (!type || e.y === type) && (!id || e.id === id) && (!lost || e.f === "lost")
    && (!hide || type || !e.y.startsWith("HEARTBEAT")));
  $("f-count").textContent = list.length > 300 ? `Latest 300 of ${list.length}` : `${list.length} packets`;
  const html = list.slice(-300).reverse().map(e => {
    const w = e.w || S.ports.get(e.p), who = w ? workerName(w) : "Worker";
    return `<tr tabindex="0" data-i="${e.i}" class="${e.f === "lost" ? "lost" : ""}${picked && picked.i === e.i ? " sel" : ""}"><td>${clock(e.t)}</td><td>${e.d === "down" ? `Server → ${who}` : `${who} → server`}</td><td>${esc(e.y)}${e.g ? ` ${e.g[0]}/${e.g[1]}` : ""}</td><td>${e.id || ""}</td><td>${e.a || ""}</td><td>${e.n}</td><td>${{ lost: "Lost", gone: "Worker is down" }[e.f] || "Delivered"}</td></tr>`;
  }).join("") || `<tr><td colspan="7">${S.cfg ? "No packets match these filters." : "Start a run to capture packets."}</td></tr>`;
  if (html !== shownRows) $("rows").innerHTML = shownRows = html;
}

// ---------------------------------------------------------------- protocol ---
function buildProtocol() {
  const fields = [["Protocol ID", 2, '"RJ"'], ["Ver.", 1, "2"], ["Type", 1, "1–9"], ["Task ID", 4, "which task"], ["Worker ID", 2, "who"], ["Attempt", 2, "which try"], ["Payload length", 2, "in bytes"], ["CRC32", 4, "detects corruption"]];
  $("header18").innerHTML = fields.map(([name, size, what], i) => `<div style="grid-column:span ${size};background:${FIELD_COLORS[i]}"><b>${size}</b>${name}<br>${what}</div>`).join("");
  $("messages").innerHTML = Object.entries(TYPES).filter(([k]) => k !== "INVALID").sort((a, b) => a[1].code < b[1].code ? -1 : 1)
    .map(([k, t]) => `<tr><td><code>${t.code}</code></td><td><code>${k}</code></td><td>${t.dir}</td><td>${t.use}</td></tr>`).join("");
  const box = (x, y, w, text, color) => `<rect x="${x}" y="${y}" width="${w}" height="46" rx="4" fill="${color}"/><text class="name" x="${x + w / 2}" y="${y + 29}" text-anchor="middle">${text}</text>`;
  $("states").innerHTML = `<defs><marker id="tip" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto"><path d="M0 0L10 5L0 10z" fill="#16211f"/></marker></defs>
    <g stroke="#16211f" stroke-width="2" fill="none" marker-end="url(#tip)"><path d="M140 37H398" marker-end="url(#tip)"/><path d="M560 37H908" marker-end="url(#tip)"/><path d="M455 60V136" marker-end="url(#tip)"/><path d="M505 137V62" marker-end="url(#tip)"/></g>
    ${box(0, 14, 140, "Pending", "#66736f")}${box(400, 14, 160, "Assigned", TASK.busy)}${box(910, 14, 160, "Completed", TASK.done)}${box(350, 138, 260, "Reassignment pending", "#b05800")}
    <text x="269" y="28" text-anchor="middle">a worker is free</text><text x="734" y="28" text-anchor="middle">current attempt's result is verified</text>
    <text x="442" y="103" text-anchor="end">worker silent, or 3 retries used</text><text x="518" y="103">another worker, attempt + 1</text>`;
}

// ----------------------------------------------------------------- results ---
const METRICS = [
  ["total_completion_time_s", "Completion time", " s"], ["reassigned_task_count", "Tasks reassigned", ""],
  ["dispatch_retransmissions", "Tasks sent again", ""], ["result_retransmissions", "Results sent again", ""],
  ["duplicate_results_dropped", "Repeated results ignored", ""], ["worker_timeouts", "Worker timeouts", ""],
];
const NAMES = { baseline: "Baseline", crash: "Worker crash", loss05: "5% loss", loss10: "10% loss", loss15: "15% loss", loss20: "20% loss", delay150: "150 ms delay" };
const PHASES = [["2", "Final protocol", "#0d4144"], ["2fixed", "Fixed timeout", "#7fa3a0"], ["1", "Phase 1 prototype", "#c3ccca"]];
let sets = null, setIndex = 0;
async function loadResults() {
  try { sets = await (await fetch("/api/results")).json(); } catch { return; }
  $("sets").innerHTML = sets.map((s, i) => `<button data-i="${i}">${esc(s.label)}</button>`).join("");
  drawResults();
}
function drawResults() {
  if (!sets) return void loadResults();
  if (!sets.length) { $("r-title").textContent = "No saved experiments found"; return; }
  [...$("sets").children].forEach((b, i) => b.setAttribute("aria-pressed", i === setIndex));
  const rows = sets[setIndex].rows, [key, label, unit] = METRICS[$("metric").selectedIndex];
  const final = rows.filter(r => r.phase === "2"), sum = k => final.reduce((s, r) => s + +r[k], 0);
  const num = v => (+v).toLocaleString("en", { maximumFractionDigits: 1, minimumFractionDigits: unit ? 1 : 0 });
  const max = Math.max(1e-9, ...rows.map(r => +r[key + "_max"] || 0));
  $("r-title").textContent = `${sum("passed")} of ${sum("runs")} runs of the final protocol passed every check`;
  $("r-text").textContent = `${label} for a job of 1000 tasks on four workers. Bars show the median of five runs. The thin line runs from the lowest to the highest run.`;
  $("bars").innerHTML = Object.keys(NAMES).map(sc => {
    const tracks = PHASES.map(p => [p, rows.find(r => r.scenario === sc && r.phase === p[0])]).filter(([, r]) => r && r[key + "_median"]);
    return tracks.length ? `<div class="brow"><b>${NAMES[sc]}</b><div>${tracks.map(([[, name, color], r]) => {
      const lo = +r[key + "_min"], mid = +r[key + "_median"], hi = +r[key + "_max"];
      return `<div class="track"><div><i style="width:${100 * mid / max}%;background:${color}"></i><u style="left:${100 * lo / max}%;width:${100 * (hi - lo) / max}%"></u></div><span><b>${num(mid)}${unit}</b> ${name}</span></div>`;
    }).join("")}</div></div>` : "";
  }).join("");
  $("r-note").textContent = `Source: results/${sets[setIndex].name}/summary.csv`;
}

// ------------------------------------------------------------------- shell ---
function draw() {
  $("status").textContent = offline ? "Not connected. Start dashboard.py again"
    : { idle: "Ready", running: stopped ? "Paused" : speed < 1 ? "Slow motion" : "Running", finished: "Job complete", stopped: "Stopped", failed: "Server stopped" }[S.status] + (S.cfg && S.cfg.scenario ? ` · ${S.cfg.scenario}` : "");
  $("stop").disabled = S.real !== "running";
  $("pause").disabled = S.status !== "running";
  $("start").textContent = S.status === "running" ? "Restart run" : "Start run";
  const view = { live: drawLive, trace: drawTrace, packets: drawPackets, results: drawResults }[tab];
  if (view) view();
}
function show(name) {
  tab = name; flying.length = 0;
  for (const b of document.querySelectorAll("nav button")) {
    b.setAttribute("aria-selected", b.dataset.tab === name);
    $(b.dataset.tab).hidden = b.dataset.tab !== name;
  }
  draw();
}
function chooseScenario(i) {
  scenario = i;
  [...$("scenarios").children].forEach((b, k) => b.setAttribute("aria-pressed", k === i));
  if (i < 0) return;
  $("loss").value = SCENARIOS[i].loss; $("delay").value = SCENARIOS[i].delay; showNetwork();
}
function showNetwork() {
  $("loss-out").textContent = $("loss").value + "%"; $("delay-out").textContent = $("delay").value + " ms";
}

document.querySelector("nav").onclick = e => { if (e.target.dataset.tab) show(e.target.dataset.tab); };
$("scenarios").innerHTML = SCENARIOS.map((s, i) => `<button data-i="${i}">${s.name}</button>`).join("");
$("scenarios").onclick = e => { if (e.target.dataset.i) chooseScenario(+e.target.dataset.i); };
$("start").onclick = () => {
  const [tasks, range] = $("workload").value.split(",").map(Number), s = SCENARIOS[scenario];
  post("start", { tasks, range, loss: $("loss").value / 100, delay: +$("delay").value, crash: !!(s && s.crash), adaptive: $("adaptive").checked, scenario: s ? s.name : "Custom network" });
};
$("stop").onclick = () => post("stop");
$("pause").onclick = () => setPaused(!stopped);
$("speed").onchange = e => { speed = +e.target.value; dirty = true; };
for (const id of ["loss", "delay"]) {
  $(id).oninput = showNetwork;
  $(id).onchange = () => {
    if (scenario >= 0 && !SCENARIOS[scenario].crash) chooseScenario(-1);
    if (S.real === "running") post("network", { loss: $("loss").value / 100, delay: +$("delay").value });
  };
}
$("workload").onchange = $("routine").onchange = draw;
$("workers").innerHTML = [1, 2, 3, 4].map(i => `<div class="worker off"><div><b>Worker ${i}</b> <small></small><p class="now"></p><p class="info"></p></div><button data-slot="${i - 1}">Crash</button></div>`).join("");
$("workers").onclick = e => { if (e.target.dataset.slot) post(e.target.textContent === "Crash" ? "crash" : "restart", { slot: +e.target.dataset.slot }); };
map.onclick = e => {
  const id = Math.floor(e.offsetY / grid.size) * grid.cols + Math.floor(e.offsetX / grid.size) + 1;
  if (S.cfg && id <= grid.total) openTrace(id);
};
const legend = items => items.map(([text, color]) => `<span><i style="background:${color}"></i>${text}</span>`).join("");
$("packet-legend").innerHTML = legend([["Task", TYPES.TASK_DISPATCH.color], ["Result", TYPES.TASK_RESULT.color], ["Result ack", TYPES.ACK_RESULT.color], ["Join or job complete", TYPES.WORKER_JOIN.color], ["Heartbeat", TYPES.HEARTBEAT.color], ["Lost", LOST]]);
$("task-legend").innerHTML = legend([["Waiting", TASK.wait], ["In progress", TASK.busy], ["Taken back", TASK.moved], ["Accepted", TASK.done], ["Accepted after changing worker", TASK.rescued]]);

$("trace-id").onchange = e => openTrace(+e.target.value);
$("examples").innerHTML = EXAMPLES.map(([name], i) => `<button data-i="${i}">${name}</button>`).join("");
$("examples").onclick = e => {
  if (!e.target.dataset.i) return;
  const test = EXAMPLES[e.target.dataset.i][1];                   // each click shows the next example
  const ids = S.tasks.map((t, i) => i && test(t) ? i : 0).filter(Boolean);
  if (ids.length) openTrace(ids.find(i => i > traceId) || ids[0]);
};
function onPick(root, selector, target) {
  const pick = e => {
    const hit = e.target.closest(selector);
    if (!hit || (e.type === "keydown" && e.key !== "Enter")) return;
    const found = S.packets.find(p => p.i === +hit.dataset.i);
    if (!found) return;
    root.querySelectorAll(".sel").forEach(x => x.classList.remove("sel"));
    hit.classList.add("sel");
    showPacket(found, target);
  };
  root.onclick = pick; root.onkeydown = pick;
}
onPick($("ladder"), ".hit", "trace-detail");
onPick($("rows"), "tr[data-i]", "packet-detail");
$("f-type").innerHTML += Object.keys(TYPES).map(k => `<option>${k}</option>`).join("");
for (const id of ["f-type", "f-task", "f-lost", "f-hb"]) $(id).oninput = drawPackets;
$("f-pause").onclick = e => { paused = !paused; e.target.textContent = paused ? "Resume list" : "Pause list"; e.target.setAttribute("aria-pressed", paused); drawPackets(); };
$("metric").innerHTML = METRICS.map(([, label]) => `<option>${label}</option>`).join("");
$("metric").onchange = drawResults;
$("sets").onclick = e => { if (e.target.dataset.i) { setIndex = +e.target.dataset.i; drawResults(); } };
addEventListener("resize", () => { if (tab === "live") drawMap(); });

emptyDetail("trace-detail"); emptyDetail("packet-detail");
buildProtocol(); chooseScenario(0); draw(); poll(); setInterval(play, 50); requestAnimationFrame(animate);
