"use strict";

const byId = (id) => document.getElementById(id);
const esc = (value) =>
  String(value ?? "").replace(
    /[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c],
  );
const format = (value) => Number(value || 0).toLocaleString("zh-CN");
const clock = (time) =>
  time ? new Date(time).toLocaleTimeString("zh-CN", { hour12: false }) : "—";
const bytes = (value) => {
  let v = Number(value || 0);
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(i === 0 || v >= 100 ? 0 : 1)} ${units[i]}`;
};
const duration = (v) =>
  v >= 86400
    ? `${Math.floor(v / 86400)} 天 ${Math.floor(v / 3600) % 24} 小时`
    : v >= 3600
      ? `${Math.floor(v / 3600)} 小时 ${Math.floor(v / 60) % 60} 分`
      : v >= 60
        ? `${Math.floor(v / 60)} 分 ${v % 60} 秒`
        : `${v} 秒`;
const ms = (v) => (Number.isFinite(v) ? `${Number(v).toFixed(v < 1 ? 2 : 1)} ms` : "—");
const loss = (v) => (v > 0 && v < 0.001 ? "<0.1%" : `${(100 * (v || 0)).toFixed(1)}%`);
const modes = {
  best: "优选",
  duplicate: "双发",
  stripe: "分流",
  adaptive: "自适应",
  economy: "省流补发",
};
const roles = {
  entry: "入口",
  exit: "出口",
  relay: "中继",
  forward: "端口映射",
  transit: "多跳中继",
  rendezvous: "地址登记",
};
const actions = {
  ready: "进程已就绪",
  stopped: "进程已停止",
  failed: "进程异常退出",
  reloaded: "配置已重载",
  "reload-rejected": "配置重载被拒绝",
  "path-up": "探测通过，线路上线",
  "path-down": "线路离线",
  "path-replaced": "已替换线路地址",
  "punch-peer": "发现直连候选地址",
  "via-peer": "双方已登记中继",
  "mesh-updated": "组网配置已更新",
  "pool-refresh": "正在检查节点池",
  "pool-updated": "已应用新版节点池",
  "pool-expired": "订阅已过期，已暂停",
  "pool-retired": "本节点已从池中撤下",
  "pool-rejected": "本次更新未通过，保留原版本",
  "uplink-found": "网卡恢复",
  "uplink-missing": "指定网卡不可用",
  "access-ready": "客户已登记",
  "kernel-fallback": "已使用普通套接字观测",
  "xdp-fallback": "已使用普通中继",
  "node-up": "已发现组网节点",
  "node-down": "组网节点已过期",
  "permit-expired": "路径许可已过期",
  "peer-restarted": "已与重启的对端重新配对",
  "quota-paused": "流量包暂停线路",
  "quota-restored": "流量包恢复，重新探测",
  "peer-quota": "对端更新了可用线路",
  "budget-exhausted": "发送额度已用尽",
  "relay-budget-exhausted": "中继额度已用尽",
  "path-bind-failed": "线路绑定失败",
  "ip-list-failed": "暂时无法读取网卡",
  "ip-found": "本机 IP 恢复",
  "ip-missing": "本机 IP 已移除",
  settings: "线路设置已保存",
};
const statusText = {
  running: "运行中",
  stopped: "已停止",
  starting: "启动中",
  stopping: "停止中",
  failed: "启动或运行失败",
};
let token = location.hash.slice(1);
try {
  if (token) sessionStorage.setItem("flayer", token);
  else token = sessionStorage.getItem("flayer") || "";
} catch {
  /* Session storage may be disabled by the browser. */
}
history.replaceState(null, "", location.pathname);
const running = (n) => n.status === "running";
const label = (n) => [n.protocol.toUpperCase(), roles[n.role] || "未知"].filter(Boolean).join(" ");
const nodeTitle = (n) =>
  model.demo
    ? {
        access: "接入端",
        origin: "业务端",
        "in-1": "入口 A",
        "in-2": "入口 B",
        "out-1": "出口 A",
        "out-2": "出口 B",
      }[n.name] || n.name
    : n.name;

async function api(path, data) {
  const headers = { Authorization: "Bearer " + token };
  if (data) headers["Content-Type"] = "application/json";
  const controller = new AbortController();
  const limit = setTimeout(() => controller.abort(), 15000);
  try {
    const response = await fetch("/api/" + path, {
      headers,
      method: data ? "POST" : "GET",
      body: data ? JSON.stringify(data) : undefined,
      cache: "no-store",
      signal: controller.signal,
    });
    if ([401, 403].includes(response.status)) {
      token = "";
      throw new Error("请使用启动终端中显示的完整本机链接重新打开面板。");
    }
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "请求未完成");
    return result;
  } finally {
    clearTimeout(limit);
  }
}

function selectedAs(n, p) {
  const rows = n.session || [];
  if (p.in_pool === 0) return ["已排除", "muted"];
  if (!p.enabled && n.paths.some((p) => p.pinned)) return ["未选中", "muted"];
  if (!p.enabled) return ["未授权", "muted"];
  if (p.quota_blocked) return ["流量包暂停", "warn"];
  if (p.peer_blocked) return ["对端停用", "warn"];
  if (p.exhausted) return ["额度用尽", "warn"];
  if (!p.available) return [n.ip_pool ? "本机无此 IP" : "等待发现", "muted"];
  if (!p.live) return [n.ip_pool ? "等待探测" : "离线", "warn"];
  if (rows.some((r) => r.mode === "stripe" && r.selected_mask & (1 << (p.id - 1))))
    return ["分流", "info"];
  if (rows.some((r) => r.main_path === p.id)) return ["主路", "good"];
  if (rows.some((r) => r.copy_path === p.id)) return ["副本", "info"];
  if (rows.some((r) => r.reserve_path === p.id)) return ["补发候选", "info"];
  return p.standby ? ["备用", "muted"] : ["就绪", "good"];
}
function pathLabel(p) {
  return p.chain || p.domain || "线路 " + p.id;
}

const small = matchMedia("(max-width:680px)");
const tree = byId("tree"),
  nodes = byId("nodes"),
  quick = byId("quick"),
  form = byId("path-form");
const saved = byId("saved"),
  profile = byId("session-name"),
  dialog = byId("dialog");
let model,
  page = "",
  byRoute = false,
  selected = "",
  currentId = 0,
  editKey = "",
  dirty = false;
let busy = false,
  fetching = false,
  messageUntil = 0;
let tunnels, networkIndex;
const views = {
  tunnel: "隧道",
  session: "会话",
  pools: "节点池订阅",
  limits: "映射超时与限制",
  paths: "线路设置",
  services: "服务与会话",
  graph: "路径拓扑",
  traffic: "流量统计",
  diagnosis: "运行诊断",
  events: "事件记录",
  network: "本机网络",
  experiment: "双线路实验",
  hardware: "硬件信息",
};
const connectionViews = ["limits", "paths", "services", "graph", "traffic", "diagnosis"];
const supportsPaths = (n) => n && ["entry", "exit"].includes(n.role);
const hidden = (id, hide) => {
  byId(id).hidden = Boolean(hide);
};
const put = (id, value) => {
  const el = byId(id);
  if (el.textContent !== String(value)) el.textContent = value;
};
const badge = (value, color) => `<span class="${color}">${esc(value)}</span>`;
const box = (caption, body) => `<fieldset><legend>${esc(caption)}</legend>${body}</fieldset>`;
const hint = (value) => `<p class="note">${esc(value)}</p>`;
const empty = (value) => `<p class="empty">${esc(value)}</p>`;
const nameOf = (p) => pathLabel(p).replaceAll(">", " → ");

function report(message = "", error = false) {
  put("notice", error ? message : "");
  hidden("notice", !error);
  if (!error) {
    messageUntil = Date.now() + 4500;
    put("status", message);
  }
}
function ask(title, reason, confirm) {
  put("question", title);
  put("reason", reason);
  put("confirm", confirm);
  dialog.returnValue = "no";
  dialog.showModal();
  return new Promise((resolve) =>
    dialog.addEventListener("close", () => resolve(dialog.returnValue === "yes"), { once: true }),
  );
}

function setup() {
  tunnels = tunnelEditor();
  quotaEditor();
  subscriptionInstaller();
  const item = (key) =>
    `<div role="treeitem" data-view="${key}" tabindex="-1"><span>${views[key]}</span></div>`;
  tree.innerHTML =
    item("tunnel") +
    item("session") +
    item("pools") +
    `<div role="treeitem" id="branch" tabindex="-1" aria-expanded="true" aria-label="连接">
    <i aria-hidden="true">−</i><span>连接</span><div role="group">${connectionViews.map(item).join("")}</div>
    </div>` +
    item("events") +
    item("network") +
    item("experiment") +
    item("hardware");
  byId("category").innerHTML = Object.entries(views)
    .map(([key, text]) => `<option value="${key}">${text}</option>`)
    .join("");
  nodes.size = small.matches ? 1 : 6;
  small.addEventListener("change", () => {
    nodes.size = small.matches ? 1 : 6;
    if (model) paint();
  });
}
function expand(open) {
  const branch = byId("branch");
  branch.setAttribute("aria-expanded", String(open));
  branch.querySelector("[role=group]").hidden = !open;
  branch.querySelector("i").textContent = open ? "−" : "+";
}
function setOptions(el, entries, chosen) {
  const signature = JSON.stringify(entries);
  if (el.dataset.options !== signature) {
    const top = el.scrollTop;
    el.replaceChildren(...entries.map(([value, title]) => new Option(title, value)));
    el.dataset.options = signature;
    el.scrollTop = top;
  }
  if (el.value !== chosen) el.value = chosen;
}
function navigation() {
  const n = model.current;
  tree.querySelector('[data-view="tunnel"]').hidden = !model.sessions;
  byId("category").querySelector('[value="tunnel"]').disabled = !model.sessions;
  tree.querySelector('[data-view="experiment"]').hidden = !model.experiment;
  byId("category").querySelector('[value="experiment"]').disabled = !model.experiment;
  const poolHidden = !model.sessions && !n?.subscribed;
  tree.querySelector('[data-view="pools"]').hidden = poolHidden;
  byId("category").querySelector('[value="pools"]').disabled = poolHidden;
  const regular = model.sessions ? "普通转发" : "会话";
  tree.querySelector('[data-view="session"]>span').textContent = regular;
  byId("category").querySelector('[value="session"]').textContent = regular;
  for (const key of connectionViews) {
    const hide =
      key === "limits"
        ? !model.sessions
        : !n || (["paths", "graph"].includes(key) && !supportsPaths(n));
    tree.querySelector(`[data-view="${key}"]`).hidden = hide;
    byId("category").querySelector(`[value="${key}"]`).disabled = hide;
  }
  hidden("branch", !n && !model.sessions);
  const events = tree.querySelector('[data-view="events"]');
  events.hidden = !n;
  byId("category").querySelector('[value="events"]').disabled = !n;
  if (!page || byId("category").querySelector(`[value="${page}"]`).disabled)
    page = model.sessions ? "tunnel" : supportsPaths(n) ? "paths" : "services";
  for (const el of tree.querySelectorAll("[data-view]")) {
    const active = el.dataset.view === page;
    el.setAttribute("aria-selected", String(active));
    el.tabIndex = active ? 0 : -1;
  }
  byId("category").value = page;
  const count = model.nodes.filter(running).length;
  put("count", `${count}/${model.nodes.length}`);
  setOptions(
    nodes,
    model.nodes.map((n) => [
      n.name,
      nodeTitle(n) + (running(n) ? "" : `  (${statusText[n.status]})`),
    ]),
    selected,
  );
  hidden("processes", !n);
  if (model.sessions) {
    setOptions(
      saved,
      model.sessions.names.map((name) => [name, name]),
      saved.value,
    );
    for (const b of quick.querySelectorAll('[data-command="load"],[data-command="delete"]'))
      b.disabled = !saved.value;
  }
}
function table(title, headings, rows, noRows = "暂无数据", style = "", attrs = null) {
  const head = headings.map((h) => `<th scope="col">${esc(h)}</th>`).join("");
  const body = rows
    .map(
      (cells, i) =>
        `<tr ${attrs ? attrs(i) : ""}>${cells.map((c) => `<td>${c}</td>`).join("")}</tr>`,
    )
    .join("");
  return box(
    title,
    rows.length
      ? `<div class="scroll ${style}" tabindex="${attrs ? -1 : 0}">
    <table aria-label="${esc(title)}"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`
      : empty(noRows),
  );
}
function facts(title, data) {
  const body = Object.entries(data)
    .filter(([, v]) => v != null)
    .map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`)
    .join("");
  return box(title, `<div class="scroll" tabindex="0"><dl class="facts">${body}</dl></div>`);
}
function processList() {
  return (
    table(
      "本机进程",
      ["名称", "角色", "状态", "可用线路", "会话"],
      model.nodes.map((n) => [
        esc(nodeTitle(n)),
        esc(label(n)),
        badge(statusText[n.status], running(n) ? "good" : "warn"),
        n.total ? `${n.live} / ${n.total}` : "—",
        n.active,
      ]),
      "当前没有进程",
      "",
      (i) => {
        const row = model.nodes[i];
        return `data-node="${esc(row.name)}" aria-selected="${row.name === selected}" tabindex="${row.name === selected ? 0 : -1}"`;
      },
    ) + hint("选中进程后可重载配置或停止。双击一行可查看相应的转发设置。")
  );
}
function services(n) {
  if (n.map)
    return table(
      "端口映射",
      ["本机端口", "协议", "目标端口", "活跃", "累计", "上行", "下行", "错误"],
      n.map.map((r) => [
        r.listen_port,
        esc(r.protocol.toUpperCase()),
        r.target_port,
        format(r.active),
        format(r.opened),
        bytes(r.up_bytes),
        bytes(r.down_bytes),
        format(r.errors),
      ]),
    );
  if (n.transit || n.role === "transit")
    return table(
      "中继路径",
      ["线路", "状态", "已转发"],
      (n.transit || []).map((r) => [
        r.id,
        badge(r.active ? "转发中" : "未激活", r.active ? "good" : "muted"),
        bytes(r.bytes),
      ]),
      "当前没有启用的中继路径",
    );
  if (!n.service) {
    const s = n.summary || {};
    const rows = Object.entries({
      registrations: "累计登记",
      active: n.role === "relay" ? "当前连接对" : "有效登记",
      answers: "地址应答",
      relayed: "已转发帧",
      relay_bytes: "已转发字节",
      relay_limit: "转发额度",
      bytes: "已转发字节",
      rejected: "拒绝记录",
    })
      .filter(([key]) => key in s)
      .map(([key, title]) => [title, format(s[key])]);
    return table("转发统计", ["项目", "数值"], rows, "等待采样");
  }
  const a = table(
    "服务端口",
    ["编号", n.role === "entry" ? "监听端口" : "目标端口", "活跃", "累计建立", "输入", "已交付"],
    n.service.map((s) => [
      s.id || "默认",
      n.ports[s.id] || "—",
      format(s.active),
      format(s.opened),
      bytes(s.input_bytes),
      bytes(s.delivered_bytes),
    ]),
    "未配置服务",
    "compact",
  );
  const b = table(
    "活跃会话",
    [
      "会话",
      "服务",
      "策略",
      "主路",
      "副本",
      "补发候选",
      "确认等待",
      "暂避线路",
      "来源分类",
      "客户端时延",
      "重传",
    ],
    (n.session || []).map((s) => [
      "#" + esc(s.flow),
      s.service || "默认",
      badge(modes[s.mode] || s.mode, "info"),
      s.main_path || "—",
      s.copy_path || "—",
      s.reserve_path || "—",
      s.recovery_ms ? s.recovery_ms + " ms" : "—",
      s.cooldown_ms ? s.deferred_path + "（余 " + s.cooldown_ms + " ms）" : "—",
      esc(s.carrier === "unknown" ? "未匹配" : s.carrier || "—"),
      ms(s.client_rtt_ms),
      s.client_retransmits ?? "—",
    ]),
    "没有活跃会话",
    "medium",
  );
  return a + b;
}

function hops(n, p) {
  if (model.bundle && ["access", "origin"].includes(n.name)) {
    const id = p.id === 1 ? "A" : "B";
    return ["入口 " + id, "出口 " + id];
  }
  if (p.chain) return p.chain.split(">").slice(1, -1);
  if (p.type === "punch") return [];
  return [pathLabel(p)];
}
function diagram(n, compact = false) {
  const paths = n.mesh ? n.paths.filter((p) => p.chain) : n.paths;
  if (!paths.length) return empty("暂无候选线路");
  const layered = !compact && n.layers?.length;
  if (layered && !byRoute) return layeredDiagram(n, paths);
  let shown = paths;
  if (compact && paths.length > 2) {
    const other =
      paths.find((p) => p.id !== currentId && p.live) || paths.find((p) => p.id !== currentId);
    shown = paths.filter((p) => p === other || p.id === currentId);
  }
  const narrow = small.matches;
  const cols = Math.max(...shown.map((p) => hops(n, p).length), 1);
  const w = compact ? (narrow ? 325 : 558) : Math.max(558, 176 + cols * 92);
  const left = compact && narrow ? 49 : 65,
    right = w - left;
  const step = compact ? 48 : 70,
    height = step * shown.length + 8,
    center = height / 2;
  const cap = (x, title) => `<g transform="translate(${x},${center})">
    <rect class="device" x="-12" y="-15" width="24" height="16" rx="1"/>
    <path d="M-8 5H8M0 1V5" stroke="#566572"/>
    <text y="20">${title}</text></g>`;
  const lines = shown
    .map((p, i) => {
      const y = i * step + step / 2 + 4;
      const [state, color] = selectedAs(n, p);
      const available = p.usable;
      const full = hops(n, p);
      const labels = compact && full.length > 2 ? [full[0], "…", full.at(-1)] : full;
      const positions = labels
        .map((s, j) => {
          const x = left + ((right - left) * (j + 0.5)) / labels.length;
          const len = compact ? 9 : 12;
          return `<g><title>${esc(s)}</title><circle cx="${x}" cy="${y}" r="3.4" fill="white" stroke="currentColor" stroke-width="1.7"/>
        <text x="${x}" y="${y - 8}">${esc(s.length > len ? s.slice(0, len - 1) + "…" : s)}</text></g>`;
        })
        .join("");
      const info = `${p.id} · ${state}${available ? " · " + ms(p.rtt_ms) : ""}${!compact && available ? " · 丢失 " + loss(p.loss) : ""}`;
      const curve = `M${left - 16} ${center}H${left - 8}L${left + 8} ${y}H${right - 8}L${right + 8} ${center}H${right + 16}`;
      return `<g class="${color}" role="button" tabindex="0" data-route="${p.id}" aria-label="线路 ${p.id} ${esc(state)}，查看设置">
      <title>${esc(nameOf(p))}</title>
      <rect class="row-bg" x="${left}" y="${y - step / 2}" width="${right - left}" height="${step}"/>
      <path class="connection ${available ? "" : "offline"}" d="${curve}"/>
      ${positions || `<text x="${w / 2}" y="${y - 8}">直连</text>`}
      <text class="state" x="${w / 2}" y="${y + 17}">${esc(info)}</text></g>`;
    })
    .join("");
  const demo = model.bundle && ["access", "origin"].includes(n.name);
  const figure = `<div class="diagram ${compact ? "compact-graph" : cols >= 5 ? "wide-graph" : ""}">
    <svg viewBox="0 0 ${w} ${height}" text-anchor="middle" aria-label="端到端线路连接图" role="group">
      ${lines}${cap(left - 28, n.roaming ? "客户" : demo ? "接入" : "入口")}${cap(right + 28, demo || n.roaming ? "业务" : "出口")}
    </svg></div>`;
  const more =
    paths.length > shown.length
      ? `当前选中线路和另 1 条，共 ${paths.length} 条`
      : `可用 ${n.live} / ${paths.length}　活跃会话 ${format(n.active)}`;
  return box(
    "路径拓扑",
    figure +
      `<div class="figure-caption">${more}
    ${compact ? '<button data-view="graph">完整拓扑</button>' : "　选择路径可查看设置"}
    ${layered ? '<button type="button" data-command="toggle-topology">按节点显示</button>' : ""}</div>`,
  );
}
function pathList(n) {
  return table(
    "线路",
    ["编号", "名称", "用途", "时延", "探测丢失", "累计发送", "累计接收"],
    n.paths.map((p) => {
      const [use, color] = selectedAs(n, p);
      return [
        p.id,
        `<span title="${esc(nameOf(p))}">${esc(nameOf(p))}</span>`,
        badge(use, color),
        p.live ? ms(p.rtt_ms) : "—",
        p.available && p.enabled ? esc(loss(p.loss)) : "—",
        bytes(p.tx_bytes),
        bytes(p.rx_bytes),
      ];
    }),
    "等待探测",
    "compact",
    (i) => {
      const id = n.paths[i].id;
      return `data-id="${id}" aria-selected="${id === currentId}" tabindex="${id === currentId ? 0 : -1}"`;
    },
  );
}
function pathForm(n, p) {
  const key = [n.name, n.revision, p.id, n.partner?.revision || ""].join("/");
  hidden("ip-options", !n.ip_pool);
  hidden("edit-partner", !n.partner);
  hidden("quota-open", !n.quota_edit);
  const group = n.quota?.find((row) => row.paths & (1 << (p.id - 1)));
  put(
    "quota-open",
    group
      ? group.blocked
        ? "流量包已暂停…"
        : "流量包余 " + quotaSize(group.remaining) + "…"
      : "流量包…",
  );
  put("path-weight-label", n.ip_pool ? "线路权重" : "分流权重");
  if (editKey !== key && !dirty) {
    editKey = key;
    dirty = false;
    form.elements.penalty.value = p.penalty_ms;
    form.elements.weight.value = p.weight;
    form.elements.limit.value = p.limit ?? "";
    form.elements.standby.checked = !!p.standby;
    form.elements.in_pool.checked = !!p.in_pool;
    form.elements.pinned.checked = !!p.pinned;
    form.elements.partner.checked = !!n.partner;
    clearAddresses();
    for (const el of form.querySelectorAll("input")) {
      if (el.type === "checkbox") el.disabled = !n.edit;
      else el.readOnly = !n.edit;
    }
  }
  put("edit-title", `线路 ${p.id}　${nameOf(p)}${n.edit ? "" : "（只读）"}`);
  put(
    "edit-info",
    editKey !== key
      ? "配置已在别处更新，请重置后重试"
      : n.edit
        ? `已发送 ${format(p.tx_bytes)} B　${n.partner && form.elements.partner.checked ? "同时更新本机两端" : "只更新当前进程"}`
        : n.mesh
          ? "由组网文件管理"
          : "启动时加 --edit 可编辑手工线路",
  );
  byId("apply").disabled = !dirty || editKey !== key;
}

function mappingDiagram(n) {
  const narrow = small.matches,
    w = narrow ? 322 : 546,
    block = narrow ? 76 : 110;
  const sample = n.map.slice(0, 4),
    h = sample.length * 54 + 6;
  const lines = sample
    .map((p, i) => {
      const y = i * 54 + 30;
      const device = (x, role, port) => `<g transform="translate(${x},${y})">
      <rect class="device" width="${block}" height="36" y="-18"/>
      <text y="-3" x="${block / 2}">${role}</text>
      <text y="12" x="${block / 2}">${port}</text></g>`;
      const a = block + 10,
        b = w - a;
      return `<g class="${p.active ? "good" : "info"}">
      ${device(8, "监听端口", p.listen_port)}${device(w - block - 8, "目标端口", p.target_port)}
      <path class="connection" d="M${a} ${y}H${b}m-7 -4l7 4 -7 4"/>
      <text x="${w / 2}" y="${y - 7}">${esc(p.protocol.toUpperCase())} · 活跃 ${format(p.active)}</text>
      <text x="${w / 2}" y="${y + 16}">↑ ${bytes(p.up_bytes)}　↓ ${bytes(p.down_bytes)}</text></g>`;
    })
    .join("");
  return box(
    n.map.length > 4 ? "端口路径（前 4 条）" : "端口路径",
    `<div class="diagram mapping">
    <svg role="img" aria-label="端口转发方向和协议" text-anchor="middle" viewBox="0 0 ${w} ${h}">${lines}</svg></div>`,
  );
}
function chart(n) {
  const rows = n.history.slice(-30);
  const latest = rows.at(-1) || { tx: 0, rx: 0 };
  const combined = ["relay", "rendezvous", "transit"].includes(n.role);
  const max = Math.max(...rows.flatMap((r) => [r.tx, r.rx]), 1);
  const upper = 2 ** Math.ceil(Math.log2(max));
  const draw = (key) =>
    rows
      .map((r, i) => {
        const dt = latest.time - rows[0].time;
        const progress = dt > 0 ? (r.time - rows[0].time) / dt : i / (rows.length - 1);
        const x = 4 + 532 * Math.max(0, Math.min(1, progress));
        const y = 130 - (110 * r[key]) / upper;
        return `${i ? "L" : "M"}${x.toFixed(1)} ${y.toFixed(1)}`;
      })
      .join(" ");
  const legend = `<div class="figure-caption"><i class="key"></i>${combined ? "双向合计" : "发送"} ${bytes(latest.tx)}/s
      ${combined ? "" : `<i class="key rx"></i> 接收 ${bytes(latest.rx)}/s`}</div>`;
  const graph =
    rows.length < 2
      ? empty("等待两组速率采样")
      : `<svg role="img" class="graph" viewBox="0 0 540 153" aria-label="速率曲线，纵轴上限 ${bytes(upper)} 每秒">
     <text x="4" y="13">${bytes(upper)}/s</text>
     <path class="grid-line" d="M4 20H536M4 47.5H536M4 75H536M4 102.5H536M4 130H536"/>
     <path class="plot" d="${draw("tx")}"/>${combined ? "" : `<path class="plot rx" d="${draw("rx")}"/>`}
     <text x="4" y="148">${clock(rows[0].time)}</text>
     <text x="536" y="148" text-anchor="end">${clock(latest.time)}</text></svg>`;
  return box("实时速率", `<div class="chart">${graph}${legend}</div>`);
}

function traffic(n) {
  const s = n.summary || {};
  const detail = n.paths.length
    ? table(
        "线路使用量",
        ["线路", "探测", "登记", "业务封装", "载荷", "累计发送", "发送上限", "累计接收"],
        n.paths.map((p) => [
          p.id,
          bytes(p.tx_probe_bytes),
          bytes(p.tx_punch_bytes),
          bytes(p.tx_flow_bytes),
          bytes(p.tx_payload_bytes),
          bytes(p.tx_bytes),
          p.limit == null ? "不限" : bytes(p.limit),
          bytes(p.rx_bytes),
        ]),
        "",
        "compact",
      )
    : "";
  return (
    quotaTable(n) +
    chart(n) +
    detail +
    (n.paths.some((p) => p.repairs || p.feedback_bytes || p.probes_saved) ||
    n.session?.some((s) => s.mode === "economy")
      ? table(
          "省流补发（计入线路使用量）",
          ["线路", "缺包反馈", "随包确认", "补发帧数", "补发流量", "省去探测"],
          n.paths.map((p) => [
            p.id,
            bytes(p.feedback_bytes),
            format(p.piggybacks),
            format(p.repairs),
            bytes(p.repair_bytes),
            format(p.probes_saved),
          ]),
          "",
          "compact",
        )
      : "") +
    kernelTables(n) +
    facts("运行计数", {
      累计连接: s.opened,
      去重帧: s.duplicates,
      重传: s.retries,
      确认超时换路: s.early_switches,
      空闲回程换路: s.peer_handoffs,
      补发缓存超限: s.cache_evictions,
      空闲跳过轮数: s.idle_ticks,
      发送失败: s.unsent,
      拒绝: s.rejected,
      无效帧: s.invalid,
      错误: s.errors,
      缓冲区复用: n.buffers?.reused,
      缓冲区分配: n.buffers?.allocated,
      已发现节点: n.mesh?.learned,
      控制发送字节: n.mesh?.control_tx_bytes,
      控制接收字节: n.mesh?.control_rx_bytes,
      双向中继字节: s.bytes ?? s.relay_bytes,
      转发帧: s.relayed,
      接收批数: s.batches,
      最大批量: s.batch_peak,
      地址应答: s.answers,
    })
  );
}
function diagnosis(n) {
  const items = n.diagnostics
    .map(
      (row) =>
        "<li>" +
        badge(row.label, row.level === "error" ? "bad" : row.level) +
        "<strong>" +
        esc(row.item) +
        "</strong><span>" +
        esc(row.detail) +
        "</span></li>",
    )
    .join("");
  let html = box("当前状态", '<ul class="findings">' + items + "</ul>");
  if (!supportsPaths(n) || !running(n)) return html;
  const headers = [
    "模拟停用",
    "无路会话",
    "风险服务",
    "剩余候选",
    "涉及会话",
    "原路仍通",
    "需备用",
  ];
  html += table(
    "故障预演",
    headers,
    n.drills.map((r) =>
      [
        esc(r.cause + " " + r.paths),
        badge(r.blocked, r.blocked ? "warn" : "good"),
        esc(r.services || "—"),
        esc(r.candidates || "—"),
        r.affected,
        r.staying,
        r.standby,
      ].map(
        (text, i) =>
          '<span class="drill-label" aria-hidden="true">' + headers[i] + "</span>" + text,
      ),
    ),
    "有正在选路的会话时显示预演结果。",
    "drills",
  );
  return (
    html +
    hint(
      "按当前授权和在线状态逐项预演，不会停线或发送测试数据。剩余候选还需满足每个会话的规则，切换时间、带宽和目标服务另行验证。",
    )
  );
}

function networkView() {
  if (model.network_error) return empty(model.network_error);
  if (!model.network) return empty("正在读取本机网卡…");
  const rows = model.network;
  if (!rows.length) return empty("未检测到网卡。");
  const nic = rows.find((r) => r.index === networkIndex) || rows[0];
  networkIndex = nic.index;
  const count = (v) => (v == null ? "—" : bytes(v));
  const health = (r) => (!r.up ? "停用" : !r.running ? "未就绪" : r.loopback ? "回环" : "运行");
  const detail =
    nic.tx_bytes == null
      ? hint("系统没有提供这张网卡的收发计数。")
      : chart(nic) +
        hint(
          "收发错误 " +
            format(nic.tx_errors + nic.rx_errors) +
            "　接收丢弃 " +
            format(nic.rx_drops) +
            (nic.errors || nic.drops
              ? "　最近新增错误 " + format(nic.errors) + "、丢弃 " + format(nic.drops)
              : ""),
        );
  return (
    table(
      "系统网卡",
      ["网卡", "状态", "发送/秒", "接收/秒", "累计发送", "累计接收"],
      rows.map((r) => {
        const speed = r.history.at(-1);
        return [
          esc(r.name),
          health(r),
          count(speed?.tx),
          count(speed?.rx),
          count(r.tx_bytes),
          count(r.rx_bytes),
        ];
      }),
      "",
      "medium",
      (i) =>
        'data-interface="' +
        rows[i].index +
        '" aria-selected="' +
        (rows[i] === nic) +
        '" tabindex="' +
        (rows[i] === nic ? 0 : -1) +
        '"',
    ) +
    hint(
      nic.name +
        "　MTU " +
        (nic.mtu || "—") +
        "　IPv4 地址 " +
        nic.ipv4 +
        " 个　IPv6 地址 " +
        nic.ipv6 +
        " 个",
    ) +
    detail +
    hint("包含本机所有程序。回环、虚拟网卡和物理网卡可能重复计量，请单独看计费网卡。")
  );
}
function experimentView() {
  const { running, rows, progress, protocol, stage, summary } = model.experiment;
  const start = (p) =>
    `<button type="button" data-command="lab-start" data-protocol="${p}" ${running ? "disabled" : ""}>对照 ${p.toUpperCase()}</button>`;
  const controls = box(
    "30 ms 快线与 300 ms 慢线",
    hint("只走本机回环。先测省流补发，再测持续双发。每轮丢一个上行包，再中断快线 1.9 秒。") +
      `<div class="experiment-controls">${start("tcp")}${start("udp")}
    ${running ? '<button data-command="lab-stop" type="button">停止实验</button>' : ""}
    <span role="status">${protocol ? esc(protocol.toUpperCase() + " · " + stage) : "共约 27 秒"}</span>
    </div>` +
      (running ? `<progress aria-label="实验进度" max="100" value="${progress}"></progress>` : ""),
  );
  if (!rows.length)
    return controls + hint("实验使用临时端口和密钥，不需要服务器。进行中可以切到其他页面。");
  const value = (field, fmt, compare = false) => {
    const top = Math.max(1, ...rows.map((r) => r[field]));
    return rows.map((r) => {
      const n = r[field];
      if (n == null) return "未收到";
      const bar = compare
        ? `<svg aria-hidden="true" class="experiment-bar" viewBox="0 0 100 4" preserveAspectRatio="none"><rect width="${Math.max(0.5, (n / top) * 100)}" height="4" /></svg>`
        : "";
      return esc(fmt(n)) + bar;
    });
  };
  return (
    controls +
    table(
      "本次测量",
      ["指标", ...rows.map((r) => (r.mode === "duplicate" ? "持续双发" : modes[r.mode]))],
      [
        ["正常往返", ...value("rtt_ms", ms)],
        ["备路用量", ...value("backup_bytes", (n) => format(n) + " B", true)],
        ["两路合计", ...value("steady_total_bytes", (n) => format(n) + " B", true)],
        ["单包到达", ...value("drop_ms", ms)],
        ["客户回显最长间隔", ...value("reply_gap_ms", ms, true)],
        ["目标收包最长间隔", ...value("gap_ms", ms, true)],
        ["仅慢线往返", ...value("slow_rtt_ms", ms)],
        ["恢复后往返", ...value("restored_ms", ms)],
        ["目标缺少 / 未回显", ...rows.map((r) => `${r.up_missing} / ${r.echo_missing}`)],
      ],
    ) +
    (summary ? "<strong>" + esc(summary) + "</strong>" : "") +
    hint(
      `每轮发送 ${rows[0].sent} 条。用量统计正常期约 4 秒内中继收到的双向封装字节，含探测。单包到达从首次发送算起。最长间隔取断路前后两条相邻记录的到达时间差，客户回显还要走回程。`,
    )
  );
}
function view(n) {
  if (page === "experiment") return experimentView();
  if (page === "network") return networkView();
  if (page === "diagnosis") return diagnosis(n);
  if (page === "pools") return subscriptionView(n);
  if (page === "hardware") {
    const c = model.hardware;
    return (
      facts("当前转发程序", {
        处理器配置: c.profile,
        选路指令集: c.rank.toUpperCase(),
        "L2 缓存": Number(c.l2_kib) ? format(c.l2_kib) + " KiB" : "未知",
        缓存行: c.cache_line + " B",
        每档空闲缓冲上限: c.buffers_per_class + " 个",
        "UDP 中继批量上限": c.udp_relay_batch + " 个包",
        "AES-256-GCM": c.aes256gcm === "1" ? "可用" : "本机不支持",
        "HTTPS 订阅": c.pool_https === "1" ? "可用" : "未编译",
        "Linux eBPF 与 XDP": c.bpf === "1" ? "已编译，启用情况见流量统计" : "未编译",
      }) + hint("根据本机可用指令集和缓存容量自动选择。")
    );
  }
  if (page === "session") return processList();
  if (page === "events")
    return table(
      "最近 100 条事件",
      ["时间", "线路", "事件"],
      n.events.map((e) => [
        clock(e.time),
        e.id || "—",
        badge(
          e.description || actions[e.kind] || e.kind,
          /down|failed|expired|exhausted|rejected/.test(e.kind) ? "warn" : "",
        ),
      ]),
      "尚无事件",
      "events",
    );
  if (!running(n))
    return box(
      "进程状态",
      empty(n.status === "failed" ? "启动失败，请检查配置、密钥和端口占用。" : "进程已停止。"),
    );
  if (!n.stamp) return empty("正在读取进程状态…");
  if (page === "services") return n.map ? mappingDiagram(n) + services(n) + chart(n) : services(n);
  if (page === "traffic") return traffic(n);
  if (!n.paths.length) return empty("正在等待线路信息…");
  if (page === "graph") return diagram(n) + pathList(n) + segmentTable(n);
  return diagram(n, true) + pathList(n) + segmentTable(n, currentId);
}

function refreshView(n) {
  const el = byId("view");
  const html = view(n);
  if (html === el.content) return;
  const focus = document.activeElement;
  const key =
    el.contains(focus) &&
    ["id", "route", "node", "interface", "subscription", "protocol", "command"].find(
      (k) => focus.dataset[k],
    );
  const scrolling = ".scroll,.diagram";
  const old = [...el.querySelectorAll(scrolling)].map((c) => [
    c.scrollLeft,
    c.scrollTop,
    c === focus,
  ]);
  el.innerHTML = html;
  el.content = html;
  el.classList.toggle("stretch", ["session", "events", "hardware"].includes(page));
  el.querySelectorAll(scrolling).forEach((c, i) => {
    if (old[i]) {
      [c.scrollLeft, c.scrollTop] = old[i];
      if (old[i][2]) c.focus({ preventScroll: true });
    }
  });
  if (key)
    el.querySelector(`[data-${key}="${CSS.escape(focus.dataset[key])}"]`)?.focus({
      preventScroll: true,
    });
}
function paint() {
  const n = model.current;
  selected = n?.name || "";
  hidden("layout", false);
  hidden("gate", true);
  navigation();
  const tunnel = page === "tunnel";
  const plain = ["session", "limits"].includes(page) && model.sessions;
  const create = tunnel || plain;
  if (tunnel) tunnels.paint();
  hidden("tunnel-form", !tunnel);
  hidden("create-tunnel", !tunnel);
  hidden("basic", page === "limits");
  hidden("limits", page !== "limits");
  const info =
    ["hardware", "network", "experiment"].includes(page) || (page === "pools" && !n?.subscribed);
  const active = n && running(n);
  const path =
    active && page === "paths" && (n.paths.find((p) => p.id === currentId) || n.paths[0]);
  put("scope", model.demo ? "本机回环演示" : "本机控制台");
  const heading = tunnel
    ? "隧道的基本选项"
    : create
      ? page === "limits"
        ? "转发连接的超时与限制"
        : "端口转发的基本选项"
      : page === "session"
        ? "管理本机进程"
        : info
          ? views[page]
          : `${nodeTitle(n)}的${views[page]}`;
  put("title", heading);
  hidden("process-line", !n || create || info || page === "session");
  if (n && !create && !info && page !== "session") {
    const up = active ? `　已运行 ${duration(n.uptime)}` : "";
    const transport =
      n.transport && n.protocol !== n.transport ? "　外层 " + n.transport.toUpperCase() : "";
    byId("process-line").innerHTML =
      `<span>${esc(label(n))}${esc(transport)}${n.cipher ? "　" + badge(cipherLabels[n.cipher], n.cipher === "none" ? "warn" : "") : ""}</span><span>
      ${badge(statusText[n.status], active ? "good" : "warn")}${up}</span>`;
  }
  hidden("quick", !plain);
  hidden("open", !plain);
  hidden("reset", !create && !dirty);
  hidden("view", create);
  hidden("path-form", !path);
  hidden("apply", !path || !n?.edit);
  hidden("configure", page !== "graph");
  if (path) {
    currentId = path.id;
    pathForm(n, path);
  }
  if (!create) refreshView(n);
  const lab = model.demo && ["paths", "graph", "session"].includes(page);
  hidden("lab", !lab);
  if (lab) {
    const d = model.demo,
      online = running(model.nodes.find((p) => p.name === "in-1"));
    put(
      "lab-stats",
      `通过 ${format(d.passed)} 次　失败 ${format(d.failed)} 次　后端连接 ${d.connections} 条`,
    );
    put("toggle", online ? "停用入口 A" : "恢复入口 A");
    byId("toggle").dataset.command = online ? "stop" : "start";
  }
  hidden(
    "reload",
    create ||
      info ||
      model.sessions ||
      !active ||
      !["forward", "entry", "exit", "transit"].includes(n?.role),
  );
  hidden("power", create || info || !n);
  put("power", model.sessions ? "关闭会话" : active ? "停止进程" : "启动进程");
  byId("power").dataset.command = model.sessions || active ? "stop" : "start";
  if (Date.now() >= messageUntil)
    put(
      "status",
      tunnel
        ? "每个新隧道单独生成密钥"
        : create
          ? "固定目标转发，不附加加密"
          : n?.stamp
            ? `更新于 ${clock(n.stamp)}`
            : "就绪",
    );
}
let sequence = 0;
async function refresh(name = selected) {
  const serial = ++sequence;
  fetching = true;
  try {
    if (!token) throw new Error("请从终端打开带访问令牌的完整本机链接。");
    const next = await api(
      "state?node=" + encodeURIComponent(name) + (page === "network" ? "&network=1" : ""),
    );
    if (serial !== sequence) return;
    if (model && model.current?.name !== next.current?.name) currentId = 0;
    model = next;
    if (byId("notice").dataset.disconnected) {
      report();
      delete byId("notice").dataset.disconnected;
    }
    const first = !page;
    paint();
    if (first && model.sessions && !small.matches) byId("t-port").focus();
  } catch (error) {
    if (serial !== sequence) return;
    if (!model || !token) {
      hidden("layout", true);
      hidden("gate", false);
      put("gate", token ? "无法连接本机控制台，正在重试。" : error.message);
    } else {
      report("连接中断，正在重试。当前显示上次快照。", true);
      byId("notice").dataset.disconnected = "yes";
    }
    if (!(error instanceof TypeError) && token && error.name !== "AbortError")
      console.error(error.message);
  } finally {
    if (serial === sequence) fetching = false;
  }
}
async function discard() {
  if (!dirty) return true;
  if (!(await ask("放弃线路修改？", "参数尚未应用，切换将恢复上次生效的值。", "放弃")))
    return false;
  editKey = "";
  dirty = false;
  return true;
}
async function switchPage(key, id = 0) {
  if (busy || !model || dialog.open) return;
  if (key !== page || (id && id !== currentId)) {
    if (!(await discard())) {
      navigation();
      return;
    }
    byId("view").content = null;
    page = key;
    if (id) currentId = id;
    if (connectionViews.includes(key)) expand(true);
    report();
    messageUntil = 0;
    paint();
    if (page === "network") await refresh();
  }
}
async function choose(name, show = false) {
  if (busy || !name || !(await discard())) {
    nodes.value = selected;
    return;
  }
  const next = model.nodes.find((n) => n.name === name);
  if (!next) return;
  if (show || model.sessions || page === "hardware")
    page = supportsPaths(next) ? "paths" : "services";
  if (!supportsPaths(next) && ["paths", "graph"].includes(page)) page = "services";
  report();
  messageUntil = 0;
  await refresh(name);
}
function submitted() {
  return { values: Object.fromEntries(new FormData(quick)), name: profile.value.trim() };
}
async function perform(action, target = selected, argument = "") {
  if (busy || !model || dialog.open) return;
  if (action === "toggle-topology") {
    byRoute = !byRoute;
    return refreshView(model.current);
  }
  if (action === "subscription-add") return byId("subscription-dialog").showModal();
  const current = model.current;
  const params = { node: target, action };
  if (action === "subscription-open") params.name = argument;
  if (action === "lab-start") params.protocol = argument;
  if (["stop", "reload", "start"].includes(action) && dirty && !(await discard())) return;
  if (action === "stop") {
    const node = model.nodes.find((n) => n.name === target);
    const safe =
      model.demo && target === "in-1" && model.nodes.find((n) => n.name === "access").live === 2;
    if (
      !(await ask(
        "停止 " + nodeTitle(node) + "？",
        safe
          ? "另一组网关当前可用。停用后可观察连接能否持续。"
          : "此进程负责的连接可能中断。重启会清零进程计数，保留流量包用量。",
        "确认停止",
      ))
    )
      return;
  } else if (action === "path") {
    const values = new FormData(form);
    if (!dirty || !current?.edit || editKey.split("/")[1] !== current.revision) return;
    params.revision = editKey.split("/")[1];
    params.settings = {
      id: currentId,
      penalty: values.get("penalty"),
      weight: values.get("weight"),
      standby: values.has("standby"),
      limit: values.get("limit") || null,
    };
    if (current.ip_pool) {
      params.settings.in_pool = values.has("in_pool");
      params.settings.pinned = values.has("pinned");
      if (current.partner && values.has("partner")) params.partner = editKey.split("/")[3];
    }
    const p = current.paths.find((p) => p.id === currentId);
    if (
      current.ip_pool &&
      ((params.settings.pinned && !p.pinned) || (!params.settings.in_pool && p.in_pool)) &&
      !(await ask(
        "调整允许使用的 IP？",
        params.settings.pinned
          ? "固定后只使用此 IP。该地址不可用时不会自动切换。"
          : "该线路将停止探测和转发。请确认其他地址可以使用。",
        "应用",
      ))
    )
      return;
    if (
      params.settings.limit !== null &&
      Number(params.settings.limit) <= p.tx_bytes &&
      !(await ask(
        "停用这条线路的发送？",
        "新上限已达到，应用后将停止通过这条线路发送，包括探测包。",
        "应用",
      ))
    )
      return;
  } else if (action === "open" || action === "save") {
    if (!quick.checkValidity()) {
      const invalid = quick.querySelector(":invalid");
      await switchPage(invalid.closest("#limits") ? "limits" : "session");
      quick.reportValidity();
      return;
    }
    Object.assign(params, submitted());
    if (action === "save") {
      if (!params.name) {
        profile.focus();
        report("请先输入会话名称", true);
        return;
      }
      params.revision = model.sessions.revision;
      if (model.sessions.names.includes(params.name)) {
        if (
          !(await ask(
            "覆盖已保存的会话？",
            params.name + " 的保存内容将被替换，正在运行的会话不受影响。",
            "覆盖",
          ))
        )
          return;
        params.replace = true;
      }
    }
  } else if (action === "load" || action === "delete") {
    params.name = saved.value;
    if (!params.name) return;
    params.revision = model.sessions.revision;
    if (
      action === "delete" &&
      !(await ask(
        "删除已保存的会话？",
        params.name + " 将从列表中删除，正在运行的会话不受影响。",
        "删除",
      ))
    )
      return;
  } else if (action === "reset") {
    if (page === "tunnel") tunnels.reset();
    else if (!quick.hidden) {
      quick.reset();
      saved.selectedIndex = -1;
      profile.value = "";
      quick.elements.port.focus();
    } else {
      dirty = false;
      editKey = "";
    }
    report("已恢复原值");
    paint();
    return;
  }
  busy = true;
  sequence++;
  fetching = false;
  document.body.setAttribute("aria-busy", "true");
  try {
    const result = await api("action", params);
    let next = selected;
    if (action === "load") {
      for (const [name, value] of Object.entries(result.values))
        quick.elements.namedItem(name).value = value;
      profile.value = result.name;
    }
    if (action === "subscription-open") {
      next = result.name;
      page = "pools";
    }
    if (action === "open") {
      page = "services";
      next = result.name;
      expand(true);
    }
    if (action === "delete" && profile.value === params.name) profile.value = "";
    if (action === "path") {
      dirty = false;
      editKey = "";
    }
    report(
      {
        refresh: "已刷新",
        "pool-refresh": "已请求检查节点池",
        "subscription-open": "已打开客户订阅",
        "lab-start": "本机实验正在运行",
        "lab-stop": "正在停止本机实验",
        stop: "已停止 " + target,
        start: "已启动 " + target,
        reload: "已重载配置",
        path: "线路设置已生效",
        open: "已打开 " + result.name,
        load: "已载入 " + result.name,
        save: "已保存 " + result.name,
        delete: "已删除 " + result.name,
        test: `${result.count} 次校验通过，后端连接 ${result.connections} 条`,
      }[action],
    );
    await refresh(next);
    if (action === "save") {
      saved.value = result.name;
      navigation();
    }
  } catch (error) {
    report(error instanceof TypeError ? "操作未完成，请检查本机连接。" : error.message, true);
    await refresh();
  } finally {
    busy = false;
    document.body.removeAttribute("aria-busy");
  }
}

tree.addEventListener("click", (e) => {
  if (busy || !model) return;
  const item = e.target.closest("[role=treeitem]");
  if (!item) return;
  if (item.id === "branch") expand(item.getAttribute("aria-expanded") !== "true");
  else switchPage(item.dataset.view);
  item.focus({ preventScroll: true });
});
tree.addEventListener("keydown", (e) => {
  if (busy) return;
  const list = Array.from(tree.querySelectorAll("[role=treeitem]")).filter((el) => el.offsetHeight);
  const item = e.target.closest("[role=treeitem]");
  const index = list.indexOf(item);
  let next;
  if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
    if (item.id === "branch") expand(e.key === "ArrowRight");
    else if (e.key === "ArrowLeft" && item.closest("[role=group]")) byId("branch").focus();
    else return;
    e.preventDefault();
    return;
  }
  if (e.key === "ArrowUp") next = list[index - 1];
  else if (e.key === "ArrowDown") next = list[index + 1];
  else if (e.key === "Home") next = list[0];
  else if (e.key === "End") next = list.at(-1);
  else if (["Enter", " "].includes(e.key)) next = item;
  else return;
  e.preventDefault();
  if (next) {
    next.focus();
    if (next.dataset.view) switchPage(next.dataset.view);
    else if (next === item) expand(next.getAttribute("aria-expanded") !== "true");
  }
});
document.addEventListener("click", async (e) => {
  if (busy || dialog.open || !model) return;
  const button = e.target.closest("button");
  if (button) {
    if (button.dataset.command)
      perform(
        button.dataset.command,
        button.id === "toggle" ? "in-1" : selected,
        button.dataset.subscription || button.dataset.protocol,
      );
    else if (button.dataset.node) choose(button.dataset.node);
    if (button.dataset.view) switchPage(button.dataset.view);
    return;
  }
  const row = e.target.closest("[data-id],[data-route],[data-node],[data-interface]");
  if (!row) return;
  if (row.dataset.interface) {
    networkIndex = Number(row.dataset.interface);
    refreshView(model.current);
    byId("view")
      .querySelector('[data-interface][aria-selected="true"]')
      ?.focus({ preventScroll: true });
    return;
  }
  if (row.dataset.node) return choose(row.dataset.node);
  const id = Number(row.dataset.route || row.dataset.id);
  await switchPage(row.dataset.route ? "paths" : page, id);
  byId("view").querySelector(`[data-id="${id}"]`)?.focus({ preventScroll: true });
});
byId("view").addEventListener("dblclick", (e) => {
  const row = e.target.closest("[data-node]");
  if (row) choose(row.dataset.node, true);
});
byId("view").addEventListener("keydown", (e) => {
  const row = e.target.closest("[data-id],[data-node],[data-route],[data-interface]");
  if (!row || busy) return;
  if (["Enter", " "].includes(e.key)) {
    e.preventDefault();
    if (row.dataset.interface) row.click();
    else if (row.dataset.node) choose(row.dataset.node, true);
    else if (row.dataset.route || page === "graph")
      switchPage("paths", Number(row.dataset.route || row.dataset.id));
    else if (!form.hidden) form.elements.penalty.focus();
    return;
  }
  if (!row.dataset.route && ["ArrowUp", "ArrowDown", "Home", "End"].includes(e.key)) {
    e.preventDefault();
    const next = {
      ArrowUp: row.previousElementSibling,
      ArrowDown: row.nextElementSibling,
      Home: row.parentElement.firstElementChild,
      End: row.parentElement.lastElementChild,
    }[e.key];
    if (next) {
      next.scrollIntoView({ block: "nearest" });
      next.click();
    }
  }
});
document.addEventListener("keydown", (e) => {
  if (document.querySelector("dialog[open]") || busy || !model) return;
  if (e.altKey) {
    switch (e.key.toLowerCase()) {
      case "c": {
        const active = tree.querySelector("[aria-selected=true]");
        if (connectionViews.includes(page)) expand(true);
        (small.matches ? byId("category") : active).focus();
        break;
      }
      case "p":
        nodes.focus();
        break;
      case "r":
        perform("refresh");
        break;
      default:
        return;
    }
    e.preventDefault();
  } else if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
    e.preventDefault();
    if (page === "tunnel") byId("tunnel-form").requestSubmit();
    else if (!quick.hidden) quick.requestSubmit();
    else if (!form.hidden) form.requestSubmit();
  } else if (e.key === "Escape" && dirty) {
    e.preventDefault();
    perform("reset");
  }
});
quick.addEventListener("submit", (e) => {
  e.preventDefault();
  perform("open");
});
form.addEventListener("submit", (e) => {
  e.preventDefault();
  perform("path");
});
function clearAddresses() {
  put("path-endpoints", "");
  hidden("path-endpoints", true);
  hidden("replace-ip", true);
  byId("replace-ip").onclick = null;
  put("path-addresses", "查看 IP");
}
byId("path-addresses").onclick = async () => {
  if (!byId("path-endpoints").hidden) return clearAddresses();
  const key = editKey;
  try {
    const result = await api("action", { action: "path-addresses", node: selected });
    if (key !== editKey || page !== "paths") return;
    const item = result.addresses[currentId];
    if (!item) return;
    put("path-endpoints", "本机 " + item.local + " → 对端 " + item.peer);
    hidden("path-endpoints", false);
    put("path-addresses", "隐藏 IP");
    if (model.current.replace_ip) {
      hidden("replace-ip", false);
      byId("replace-ip").onclick = () => {
        if (key !== editKey || dirty) return report("请先应用或重置线路设置。", true);
        tunnels.replace(item, currentId, model.current);
      };
    }
  } catch (e) {
    report(e.message, true);
  }
};
form.addEventListener("input", (e) => {
  if (e.target === form.elements.pinned && e.target.checked) form.elements.in_pool.checked = true;
  if (e.target === form.elements.in_pool && !e.target.checked) form.elements.pinned.checked = false;
  dirty = true;
  byId("apply").disabled = false;
  hidden("reset", false);
});
nodes.addEventListener("change", () => choose(nodes.value));
byId("category").addEventListener("change", (e) => switchPage(e.target.value));
saved.addEventListener("change", () => {
  navigation();
});
saved.addEventListener("dblclick", () => perform("load"));
saved.addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    e.preventDefault();
    perform("load");
  }
});
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && !busy && token) refresh();
});
quick.noValidate = true;
setup();
refresh();
setInterval(() => {
  if (!document.hidden && token && !busy && !fetching && !document.querySelector("dialog[open]"))
    refresh();
}, 2000);
