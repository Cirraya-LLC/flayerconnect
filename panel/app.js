"use strict";

const byId = (id) => document.getElementById(id);
const esc = (value) =>
  String(value ?? "").replace(
    /[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c],
  );
const format = (value) => Number(value || 0).toLocaleString(document.documentElement.lang);
const clock = (time) =>
  time ? new Date(time).toLocaleTimeString(document.documentElement.lang, { hour12: false }) : "—";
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
    ? tr`${Math.floor(v / 86400)} 天 ${Math.floor(v / 3600) % 24} 小时`
    : v >= 3600
      ? tr`${Math.floor(v / 3600)} 小时 ${Math.floor(v / 60) % 60} 分`
      : v >= 60
        ? tr`${Math.floor(v / 60)} 分 ${v % 60} 秒`
        : tr`${v} 秒`;
const ms = (v) => (Number.isFinite(v) ? `${Number(v).toFixed(v < 1 ? 2 : 1)} ms` : "—");
const loss = (v) => (v > 0 && v < 0.001 ? "<0.1%" : `${(100 * (v || 0)).toFixed(1)}%`);
const modes = localLabels({
  auto: "自动智能",
  game: "游戏优先",
  bandwidth: "极速带宽",
  stable: "极致稳定",
  cost: "最低成本",
  best: "优选",
  duplicate: "双发",
  stripe: "分流",
  adaptive: "自适应",
  economy: "省流补发",
});
const demand = localLabels({ interactive: "交互", balanced: "均衡", bulk: "大流量" });
const demandReason = localLabels({
  startup: "等待首包",
  idle: "暂时空闲",
  small: "低负载",
  mixed: "混合流量",
  sustained: "持续传输",
  manual: "手动策略",
});
const roles = localLabels({
  entry: "入口",
  exit: "出口",
  relay: "中继",
  forward: "端口映射",
  transit: "多跳中继",
  rendezvous: "地址登记",
});
const actions = localLabels({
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
  "device-session": "已启用新会话密钥",
  "device-session-expired": "会话密钥已过期，等待重新配对",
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
  "services-changed": "服务端口已更新",
});
const statusText = localLabels({
  running: "运行中",
  stopped: "已停止",
  starting: "启动中",
  stopping: "停止中",
  failed: "启动或运行失败",
});
let token = location.hash.slice(1);
try {
  if (token) sessionStorage.setItem("flayer", token);
  else token = sessionStorage.getItem("flayer") || "";
} catch {
  /* Session storage may be disabled by the browser. */
}
history.replaceState(null, "", location.pathname);
const running = (n) => n.status === "running";
const label = (n) =>
  [n.protocol.toUpperCase(), roles[n.role] || tr("未知")].filter(Boolean).join(" ");
const nodeTitle = (n) =>
  model.demo
    ? {
        access: tr("接入端"),
        origin: tr("业务端"),
        "in-1": tr("入口 A"),
        "in-2": tr("入口 B"),
        "out-1": tr("出口 A"),
        "out-2": tr("出口 B"),
      }[n.name] || n.name
    : processTitle(n.name);

// The backend uses a stable identifier for managed tunnels and subscriptions.
function processTitle(name) {
  if (!model.sessions || document.documentElement.lang !== "en") return name;
  return name.replace(/·(入口|出口|订阅)$/u, (_, role) => " · " + tr(role));
}

async function api(path, data) {
  const headers = {
    Authorization: "Bearer " + token,
    "Accept-Language": document.documentElement.lang,
  };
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
      throw new Error(tr("请使用启动终端中显示的完整本机链接重新打开面板。"));
    }
    const result = await response.json();
    if (!response.ok) {
      const error = new Error(result.error || tr("请求未完成"));
      error.messages = result.messages;
      throw error;
    }
    return result;
  } finally {
    clearTimeout(limit);
  }
}

function striped(s) {
  return !s.copy_path && (s.selected_mask & (s.selected_mask - 1)) !== 0;
}
function sendingPaths(s) {
  if (!striped(s)) return s.main_path || "—";
  const paths = [];
  for (let i = 0; i < 32; i++) if (s.selected_mask & (1 << i)) paths.push(i + 1);
  return tr("分流") + " " + paths.join(", ");
}
function selectedAs(n, p) {
  const rows = n.session || [];
  if (p.in_pool === 0) return [tr("已排除"), "muted"];
  if (!p.enabled && n.paths.some((p) => p.pinned)) return [tr("未选中"), "muted"];
  if (!p.enabled) return [tr("未授权"), "muted"];
  if (p.quota_blocked) return [tr("流量包暂停"), "warn"];
  if (p.peer_blocked) return [tr("对端停用"), "warn"];
  if (p.exhausted) return [tr("额度用尽"), "warn"];
  if (!p.available) return [n.ip_pool ? tr("本机无此 IP") : tr("等待发现"), "muted"];
  if (!p.live) return [n.ip_pool ? tr("等待探测") : tr("离线"), "warn"];
  if (rows.some((r) => striped(r) && r.selected_mask & (1 << (p.id - 1))))
    return [tr("分流"), "info"];
  if (rows.some((r) => r.main_path === p.id)) return [tr("主路"), "good"];
  if (rows.some((r) => r.copy_path === p.id)) return [tr("副本"), "info"];
  if (rows.some((r) => r.reserve_path === p.id)) return [tr("补发候选"), "info"];
  return p.standby ? [tr("备用"), "muted"] : [tr("就绪"), "good"];
}
function pathLabel(p) {
  return p.chain || p.domain || tr("线路 ") + p.id;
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
const views = localLabels({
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
});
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

// Keep a validation error readable after a language change without replaying the action.
let warning;
function warn(error) {
  warning = error;
  const text =
    typeof error === "string"
      ? tr(error)
      : error instanceof TypeError
        ? tr("操作未完成，请检查本机连接。")
        : (error.messages?.[document.documentElement.lang] ?? error.message);
  put("notice", text);
  hidden("notice", false);
}
function report(message = "") {
  warning = null;
  put("notice", "");
  hidden("notice", true);
  messageUntil = Date.now() + 4500;
  put("status", message);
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
  localizeTree();
  nodes.size = small.matches ? 1 : 6;
  small.addEventListener("change", () => {
    nodes.size = small.matches ? 1 : 6;
    if (model) paint();
  });
}
function localizeTree() {
  const collapsed = byId("branch")?.getAttribute("aria-expanded") === "false";
  const item = (key) =>
    `<div role="treeitem" data-view="${key}" tabindex="-1"><span>${views[key]}</span></div>`;
  tree.innerHTML =
    item("tunnel") +
    item("session") +
    item("pools") +
    `<div role="treeitem" id="branch" tabindex="-1" aria-expanded="true" aria-label="${tr("连接")}">
    <i aria-hidden="true">−</i><span>${tr("连接")}</span><div role="group">${connectionViews.map(item).join("")}</div>
    </div>` +
    item("events") +
    item("network") +
    item("experiment") +
    item("hardware");
  byId("category").innerHTML = Object.entries(views)
    .map(([key, text]) => `<option value="${key}">${text}</option>`)
    .join("");
  if (collapsed) expand(false);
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
  const regular = model.sessions ? tr("普通转发") : tr("会话");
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
function table(title, headings, rows, noRows = tr("暂无数据"), style = "", attrs = null) {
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
    .map(([k, v]) => `<dt>${esc(tr(k))}</dt><dd>${esc(v)}</dd>`)
    .join("");
  return box(title, `<div class="scroll" tabindex="0"><dl class="facts">${body}</dl></div>`);
}
function processList() {
  return (
    table(
      tr("本机进程"),
      [tr("名称"), tr("角色"), tr("状态"), tr("可用线路"), tr("会话")],
      model.nodes.map((n) => [
        esc(nodeTitle(n)),
        esc(label(n)),
        badge(statusText[n.status], running(n) ? "good" : "warn"),
        n.total ? `${n.live} / ${n.total}` : "—",
        n.active,
      ]),
      tr("当前没有进程"),
      "",
      (i) => {
        const row = model.nodes[i];
        return `data-node="${esc(row.name)}" aria-selected="${row.name === selected}" tabindex="${row.name === selected ? 0 : -1}"`;
      },
    ) + hint(tr("选中进程后可重载配置或停止。双击一行可查看相应的转发设置。"))
  );
}
function backendTable(n) {
  const udp = n["udp-backend"];
  if (!udp) return tcpBackendTable(n);
  return (
    tcpBackendTable(n) +
    table(
      tr("UDP 目标（1 为主目标）"),
      [
        n.map ? tr("本机端口") : tr("服务"),
        tr("目标序号"),
        tr("状态"),
        tr("活跃"),
        tr("累计建立"),
        tr("已撤回映射"),
      ],
      udp.map((r) => [
        r.listen_port || r.service || tr("默认"),
        r.slot,
        r.eligible ? tr("可接收新映射") : tr("暂不可用"),
        format(r.active),
        format(r.opened),
        format(r.withdrawn),
      ]),
    )
  );
}
function tcpBackendTable(n) {
  if (!n.backend) return "";
  const status = {
    unknown: tr("尚未尝试"),
    probing: tr("重试中"),
    ready: tr("最近成功"),
    retry: tr("可以重试"),
  };
  return table(
    tr("TCP 目标（1 为主目标）"),
    [
      n.map ? tr("本机端口") : tr("服务"),
      tr("目标序号"),
      tr("状态"),
      tr("连接中"),
      tr("活跃"),
      tr("累计建立"),
      tr("连接失败"),
      tr("超时"),
      tr("跳过"),
    ],
    n.backend.map((r) => [
      r.listen_port || r.service || tr("默认"),
      r.slot,
      r.cooldown_ms ? tr`暂避 ${r.cooldown_ms} ms` : status[r.state] || "—",
      format(r.pending),
      format(r.active),
      format(r.connected),
      format(r.failures),
      format(r.timeouts),
      format(r.skipped),
    ]),
  );
}
function services(n) {
  if (n.map)
    return (
      table(
        `${tr("端口映射")} (${format(n.map.length)})`,
        [
          tr("本机端口"),
          tr("协议"),
          tr("目标端口"),
          tr("活跃"),
          tr("累计"),
          tr("上行"),
          tr("下行"),
          tr("错误"),
        ],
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
      ) + backendTable(n)
    );
  if (n.transit || n.role === "transit")
    return table(
      tr("中继路径"),
      [tr("线路"), tr("状态"), tr("已转发")],
      (n.transit || []).map((r) => [
        r.id,
        badge(r.active ? tr("转发中") : tr("未激活"), r.active ? "good" : "muted"),
        bytes(r.bytes),
      ]),
      tr("当前没有启用的中继路径"),
    );
  if (!n.service) {
    const s = n.summary || {};
    const rows = Object.entries({
      registrations: tr("累计登记"),
      active: n.role === "relay" ? tr("当前连接对") : tr("有效登记"),
      answers: tr("地址应答"),
      relayed: tr("已转发帧"),
      relay_bytes: tr("已转发字节"),
      relay_limit: tr("转发额度"),
      bytes: tr("已转发字节"),
      rejected: tr("拒绝记录"),
    })
      .filter(([key]) => key in s)
      .map(([key, title]) => [title, format(s[key])]);
    return table(tr("转发统计"), [tr("项目"), tr("数值")], rows, tr("等待采样"));
  }
  const a = table(
    tr("服务端口"),
    [
      tr("编号"),
      n.role === "entry" ? tr("监听端口") : tr("目标端口"),
      tr("活跃"),
      tr("累计建立"),
      tr("输入"),
      tr("已交付"),
    ],
    n.service.map((s) => [
      s.id || tr("默认"),
      n.ports[s.id] || "—",
      format(s.active),
      format(s.opened),
      bytes(s.input_bytes),
      bytes(s.delivered_bytes),
    ]),
    tr("未配置服务"),
    "compact",
  );
  const classified = n.session?.some((s) => s.class);
  const b = table(
    tr("活跃会话"),
    [
      tr("会话"),
      tr("服务"),
      tr("策略"),
      tr("发送线路"),
      ...(classified ? [tr("发送需求"), tr("分类变化")] : []),
      tr("副本"),
      tr("补发候选"),
      tr("确认等待"),
      tr("暂避线路"),
      tr("来源分类"),
      tr("客户端时延"),
      tr("重传"),
    ],
    (n.session || []).map((s) => [
      "#" + esc(s.flow),
      s.service || tr("默认"),
      badge(modes[s.mode] || s.mode, "info"),
      sendingPaths(s),
      ...(classified
        ? [
            s.class
              ? esc(
                  [demand[s.class] || tr("未知"), demandReason[s.class_reason]]
                    .filter(Boolean)
                    .join(" · "),
                )
              : "—",
            s.class_changes == null ? "—" : format(s.class_changes),
          ]
        : []),
      s.copy_path || "—",
      s.reserve_path || "—",
      s.recovery_ms ? s.recovery_ms + " ms" : "—",
      s.cooldown_ms ? tr`${s.deferred_path}（余 ${s.cooldown_ms} ms）` : "—",
      esc(s.carrier === "unknown" ? tr("未匹配") : s.carrier || "—"),
      ms(s.client_rtt_ms),
      s.client_retransmits ?? "—",
    ]),
    tr("没有活跃会话"),
    "medium",
  );
  const manage = n.tunnel
    ? `<div><button type="button" data-command="tunnel-services">${tr("管理服务端口…")}</button></div>`
    : "";
  const rates = n.rate
    ? table(
        tr("服务限速 (KiB/s)"),
        [
          tr("编号"),
          n.role === "entry" ? tr("上传") : tr("下载"),
          tr("每个来源 IP 上传"),
          tr("TCP 等待次数"),
          tr("UDP 丢弃包数"),
          tr("丢弃流量"),
          tr("来源表已满次数"),
        ],
        n.rate.map((r) => [
          r.service || tr("默认"),
          r.send_kib_s ? format(r.send_kib_s) : tr("不限"),
          r.source_kib_s ? format(r.source_kib_s) : "—",
          format(r.waits),
          format(r.dropped),
          bytes(r.dropped_bytes),
          format(r.source_overflow),
        ]),
      )
    : "";
  return manage + a + rates + backendTable(n) + b;
}

function hops(n, p) {
  if (model.bundle && ["access", "origin"].includes(n.name)) {
    const id = p.id === 1 ? "A" : "B";
    return [tr("入口 ") + id, tr("出口 ") + id];
  }
  if (p.chain) return p.chain.split(">").slice(1, -1);
  if (p.type === "punch") return [];
  return [pathLabel(p)];
}
function diagram(n, compact = false) {
  const paths = n.mesh ? n.paths.filter((p) => p.chain) : n.paths;
  if (!paths.length) return empty(tr("暂无候选线路"));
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
      const info = `${p.id} · ${state}${available ? " · " + ms(p.rtt_ms) : ""}${!compact && available ? tr(" · 丢失 ") + loss(p.loss) : ""}`;
      const curve = `M${left - 16} ${center}H${left - 8}L${left + 8} ${y}H${right - 8}L${right + 8} ${center}H${right + 16}`;
      return `<g class="${color}" role="button" tabindex="0" data-route="${p.id}" aria-label="${tr`线路 ${p.id} ${esc(state)}，查看设置`}">
      <title>${esc(nameOf(p))}</title>
      <rect class="row-bg" x="${left}" y="${y - step / 2}" width="${right - left}" height="${step}"/>
      <path class="connection ${available ? "" : "offline"}" d="${curve}"/>
      ${positions || `<text x="${w / 2}" y="${y - 8}">${tr("直连")}</text>`}
      <text class="state" x="${w / 2}" y="${y + 17}">${esc(info)}</text></g>`;
    })
    .join("");
  const demo = model.bundle && ["access", "origin"].includes(n.name);
  const figure = `<div class="diagram ${compact ? "compact-graph" : cols >= 5 ? "wide-graph" : ""}">
    <svg viewBox="0 0 ${w} ${height}" text-anchor="middle" aria-label="${tr("端到端线路连接图")}" role="group">
      ${lines}${cap(left - 28, n.roaming ? tr("客户") : demo ? tr("接入") : tr("入口"))}${cap(right + 28, demo || n.roaming ? tr("业务") : tr("出口"))}
    </svg></div>`;
  const more =
    paths.length > shown.length
      ? tr`当前选中线路和另 1 条，共 ${paths.length} 条`
      : tr`可用 ${n.live} / ${paths.length}　活跃会话 ${format(n.active)}`;
  return box(
    tr("路径拓扑"),
    figure +
      `<div class="figure-caption">${more}
    ${compact ? `<button data-view="graph">${tr("完整拓扑")}</button>` : tr("　选择路径可查看设置")}
    ${layered ? `<button type="button" data-command="toggle-topology">${tr("按节点显示")}</button>` : ""}</div>`,
  );
}
function pathList(n) {
  const classified = n.paths.some((p) => p.classes?.length);
  return table(
    tr("线路"),
    [
      tr("编号"),
      tr("名称"),
      tr("用途"),
      ...(classified ? [tr("发送需求")] : []),
      tr("时延"),
      tr("探测丢失"),
      tr("累计发送"),
      tr("累计接收"),
    ],
    n.paths.map((p) => {
      const [use, color] = selectedAs(n, p);
      return [
        p.id,
        `<span title="${esc(nameOf(p))}">${esc(nameOf(p))}</span>`,
        badge(use, color),
        ...(classified ? [esc(p.classes?.map((key) => demand[key]).join(" / ") || "—")] : []),
        p.live ? ms(p.rtt_ms) : "—",
        p.available && p.enabled ? esc(loss(p.loss)) : "—",
        bytes(p.tx_bytes),
        bytes(p.rx_bytes),
      ];
    }),
    tr("等待探测"),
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
        ? tr("流量包已暂停…")
        : tr("流量包余 ") + quotaSize(group.remaining) + "…"
      : tr("流量包…"),
  );
  put("path-weight-label", n.ip_pool ? tr("线路权重") : tr("分流权重"));
  if (editKey !== key && !dirty) {
    editKey = key;
    dirty = false;
    form.elements.penalty.value = p.penalty_ms;
    form.elements.weight.value = p.weight;
    form.elements.capacity.value = p.capacity_kbps || "";
    form.elements.cost.value = p.cost || "";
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
  put("edit-title", tr`线路 ${p.id}　${nameOf(p)}${n.edit ? "" : tr("（只读）")}`);
  put(
    "edit-info",
    editKey !== key
      ? tr("配置已在别处更新，请重置后重试")
      : n.edit
        ? tr`已发送 ${format(p.tx_bytes)} B　${n.partner && form.elements.partner.checked ? tr("同时更新本机两端") : tr("只更新当前进程")}`
        : n.mesh
          ? tr("由组网文件管理")
          : tr("启动时加 --edit 可编辑手工线路"),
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
      ${device(8, tr("监听端口"), p.listen_port)}${device(w - block - 8, tr("目标端口"), p.target_port)}
      <path class="connection" d="M${a} ${y}H${b}m-7 -4l7 4 -7 4"/>
      <text x="${w / 2}" y="${y - 7}">${esc(p.protocol.toUpperCase())} · ${tr("活跃")} ${format(p.active)}</text>
      <text x="${w / 2}" y="${y + 16}">↑ ${bytes(p.up_bytes)}　↓ ${bytes(p.down_bytes)}</text></g>`;
    })
    .join("");
  return box(
    n.map.length > 4 ? tr("端口路径（前 4 条）") : tr("端口路径"),
    `<div class="diagram mapping">
    <svg role="img" aria-label="${tr("端口转发方向和协议")}" text-anchor="middle" viewBox="0 0 ${w} ${h}">${lines}</svg></div>`,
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
  const legend = `<div class="figure-caption"><i class="key"></i>${combined ? tr("双向合计") : tr("发送")} ${bytes(latest.tx)}/s
      ${combined ? "" : `<i class="key rx"></i> ${tr("接收")} ${bytes(latest.rx)}/s`}</div>`;
  const graph =
    rows.length < 2
      ? empty(tr("等待两组速率采样"))
      : `<svg role="img" class="graph" viewBox="0 0 540 153" aria-label="${tr`速率曲线，纵轴上限 ${bytes(upper)} 每秒`}">
     <text x="4" y="13">${bytes(upper)}/s</text>
     <path class="grid-line" d="M4 20H536M4 47.5H536M4 75H536M4 102.5H536M4 130H536"/>
     <path class="plot" d="${draw("tx")}"/>${combined ? "" : `<path class="plot rx" d="${draw("rx")}"/>`}
     <text x="4" y="148">${clock(rows[0].time)}</text>
     <text x="536" y="148" text-anchor="end">${clock(latest.time)}</text></svg>`;
  return box(tr("实时速率"), `<div class="chart">${graph}${legend}</div>`);
}

function traffic(n) {
  const s = n.summary || {};
  const quality = n.paths.some((p) => p.goodput_kbps != null || p.capacity_kbps || p.cost)
    ? table(
        tr("发送方向选路指标"),
        [
          tr("线路"),
          tr("抖动"),
          tr("发送队列"),
          tr("有效吞吐 (kbit/s)"),
          tr("参考带宽 (kbit/s)"),
          tr("相对成本"),
        ],
        n.paths.map((p) => [
          p.id,
          ms(p.jitter_ms),
          p.queue_bytes == null ? "—" : bytes(p.queue_bytes),
          p.goodput_kbps == null ? "—" : format(p.goodput_kbps),
          p.capacity_kbps ? format(p.capacity_kbps) : tr("未知"),
          p.cost == null ? "—" : format(p.cost),
        ]),
        "",
        "compact",
      )
    : "";
  const detail = n.paths.length
    ? table(
        tr("线路使用量"),
        [
          tr("线路"),
          tr("探测"),
          tr("登记"),
          tr("握手发送"),
          tr("业务封装"),
          tr("载荷"),
          tr("累计发送"),
          tr("发送上限"),
          tr("累计接收"),
        ],
        n.paths.map((p) => [
          p.id,
          bytes(p.tx_probe_bytes),
          bytes(p.tx_punch_bytes),
          bytes(p.tx_handshake_bytes ?? 0),
          bytes(p.tx_flow_bytes),
          bytes(p.tx_payload_bytes),
          bytes(p.tx_bytes),
          p.limit == null ? tr("不限") : bytes(p.limit),
          bytes(p.rx_bytes),
        ]),
        "",
        "compact",
      )
    : "";
  return (
    quotaTable(n) +
    chart(n) +
    quality +
    detail +
    (n.paths.some((p) => p.repairs || p.feedback_bytes || p.probes_saved) ||
    n.session?.some((s) => s.recovery_ms != null)
      ? table(
          tr("补发与确认（计入线路使用量）"),
          [
            tr("线路"),
            tr("缺包反馈"),
            tr("随包确认"),
            tr("补发帧数"),
            tr("补发流量"),
            tr("省去探测"),
          ],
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
    facts(tr("运行计数"), {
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
  let html = box(tr("当前状态"), '<ul class="findings">' + items + "</ul>");
  if (!supportsPaths(n) || !running(n)) return html;
  const headers = [
    tr("模拟停用"),
    tr("无路会话"),
    tr("风险服务"),
    tr("剩余候选"),
    tr("涉及会话"),
    tr("原路仍通"),
    tr("需备用"),
  ];
  html += table(
    tr("故障预演"),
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
    tr("有正在选路的会话时显示预演结果。"),
    "drills",
  );
  return (
    html +
    hint(
      tr(
        "按当前授权和在线状态逐项预演，不会停线或发送测试数据。剩余候选还需满足每个会话的规则，切换时间、带宽和目标服务另行验证。",
      ),
    )
  );
}

function networkView() {
  if (model.network_error) return empty(model.network_error);
  if (!model.network) return empty(tr("正在读取本机网卡…"));
  const rows = model.network;
  if (!rows.length) return empty(tr("未检测到网卡。"));
  const nic = rows.find((r) => r.index === networkIndex) || rows[0];
  networkIndex = nic.index;
  const count = (v) => (v == null ? "—" : bytes(v));
  const health = (r) =>
    !r.up ? tr("停用") : !r.running ? tr("未就绪") : r.loopback ? tr("回环") : tr("运行");
  const detail =
    nic.tx_bytes == null
      ? hint(tr("系统没有提供这张网卡的收发计数。"))
      : chart(nic) +
        hint(
          tr("收发错误 ") +
            format(nic.tx_errors + nic.rx_errors) +
            tr("　接收丢弃 ") +
            format(nic.rx_drops) +
            (nic.errors || nic.drops
              ? tr("　最近新增错误 ") + format(nic.errors) + tr("、丢弃 ") + format(nic.drops)
              : ""),
        );
  return (
    table(
      tr("系统网卡"),
      [tr("网卡"), tr("状态"), tr("发送/秒"), tr("接收/秒"), tr("累计发送"), tr("累计接收")],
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
        tr("　IPv4 地址 ") +
        nic.ipv4 +
        tr(" 个　IPv6 地址 ") +
        nic.ipv6 +
        tr(" 个"),
    ) +
    detail +
    hint(tr("包含本机所有程序。回环、虚拟网卡和物理网卡可能重复计量，请单独看计费网卡。"))
  );
}
function experimentView() {
  const { running, rows, progress, protocol, stage, summary } = model.experiment;
  const start = (p) =>
    `<button type="button" data-command="lab-start" data-protocol="${p}" ${running ? "disabled" : ""}>${tr`对照 ${p.toUpperCase()}`}</button>`;
  const controls = box(
    tr("30 ms 快线与 300 ms 慢线"),
    hint(tr("只走本机回环。先测省流补发，再测持续双发。每轮丢一个上行包，再中断快线 1.9 秒。")) +
      `<div class="experiment-controls">${start("tcp")}${start("udp")}
    ${running ? `<button data-command="lab-stop" type="button">${tr("停止实验")}</button>` : ""}
    <span role="status">${protocol ? esc(protocol.toUpperCase() + " · " + stage) : tr("共约 27 秒")}</span>
    </div>` +
      (running
        ? `<progress aria-label="${tr("实验进度")}" max="100" value="${progress}"></progress>`
        : ""),
  );
  if (!rows.length)
    return controls + hint(tr("实验使用临时端口和密钥，不需要服务器。进行中可以切到其他页面。"));
  const value = (field, fmt, compare = false) => {
    const top = Math.max(1, ...rows.map((r) => r[field]));
    return rows.map((r) => {
      const n = r[field];
      if (n == null) return tr("未收到");
      const bar = compare
        ? `<svg aria-hidden="true" class="experiment-bar" viewBox="0 0 100 4" preserveAspectRatio="none"><rect width="${Math.max(0.5, (n / top) * 100)}" height="4" /></svg>`
        : "";
      return esc(fmt(n)) + bar;
    });
  };
  return (
    controls +
    table(
      tr("本次测量"),
      [tr("指标"), ...rows.map((r) => (r.mode === "duplicate" ? tr("持续双发") : modes[r.mode]))],
      [
        [tr("正常往返"), ...value("rtt_ms", ms)],
        [tr("备路用量"), ...value("backup_bytes", (n) => format(n) + " B", true)],
        [tr("两路合计"), ...value("steady_total_bytes", (n) => format(n) + " B", true)],
        [tr("单包到达"), ...value("drop_ms", ms)],
        [tr("客户回显最长间隔"), ...value("reply_gap_ms", ms, true)],
        [tr("目标收包最长间隔"), ...value("gap_ms", ms, true)],
        [tr("仅慢线往返"), ...value("slow_rtt_ms", ms)],
        [tr("恢复后往返"), ...value("restored_ms", ms)],
        [tr("目标缺少 / 未回显"), ...rows.map((r) => `${r.up_missing} / ${r.echo_missing}`)],
      ],
    ) +
    (summary ? "<strong>" + esc(summary) + "</strong>" : "") +
    hint(
      tr`每轮发送 ${rows[0].sent} 条。用量统计正常期约 4 秒内中继收到的双向封装字节，含探测。单包到达从首次发送算起。最长间隔取断路前后两条相邻记录的到达时间差，客户回显还要走回程。`,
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
      facts(tr("当前转发程序"), {
        处理器配置: c.profile,
        选路指令集: c.rank.toUpperCase(),
        "L2 缓存": Number(c.l2_kib) ? format(c.l2_kib) + " KiB" : tr("未知"),
        缓存行: c.cache_line + " B",
        每档空闲缓冲上限: c.buffers_per_class + tr(" 个"),
        "UDP 中继批量上限": c.udp_relay_batch + tr(" 个包"),
        "AES-256-GCM": c.aes256gcm === "1" ? tr("可用") : tr("本机不支持"),
        "HTTPS 订阅": c.pool_https === "1" ? tr("可用") : tr("未编译"),
        "Linux eBPF 与 XDP": c.bpf === "1" ? tr("已编译，启用情况见流量统计") : tr("未编译"),
      }) + hint(tr("根据本机可用指令集和缓存容量自动选择。"))
    );
  }
  if (page === "session") return processList();
  if (page === "events")
    return table(
      tr("最近 100 条事件"),
      [tr("时间"), tr("线路"), tr("事件")],
      n.events.map((e) => [
        clock(e.time),
        e.id || "—",
        badge(
          e.description || actions[e.kind] || e.kind,
          /down|failed|expired|exhausted|rejected/.test(e.kind) ? "warn" : "",
        ),
      ]),
      tr("尚无事件"),
      "events",
    );
  if (!running(n))
    return box(
      tr("进程状态"),
      empty(
        n.status === "failed" ? tr("启动失败，请检查配置、密钥和端口占用。") : tr("进程已停止。"),
      ),
    );
  if (!n.stamp) return empty(tr("正在读取进程状态…"));
  if (page === "services") return n.map ? mappingDiagram(n) + services(n) + chart(n) : services(n);
  if (page === "traffic") return traffic(n);
  if (!n.paths.length) return empty(tr("正在等待线路信息…"));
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
  put("scope", model.demo ? tr("本机回环演示") : tr("本机控制台"));
  const heading = tunnel
    ? tr("隧道的基本选项")
    : create
      ? page === "limits"
        ? tr("转发连接的超时与限制")
        : tr("端口转发的基本选项")
      : page === "session"
        ? tr("管理本机进程")
        : info
          ? views[page]
          : tr`${nodeTitle(n)}的${views[page]}`;
  put("title", heading);
  hidden("process-line", !n || create || info || page === "session");
  if (n && !create && !info && page !== "session") {
    const up = active ? tr`　已运行 ${duration(n.uptime)}` : "";
    const transport =
      n.transport && n.protocol !== n.transport ? tr("　外层 ") + n.transport.toUpperCase() : "";
    const keys = n.session_keys;
    let identity = "";
    if (active && keys?.mode === "device") {
      const status = {
        pending: tr("等待设备配对"),
        active: tr`设备身份 · 已轮换 ${format(keys.rotations)} 次`,
        rotating: tr("正在轮换会话密钥"),
        revoked: tr("设备配对已撤销"),
      };
      identity =
        "　" + badge(status[keys.state], ["pending", "revoked"].includes(keys.state) ? "warn" : "");
    }
    byId("process-line").innerHTML =
      `<span>${esc(label(n))}${esc(transport)}${n.cipher ? "　" + badge(cipherLabels[n.cipher], n.cipher === "none" ? "warn" : "") : ""}${identity}</span><span>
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
      tr`通过 ${format(d.passed)} 次　失败 ${format(d.failed)} 次　后端连接 ${d.connections} 条`,
    );
    put("toggle", online ? tr("停用入口 A") : tr("恢复入口 A"));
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
  put("power", model.sessions ? tr("关闭会话") : active ? tr("停止进程") : tr("启动进程"));
  byId("power").dataset.command = model.sessions || active ? "stop" : "start";
  if (Date.now() >= messageUntil)
    put(
      "status",
      tunnel
        ? tr("每个新隧道单独生成密钥")
        : create
          ? tr("固定目标转发，不附加加密")
          : n?.stamp
            ? tr`更新于 ${clock(n.stamp)}`
            : tr("就绪"),
    );
}
let sequence = 0;
async function refresh(name = selected) {
  const serial = ++sequence;
  fetching = true;
  try {
    if (!token) throw new Error(tr("请从终端打开带访问令牌的完整本机链接。"));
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
      put("gate", token ? tr("无法连接本机控制台，正在重试。") : error.message);
    } else {
      warn("连接中断，正在重试。当前显示上次快照。");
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
  if (!(await ask(tr("放弃线路修改？"), tr("参数尚未应用，切换将恢复上次生效的值。"), tr("放弃"))))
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
  if (action === "tunnel-services") return tunnels.services(model.current.tunnel);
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
        tr`停止 ${nodeTitle(node)}？`,
        safe
          ? tr("另一组网关当前可用。停用后可观察连接能否持续。")
          : tr("此进程负责的连接可能中断。重启会清零进程计数，保留流量包用量。"),
        tr("确认停止"),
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
    // The two directions can have different limits. Send only modified hints.
    if (Number(values.get("capacity")) !== (p.capacity_kbps || 0))
      params.settings.capacity = values.get("capacity") || null;
    if (Number(values.get("cost")) !== (p.cost || 0))
      params.settings.cost = values.get("cost") || null;
    if (
      current.ip_pool &&
      ((params.settings.pinned && !p.pinned) || (!params.settings.in_pool && p.in_pool)) &&
      !(await ask(
        tr("调整允许使用的 IP？"),
        params.settings.pinned
          ? tr("固定后只使用此 IP。该地址不可用时不会自动切换。")
          : tr("该线路将停止探测和转发。请确认其他地址可以使用。"),
        tr("应用"),
      ))
    )
      return;
    if (
      params.settings.limit !== null &&
      Number(params.settings.limit) <= p.tx_bytes &&
      !(await ask(
        tr("停用这条线路的发送？"),
        tr("新上限已达到，应用后将停止通过这条线路发送，包括探测包。"),
        tr("应用"),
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
        warn("请先输入会话名称");
        return;
      }
      params.revision = model.sessions.revision;
      if (model.sessions.names.includes(params.name)) {
        if (
          !(await ask(
            tr("覆盖已保存的会话？"),
            params.name + tr(" 的保存内容将被替换，正在运行的会话不受影响。"),
            tr("覆盖"),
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
        tr("删除已保存的会话？"),
        params.name + tr(" 将从列表中删除，正在运行的会话不受影响。"),
        tr("删除"),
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
    report(tr("已恢复原值"));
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
        refresh: tr("已刷新"),
        "pool-refresh": tr("已请求检查节点池"),
        "subscription-open": tr("已打开客户订阅"),
        "lab-start": tr("本机实验正在运行"),
        "lab-stop": tr("正在停止本机实验"),
        stop: tr("已停止 ") + processTitle(target),
        start: tr("已启动 ") + processTitle(target),
        reload: tr("已重载配置"),
        path: tr("线路设置已生效"),
        open: tr("已打开 ") + result.name,
        load: tr("已载入 ") + result.name,
        save: tr("已保存 ") + result.name,
        delete: tr("已删除 ") + result.name,
        test: tr`${result.count} 次校验通过，后端连接 ${result.connections} 条`,
      }[action],
    );
    await refresh(next);
    if (action === "save") {
      saved.value = result.name;
      navigation();
    }
  } catch (error) {
    warn(error);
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
let visibleAddresses;
function displayAddresses(item) {
  visibleAddresses = item;
  put("path-endpoints", tr("本机 ") + item.local + tr(" → 对端 ") + item.peer);
  hidden("path-endpoints", false);
  put("path-addresses", tr("隐藏 IP"));
}
function clearAddresses() {
  visibleAddresses = null;
  put("path-endpoints", "");
  hidden("path-endpoints", true);
  hidden("replace-ip", true);
  byId("replace-ip").onclick = null;
  put("path-addresses", tr("查看 IP"));
}
byId("path-addresses").onclick = async () => {
  if (!byId("path-endpoints").hidden) return clearAddresses();
  const key = editKey;
  try {
    const result = await api("action", { action: "path-addresses", node: selected });
    if (key !== editKey || page !== "paths") return;
    const item = result.addresses[currentId];
    if (!item) return;
    displayAddresses(item);
    if (model.current.replace_ip) {
      hidden("replace-ip", false);
      byId("replace-ip").onclick = () => {
        if (key !== editKey || dirty) return warn("请先应用或重置线路设置。");
        tunnels.replace(item, currentId, model.current);
      };
    }
  } catch (e) {
    warn(e);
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
setupLanguage(() => {
  localizeTree();
  tunnels.localize();
  if (visibleAddresses) displayAddresses(visibleAddresses);
  else put("path-addresses", tr("查看 IP"));
  messageUntil = 0;
  if (warning) warn(warning);
  if (model) paint();
  if (!busy) refresh();
});
setup();
refresh();
setInterval(() => {
  if (!document.hidden && token && !busy && !fetching && !document.querySelector("dialog[open]"))
    refresh();
}, 2000);
