"use strict";

// The editor holds a draft only. No key material is present in the browser.
const cipherLabels = localLabels({
  "xchacha20-poly1305": "XChaCha20-Poly1305",
  "xsalsa20-poly1305": "XSalsa20-Poly1305",
  "aes-256-gcm": "AES-256-GCM",
  none: "明文，仅认证",
});
const policyNotes = localLabels({
  auto: "各会话按发送需求选路。交互优先低延迟，持续传输优先带宽。",
  game: "优先低延迟、低抖动的线路。线路不稳时可短暂双发。",
  bandwidth: "优先高吞吐线路，条件合适时可多路分流。",
  stable: "尽量通过两条独立线路双发，会增加流量。",
  cost: "优先使用相对成本低的线路。可在编辑线路时设置成本。",
  economy: "平时单路发送，缺包时按需补发。",
  best: "按线路质量选择一条主路。",
  adaptive: "线路不稳时短暂双发。",
  duplicate: "持续双发会增加流量。",
  stripe: "按设置的权重在多条线路上分配流量。",
});
// The first row and additional rows use the same optional settings control.
const serviceOptions = ["upload", "download", "source_rate", "backups"];
function showServiceOptions(container, protocol, row) {
  const options = byId("service-options");
  byId(container).append(options);
  for (const key of serviceOptions) byId("service-" + key).value = row?.[key] || "";
  options.open = serviceOptions.some((key) => row?.[key]);
  const hide = protocol !== "tcp" && !row?.backups;
  put("service-options-name", hide ? tr("服务限速 (KiB/s)") : tr("限速与 TCP 备用目标"));
  hidden("service-backup-label", hide);
  hidden("service-backup-note", hide);
}
function readServiceOptions(includeEmpty = false) {
  const values = {};
  for (const key of serviceOptions) {
    const text = byId("service-" + key).value.trim();
    if (text || includeEmpty) values[key] = text;
  }
  return values;
}
function serviceDetails(row) {
  const lines = [];
  const limit = (key) => {
    if (key === "source_rate" && row.id != null && !row.listen) return "—";
    return Number(row[key]) ? row[key] : tr("不限");
  };
  if (["upload", "download", "source_rate"].some((key) => Number(row[key])))
    lines.push(
      tr`KiB/s　上传 ${limit("upload")}　下载 ${limit("download")}　每个来源 IP 上传 ${limit("source_rate")}`,
    );
  if (row.backups) lines.push(tr("TCP 备用目标") + "　" + row.backups);
  return lines;
}
function tunnelEditor() {
  const t = (name) => byId("t-" + name);
  const ip = (name) => byId("ip-" + name);
  const form = byId("tunnel-form");
  const editor = byId("address-dialog");
  const advanced = t("options");
  const stored = byId("stored-dialog");
  const list = t("path-list");
  const fields = [
    "entry",
    "exit",
    "weight",
    "use",
    "domain",
    "port",
    "entry_port",
    "capacity",
    "cost",
  ];
  const basic = ["listen", "port", "target", "destination", "policy"];
  const blank = (host) => ({
    entry: host,
    exit: host,
    weight: "1",
    capacity: "",
    cost: "",
    use: "auto",
    domain: "",
    port: "",
    entry_port: "",
  });
  const local = (host) => host === "::1" || /^127\./.test(host);
  const uses = localLabels({ auto: "自动", standby: "备用", off: "排除" });
  const defaults = () => ({ sources: "", allowed: "", probe: "250", idle: "10000" });
  let paths = [blank("127.0.0.1")],
    options = defaults(),
    firstSettings = {},
    index = 0,
    savedInfo;
  const services = serviceEditor(() => paths.length, task, details);
  const onHost = () =>
    paths.filter((p) => p.use !== "off").every((p) => local(p.entry) && local(p.exit));
  const exposed = () =>
    onHost() &&
    t("cipher").value !== "none" &&
    ([
      t("listen").value,
      t("target").value,
      ...services.extras.flatMap((row) => [row.listen, row.target]),
    ].some((ip) => ip.trim() && !local(ip.trim())) ||
      [firstSettings, ...services.extras].some((row) =>
        row.backups
          ?.split(",")
          .some((item) => item.trim() && !local(item.trim()) && !item.trim().startsWith("[::1]:")),
      ));
  const scopeNotice = () => tr("两端都在本机，跨机传输的应用数据不受隧道加密保护。请检查 IP 池。");
  function details() {
    const first = serviceDetails(firstSettings);
    hidden("t-first-detail", !first.length);
    put("t-first-detail", first.join("\n"));
    put("t-policy-note", policyNotes[t("policy").value]);
    const clear = t("cipher").value === "none";
    const device = t("auth").value === "device";
    t("cipher").querySelector('[value="none"]').disabled = device;
    t("auth").querySelector('[value="device"]').disabled = clear;
    t("rekey").disabled = !device;
    hidden("t-rekey-field", !device);
    hidden("t-key-note", !device);
    t("protection").classList.toggle("warn", clear);
    put(
      "t-protection",
      clear
        ? tr("明文内容可被读取，仍校验报文完整性。")
        : tr("加密范围为入口到出口。应用两侧沿用原协议。"),
    );
    const saving = t("side").value === "save";
    put("create-tunnel", saving ? tr("生成配置") : tr("创建并打开"));
    t("destination-note").classList.toggle("warn", !!exposed());
    put(
      "t-destination-note",
      exposed()
        ? scopeNotice()
        : onHost()
          ? tr("本机回环试用。跨机使用请编辑 IP 池。")
          : tr("生成的私有目录包含密钥。每台机器只需自己的子目录。"),
    );
  }
  function selected() {
    const i = Math.max(0, list.selectedIndex);
    const p = paths[i];
    const label = tr`线路 ${i + 1}　${uses[p.use]}　权重 ${p.weight}　${p.entry} → ${p.exit}`;
    put("t-selected", label);
    t("selected").classList.toggle("long", p.entry.length + p.exit.length > 30);
    list.title = label;
  }
  list.onchange = selected;
  function draw(chosen = 0, pin = t("pin").value) {
    const entries = [["0", tr("自动选择已启用的 IP")]];
    const labels = [];
    paths.forEach((p, i) => {
      const id = String(i + 1);
      const label = `${id}.  ${p.entry} → ${p.exit}`;
      const port = p.port ? `   :${p.port}` : "";
      labels.push([String(i), tr`${label}${port}　${uses[p.use]}　权重 ${p.weight}`]);
      if (p.use !== "off") entries.push([id, tr("固定到 ") + label]);
    });
    setOptions(list, labels, String(chosen));
    setOptions(t("pin"), entries, entries.some(([id]) => id === pin) ? pin : "0");
    t("add").disabled = paths.length >= 32;
    t("remove").disabled = paths.length <= 1;
    selected();
    details();
  }
  function edit(i) {
    index = i;
    const existing = paths[i];
    const row = existing || { ...blank(""), entry: paths.at(-1)?.entry || "" };
    for (const key of fields) ip(key).value = row[key];
    const tcp = t("protocol").value === "tcp";
    ip("entry_port").disabled = tcp;
    if (tcp) ip("entry_port").value = "";
    ip("entry_port").placeholder = tcp ? tr("动态") : tr("回环可留空");
    ip("port").placeholder = tr("回环可留空");
    put("ip-port-note", tcp ? tr("TCP 入口使用动态源端口。") : tr("跨机 UDP 需要两个固定端口。"));
    hidden("ip-error", true);
    hidden("ip-picker", true);
    ip("found").replaceChildren();
    put("address-title", existing ? tr`编辑线路 ${i + 1}` : tr("添加 IP 线路"));
    editor.showModal();
    ip("entry").focus();
    ip("entry").select();
  }
  function fail(message) {
    hidden("ip-error", false);
    put("ip-error", message);
  }
  for (const close of document.querySelectorAll("button[data-dismiss]"))
    close.addEventListener("click", () => {
      if (!busy) close.closest("dialog").close();
    });
  const selectedIndex = () => Math.max(0, list.selectedIndex);
  t("add").onclick = () => edit(paths.length);
  t("modify").onclick = () => edit(selectedIndex());
  list.ondblclick = () => edit(selectedIndex());
  list.onkeydown = (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      edit(selectedIndex());
    }
  };
  t("remove").onclick = () => {
    if (paths.length <= 1) return;
    const i = selectedIndex();
    if (
      [options, ...services.extras].some(
        ({ allowed }) =>
          allowed && allowed !== "all" && allowed.split(",").some((id) => Number(id) >= i + 1),
      )
    )
      return warn("移除后线路编号会变化，请先调整服务允许的线路编号。");
    let pin = Number(t("pin").value);
    paths.splice(i, 1);
    if (pin === i + 1) pin = 0;
    else if (pin > i + 1) pin--;
    draw(Math.min(i, paths.length - 1), String(pin));
  };
  byId("detect-ips").onclick = async () => {
    const button = byId("detect-ips");
    button.disabled = true;
    try {
      const response = await api("action", { action: "ips" });
      if (!editor.open) return;
      const items = response.addresses.map(
        (row) =>
          new Option(`${row.device}　${row.ip}${row.loopback ? tr("（回环）") : ""}`, row.ip),
      );
      if (!items.length) return fail(tr("未找到合适的本机 IP，请手工输入。"));
      ip("found").replaceChildren(...items);
      ip("found").selectedIndex = 0;
      hidden("ip-picker", false);
      hidden("ip-error", true);
      ip("found").focus();
    } catch (e) {
      fail(e.message);
    } finally {
      button.disabled = false;
    }
  };
  for (const target of ["entry", "exit"]) {
    byId("use-" + target).onclick = () => {
      const chosen = [...ip("found").selectedOptions].map((item) => item.value);
      if (!chosen.length) return fail(tr("请先选择一个或多个本机地址。"));
      ip(target).value = [...new Set(chosen)].join(",");
      hidden("ip-error", true);
      ip(target).focus();
    };
  }
  editor.addEventListener("close", () => ip("found").replaceChildren());
  byId("address-form").onsubmit = async (event) => {
    event.preventDefault();
    const button = byId("address-form").querySelector("button.default");
    if (button.disabled) return;
    const row = Object.fromEntries(fields.map((k) => [k, ip(k).value.trim()]));
    const count = Math.max(row.entry.split(/[,，]/).length, row.exit.split(/[,，]/).length);
    const highest = 65535 - 2 * (count - 1);
    if ([row.port, row.entry_port].some((v) => v && (+v < 1 || +v > highest)))
      return fail(tr`添加 ${count} 条线路时，起始端口应在 1 到 ${highest} 之间。`);
    const draft = index;
    button.disabled = true;
    try {
      const result = await api("action", {
        action: "ip-pairs",
        protocol: t("protocol").value,
        row,
      });
      if (!editor.open || draft !== index || fields.some((k) => ip(k).value.trim() !== row[k]))
        return;
      const replacing = index < paths.length;
      const slots = 32 - paths.length + Number(replacing);
      if (result.paths.length > slots) return fail(tr`最多还可填写 ${slots} 对地址。`);
      const expanded = result.paths.map((p) => ({ ...row, ...p }));
      if (expanded.some((p) => !local(p.entry) || !local(p.exit)) && t("side").value === "both")
        t("side").value = "save";
      // Preserve other IDs and any pin when a row expands into multiple addresses.
      paths[index] = expanded[0];
      paths.push(...expanded.slice(1));
      draw(index);
      editor.close();
    } catch (e) {
      fail(e.message);
    } finally {
      button.disabled = false;
    }
  };
  t("more").onclick = () => {
    for (const key in options) t(key).value = options[key];
    showServiceOptions("t-service-options", t("protocol").value, firstSettings);
    t("idle").setCustomValidity("");
    advanced.showModal();
  };
  t("options-form").oninput = () => t("idle").setCustomValidity("");
  t("options-form").onsubmit = (e) => {
    e.preventDefault();
    if (+t("idle").value < +t("probe").value) {
      t("idle").setCustomValidity(tr("空闲间隔应大于或等于探测间隔。"));
      t("idle").reportValidity();
      return;
    }
    for (const key in options) options[key] = t(key).value.trim();
    firstSettings = readServiceOptions();
    details();
    advanced.close();
  };
  t("side").onchange = details;
  t("cipher").onchange = details;
  t("auth").onchange = details;
  t("policy").onchange = details;
  t("target").oninput = details;
  t("listen").oninput = details;
  function showStored(info, open) {
    savedInfo = info;
    put("stored-title", info.name);
    put(
      "stored-summary",
      tr`${info.protocol.toUpperCase()}　${cipherLabels[info.cipher]}　${info.paths} 条线路` +
        (info.auth === "device" ? tr`　设备身份 · 每 ${info.rekey} 秒轮换` : tr("　预共享密钥")) +
        (modes[info.policy] ? "　" + modes[info.policy] : ""),
    );
    byId("stored-location").value = info.directory;
    const choices = [];
    if (info.sides.length === 2) choices.push(["both", tr("本机两端")]);
    if (info.sides.includes("entry")) choices.push(["entry", tr("仅入口")]);
    if (info.sides.includes("exit")) choices.push(["exit", tr("仅出口")]);
    setOptions(byId("stored-side"), choices, choices[0][0]);
    hidden("stored-role", !open);
    hidden("stored-start", !open);
    stored.showModal();
    if (!open) byId("stored-location").select();
  }
  async function task(fn) {
    if (busy) return;
    busy = true;
    sequence++;
    fetching = false;
    document.body.setAttribute("aria-busy", "true");
    try {
      await fn();
    } catch (e) {
      warn(e);
      await refresh();
    } finally {
      busy = false;
      document.body.removeAttribute("aria-busy");
    }
  }
  const permitPlain = () =>
    ask(
      tr("确认关闭加密？"),
      tr("隧道中的明文可被读取。仍会使用配对密钥验证报文完整性。"),
      tr("使用明文"),
    );
  async function launch(info, side) {
    const result = await api("action", {
      action: "tunnel-open",
      name: info.name,
      side,
      plaintext: info.cipher === "none",
    });
    page = "paths";
    expand(true);
    currentId = 0;
    report(tr("已打开 ") + info.name);
    await refresh(result.name);
  }
  byId("stored-form").onsubmit = (e) => {
    e.preventDefault();
    stored.close();
    task(async () => {
      if (savedInfo.cipher === "none" && !(await permitPlain())) return;
      await launch(savedInfo, byId("stored-side").value);
    });
  };
  byId("stored-services").onclick = () => {
    stored.close();
    services.show(savedInfo.name);
  };
  for (const id of ["open", "show"]) {
    t(id).onclick = () =>
      task(async () => {
        const info = await api("action", { action: "tunnel-info", name: t("saved").value });
        showStored(info, id === "open");
      });
  }
  form.onsubmit = (event) => {
    event.preventDefault();
    task(async () => {
      const { sources, allowed, probe, idle } = options;
      const values = { probe, idle, paths: paths.map((p) => ({ ...p })) };
      for (const key of ["protocol", "cipher", "auth", "pin"]) values[key] = t(key).value;
      if (values.auth === "device") values.rekey = t("rekey").value;
      const first = { ...firstSettings, sources, allowed };
      for (const key of basic) first[key] = t(key).value.trim();
      if (t("numbered").checked || services.extras.length)
        values.services = [first, ...services.extras];
      else Object.assign(values, first);
      if (values.cipher === "none" && !(await permitPlain())) return;
      if (exposed() && !(await ask(tr("仅加密本机回环段？"), scopeNotice(), tr("继续创建"))))
        return;
      const name = t("name").value.trim() || values.protocol + "-" + first.port;
      const side = t("side").value;
      const info = await api("action", {
        action: "tunnel-create",
        values,
        name,
        plaintext: values.cipher === "none",
      });
      await refresh();
      t("saved").value = info.name;
      if (side === "save") {
        report(tr("已创建 ") + info.name);
        showStored(info, false);
      } else {
        try {
          await launch(info, side);
        } catch (e) {
          throw new Error(tr("已保存 ") + name + tr("，打开失败。") + e.message);
        }
      }
    });
  };
  draw();
  return {
    services: services.show,
    replace(item, id, node) {
      const modal = byId("replace-dialog");
      const localField = byId("replace-local");
      const peerField = byId("replace-peer");
      const sync = byId("replace-partner");
      put("replace-title", tr`更换线路 ${id} 的地址`);
      localField.value = item.local;
      peerField.value = item.peer;
      hidden("replace-sync", !node.partner);
      sync.checked = !!node.partner;
      modal.onclose = () => {
        localField.value = peerField.value = "";
        byId("replace-form").onsubmit = null;
      };
      byId("replace-form").onsubmit = (event) => {
        event.preventDefault();
        const addresses = { local: localField.value.trim(), peer: peerField.value.trim() };
        const params = {
          node: node.name,
          action: "replace-ip",
          revision: node.revision,
          settings: { id },
          addresses,
        };
        if (node.partner && sync.checked) params.partner = node.partner.revision;
        modal.close();
        if (addresses.local === item.local && addresses.peer === item.peer) return;
        task(async () => {
          await api("action", params);
          clearAddresses();
          editKey = "";
          report(tr("地址已更换，等待探测"));
          await refresh(node.name);
        });
      };
      modal.showModal();
      localField.select();
    },
    localize() {
      services.draw();
      draw(Math.max(0, list.selectedIndex));
    },
    reset() {
      form.reset();
      options = defaults();
      firstSettings = {};
      paths = [blank("127.0.0.1")];
      services.reset();
      draw(0, "0");
      t("port").focus();
    },
    paint() {
      hidden("t-key-options", model.hardware.device_tls !== "1");
      const aes = t("cipher").querySelector('[value="aes-256-gcm"]');
      aes.disabled = model.hardware.aes256gcm !== "1";
      aes.textContent = aes.disabled ? tr("AES-256-GCM（本机不支持）") : "AES-256-GCM";
      const names = model.tunnels || [];
      hidden("t-stored", !names.length);
      setOptions(
        t("saved"),
        names.map((n) => [n, n]),
        names.includes(t("saved").value) ? t("saved").value : names[0] || "",
      );
    },
  };
}

// Only explicit inspection fetches saved addresses. The native endpoint files
// remain the source of truth, including IDs that survive a live removal.
function serviceEditor(pathCount, task, onChange) {
  const t = (key) => byId("t-" + key);
  const field = (key) => byId("s-" + key);
  const editor = byId("service-editor");
  const catalog = byId("service-catalog");
  const list = byId("service-list");
  const filter = byId("service-filter");
  const draft = t("service-list");
  const keys = ["listen", "port", "target", "destination", "sources", "policy", "allowed"];
  const extras = [];
  let index,
    info,
    editingId,
    keepNumbered = false;
  const address = (ip, port) =>
    ip ? (ip.includes(":") && !ip.startsWith("[") ? "[" + ip + "]" : ip) + ":" + port : "—";
  const title = (row) =>
    address(row.listen, row.port) + " → " + address(row.target, row.destination);
  const policy = (source, mode, allowed) => {
    const paths = !allowed || allowed === "all" ? tr("全部") : allowed;
    return tr`${modes[mode]}　来源 ${source || tr("仅本机回环")}　线路 ${paths}`;
  };
  function describe(row) {
    if (!row) return "";
    const lines = [title(row)];
    if (row.policy) lines.push(policy(row.sources, row.policy, row.allowed));
    else if (row.rules?.length) lines.push(...row.rules.map((rule) => policy(...rule)));
    else if (row.rules) lines.push(tr("没有匹配的来源规则。"));
    return [...lines, ...serviceDetails(row)].join("\n");
  }
  function numbered() {
    const required = extras.length > 0 || t("port").value.includes("-");
    t("numbered").disabled = required;
    t("numbered").checked = required || keepNumbered;
  }
  t("numbered").onchange = () => {
    keepNumbered = t("numbered").checked;
  };
  t("port").oninput = numbered;
  draft.onchange = () => put("t-service-detail", describe(extras[draft.selectedIndex]));
  function draw(chosen = Math.max(0, draft.selectedIndex)) {
    numbered();
    hidden("t-extra", !extras.length);
    put("t-policy-label", extras.length ? tr("第一行选路策略") : tr("选路策略"));
    setOptions(
      draft,
      extras.map((row, i) => [String(i), title(row) + "　" + modes[row.policy]]),
      String(chosen),
    );
    draft.onchange();
    onChange();
  }
  function edit(i, saved = false) {
    if (busy) return;
    index = i;
    const row = saved ? info.services[i] : extras[i];
    editingId = saved ? row?.id : null;
    const protocol = saved ? info.protocol : t("protocol").value;
    showServiceOptions("s-service-options", protocol, row);
    const label = editingId ? tr`编辑服务 ${editingId}` : row ? tr("编辑服务") : tr("添加服务");
    put("service-editor-title", protocol.toUpperCase() + " · " + label);
    for (const key of ["port", "destination"])
      field(key).pattern = editingId ? "[0-9]{1,5}" : "[0-9]{1,5}(-[0-9]{1,5})?";
    put(
      "service-port-help",
      editingId
        ? tr("修改时保留编号，每个编号只对应一个端口。")
        : tr("可填单个端口或等长范围，例如 18080-18082 → 8080-8082，最多 256 个端口。"),
    );
    const ids = saved ? info.paths : Array.from({ length: pathCount() }, (_, id) => id + 1);
    put("service-paths", tr("可选编号 ") + ids.join(", "));
    setOptions(field("policy"), Object.entries(modes), row?.policy || "auto");
    const defaults = { listen: "127.0.0.1", target: "127.0.0.1", policy: "auto" };
    for (const key of keys) field(key).value = row ? row[key] : defaults[key] || "";
    field("policy").onchange();
    put("service-editor-error", "");
    put("service-apply", saved ? tr("保存并启用") : tr("确定"));
    editor.showModal();
    field("port").focus();
  }
  field("policy").onchange = () => put("service-policy-note", policyNotes[field("policy").value]);
  t("add-service").onclick = () => edit(extras.length);
  t("edit-service").onclick = draft.ondblclick = () => edit(draft.selectedIndex);
  t("remove-service").onclick = () => {
    const selected = draft.selectedIndex;
    extras.splice(selected, 1);
    draw(Math.max(0, Math.min(selected, extras.length - 1)));
  };
  const selected = () => info.services.findIndex((row) => String(row.id) === list.value);
  list.onchange = () => {
    const row = info.services[selected()];
    byId("service-edit").disabled = !row?.policy;
    byId("service-remove").disabled = !row || info.services.length === 1;
    const manual = info.revisions && row && !row.policy;
    put(
      "service-detail",
      row
        ? describe(row) + (manual ? "\n" + tr("此服务有手工来源规则，请用原生配置修改。") : "")
        : tr("没有匹配的服务。"),
    );
  };
  function filterServices(last = false) {
    const query = filter.value.trim().toLowerCase();
    const options = info.services
      .map((row) => [String(row.id), (row.id || tr("默认")) + "　" + title(row)])
      .filter(([, label]) => label.toLowerCase().includes(query));
    const chosen = last ? options.at(-1) : options.find(([id]) => id === list.value) || options[0];
    setOptions(list, options, chosen?.[0] || "");
    list.onchange();
  }
  filter.oninput = () => filterServices();
  async function load(name, last = false) {
    info = await api("action", { action: "tunnel-services", name });
    put(
      "service-title",
      [name, info.protocol.toUpperCase(), cipherLabels[info.cipher]].join(" · "),
    );
    filter.value = "";
    filter.hidden = info.services.length <= 8;
    filterServices(last);
    hidden("service-edit", !info.revisions);
    hidden("service-add", !info.revisions);
    hidden("service-remove", !info.revisions);
    byId("service-add").disabled = info.services.length >= 256;
    put(
      "service-note",
      info.revisions
        ? tr("本机两端逐端更新。移除服务会中断该端口的连接。")
        : info.numbered
          ? tr("在线增删需在同一控制台打开两端，且每条来源规则都须指定服务编号。")
          : tr("未编号的单服务隧道不能在线增删。请在新建时勾选编号服务。"),
    );
    put("service-error", "");
    if (!catalog.open) catalog.showModal();
  }
  function serviceTask(fn) {
    task(async () => {
      try {
        await fn();
      } catch (error) {
        put(editor.open ? "service-editor-error" : "service-error", error.message);
      }
    });
  }
  async function update(action, change) {
    const { name, revisions } = info;
    await api("action", { action, name, revisions, ...change });
    editor.close();
    report(tr("服务端口已更新"));
    await refresh();
    await load(name, action === "tunnel-add");
  }
  byId("service-add").onclick = () => edit(info.services.length, true);
  byId("service-edit").onclick = list.ondblclick = () => {
    const i = selected();
    if (info.revisions && info.services[i]?.policy) edit(i, true);
  };
  list.onkeydown = (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      byId("service-edit").onclick();
    }
  };
  byId("service-refresh").onclick = () => serviceTask(() => load(info.name));
  byId("service-remove").onclick = () =>
    serviceTask(async () => {
      const id = list.value;
      if (
        await ask(
          tr`移除服务 ${id}？`,
          tr("此端口的连接将中断，其他服务继续运行。"),
          tr("移除服务"),
        )
      )
        await update("tunnel-remove", { id, confirm: true });
    });
  byId("service-form").onsubmit = (event) => {
    event.preventDefault();
    serviceTask(async () => {
      const service = {
        ...readServiceOptions(Boolean(editingId)),
        ...Object.fromEntries(keys.map((key) => [key, field(key).value.trim()])),
      };
      if (catalog.open) {
        const reason =
          info.cipher === "none"
            ? tr("明文内容可被读取，仍校验报文完整性。")
            : tr("加密范围为入口到出口。应用两侧沿用原协议。");
        const notice = [describe(service), reason];
        if (editingId)
          notice.push(
            tr("仅修改限速会保留原连接。更换监听、来源、策略或目标时，受影响的连接可能中断。"),
          );
        const question = editingId
          ? tr`在本机两端更新服务 ${editingId}？`
          : tr("在本机两端立即启用？");
        if (!(await ask(question, notice.join("\n"), tr("保存并启用")))) return;
        if (editingId) await update("tunnel-edit", { id: editingId, service, confirm: true });
        else await update("tunnel-add", { service });
        return;
      }
      await api("action", {
        action: "tunnel-check-row",
        protocol: t("protocol").value,
        paths: pathCount(),
        service,
      });
      extras[index] = service;
      draw(index);
      editor.close();
    });
  };
  for (const modal of [editor, catalog]) {
    modal.addEventListener("cancel", (event) => {
      if (busy) event.preventDefault();
    });
  }
  editor.onclose = () => byId("service-form").reset();
  catalog.onclose = () => {
    info = null;
    filter.value = "";
    setOptions(list, [], "");
    put("service-detail", "");
  };
  return {
    extras,
    show: (name) => task(() => load(name)),
    draw,
    reset() {
      extras.length = 0;
      keepNumbered = false;
      draw();
    },
  };
}
